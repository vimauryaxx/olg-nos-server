package pki2

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultDeviceCertsDir  = "/etc/olg/device-certs"
	DefaultExpectedGateway = "192.168.254.1"
)

// ESTClientOptions configures Phase 4 WAN egress verification and RFC 7030/8951 enrollment.
type ESTClientOptions struct {
	ESTURL            string
	HostConfigPath    string
	FactoryDir        string
	DeviceCertsDir    string
	OperationalCAPath string
	HostEnvironment   Environment
	ExpectedGateway string
	SkipEgressCheck bool
	EgressTimeout   time.Duration
	InitialBackoff  time.Duration
	MaxBackoff      time.Duration
	HTTPTimeout     time.Duration
	MaxRetryAfter   time.Duration
	Now             func() time.Time
	Sleep           func(context.Context, time.Duration) error
	RouteChecker    func(expectedGateway string) error
	DNSResolver     func(ctx context.Context, host string) ([]string, error)
	ExtraRootCAs    *x509.CertPool
	// BeforeActivate, when set, is invoked after staging and fsyncing the new generation directory
	// and strictly BEFORE switching the `current` symlink. Returning an error aborts activation.
	BeforeActivate  func(serial, newGen string) error
}

// ESTEnrollmentResult summarizes completed EST enrollment or re-enrollment.
type ESTEnrollmentResult struct {
	Serial         string `json:"serial"`
	ESTBaseURL     string `json:"est_base_url"`
	Mode           string `json:"mode"`
	OperationalPEM string `json:"operational_pem"`
	OperationalCA  string `json:"operational_ca"`
	PrivateKeyPath string `json:"private_key_path"`
	NotBefore      string `json:"not_before"`
	NotAfter       string `json:"not_after"`
}

func (o *ESTClientOptions) withDefaults() ESTClientOptions {
	out := *o
	if strings.TrimSpace(out.HostConfigPath) == "" {
		out.HostConfigPath = DefaultRuntimeConfigPath
	}
	if strings.TrimSpace(out.FactoryDir) == "" {
		out.FactoryDir = DefaultFactoryDir
	}
	if strings.TrimSpace(out.DeviceCertsDir) == "" {
		out.DeviceCertsDir = DefaultDeviceCertsDir
	}
	if strings.TrimSpace(out.ExpectedGateway) == "" {
		out.ExpectedGateway = DefaultExpectedGateway
	}
	if out.EgressTimeout <= 0 {
		out.EgressTimeout = 5 * time.Minute
	}
	if out.InitialBackoff <= 0 {
		out.InitialBackoff = 2 * time.Second
	}
	if out.MaxBackoff <= 0 {
		out.MaxBackoff = 60 * time.Second
	}
	if out.HTTPTimeout <= 0 {
		out.HTTPTimeout = 30 * time.Second
	}
	if out.MaxRetryAfter <= 0 {
		// Safety ceiling large enough not to truncate normal EST Retry-After delays (e.g. 300s+).
		out.MaxRetryAfter = 24 * time.Hour
	}
	if out.Now == nil {
		out.Now = func() time.Time { return time.Now().UTC() }
	}
	if out.Sleep == nil {
		out.Sleep = sleepWithContext
	}
	if out.RouteChecker == nil {
		out.RouteChecker = checkDefaultRouteGateway
	}
	if out.DNSResolver == nil {
		out.DNSResolver = (&net.Resolver{}).LookupHost
	}
	return out
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// ResolveESTBaseURL validates and normalizes an EST base URL (https://<host[:port]>/.well-known/est).
// Precedence: explicit override -> $EST_SERVER -> immutable runtime config (config.json).
func ResolveESTBaseURL(explicitOverride, hostConfigPath string) (string, error) {
	raw := strings.TrimSpace(explicitOverride)
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("EST_SERVER"))
	}
	if raw == "" {
		cfg, err := LoadPKI2Config(hostConfigPath)
		if err != nil {
			return "", fmt.Errorf("est: resolve EST server from %q: %w", hostConfigPath, err)
		}
		raw = cfg.ESTURL
	}
	norm, err := ValidateESTBaseURL(raw)
	if err != nil {
		return "", fmt.Errorf("est: %w", err)
	}
	return norm, nil
}

// checkDefaultRouteGateway parses /proc/net/route to verify a default route (0.0.0.0/0)
// points to expectedGateway (REQ-OLG-EST-04.2).
func checkDefaultRouteGateway(expectedGateway string) error {
	ip := net.ParseIP(strings.TrimSpace(expectedGateway)).To4()
	if ip == nil {
		return fmt.Errorf("est: invalid expected gateway IP %q", expectedGateway)
	}
	// /proc/net/route stores IPv4 gateway in little-endian hex on little-endian Linux.
	wantHex := fmt.Sprintf("%02X%02X%02X%02X", ip[3], ip[2], ip[1], ip[0])

	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return fmt.Errorf("est: read /proc/net/route: %w", err)
	}
	for i, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if fields[1] == "00000000" && strings.EqualFold(fields[2], wantHex) {
			return nil
		}
	}
	return fmt.Errorf("est: no default route found via gateway %s", expectedGateway)
}

// VerifyWANEgress runs the REQ-OLG-EST-04.2 WAN egress readiness gate with exponential backoff.
func VerifyWANEgress(ctx context.Context, baseURL string, probeClient *http.Client, opts ESTClientOptions) error {
	opts = opts.withDefaults()
	u, err := url.Parse(baseURL)
	if err != nil || strings.TrimSpace(u.Hostname()) == "" {
		return fmt.Errorf("est: invalid base URL %q for egress check", baseURL)
	}
	host := u.Hostname()

	deadline := opts.Now().Add(opts.EgressTimeout)
	backoff := opts.InitialBackoff
	var lastErr error

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		lastErr = checkSingleEgressAttempt(ctx, host, baseURL+"/cacerts", probeClient, opts)
		if lastErr == nil {
			return nil
		}

		now := opts.Now()
		if !now.Before(deadline) {
			return fmt.Errorf("est: WAN egress readiness timed out after %s: %w", opts.EgressTimeout, lastErr)
		}
		wait := backoff
		if rem := deadline.Sub(now); wait > rem {
			wait = rem
		}
		if err := opts.Sleep(ctx, wait); err != nil {
			return err
		}
		backoff *= 2
		if backoff > opts.MaxBackoff {
			backoff = opts.MaxBackoff
		}
	}
}

func checkSingleEgressAttempt(
	ctx context.Context,
	host, probeURL string,
	probeClient *http.Client,
	opts ESTClientOptions,
) error {
	if err := opts.RouteChecker(opts.ExpectedGateway); err != nil {
		return err
	}
	addrs, err := opts.DNSResolver(ctx, host)
	if err != nil || len(addrs) == 0 {
		return fmt.Errorf("est: DNS resolution failed for %q: %w", host, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/pkcs7-mime; smime-type=certs-only, application/pkcs7-mime")
	resp, err := probeClient.Do(req)
	if err != nil {
		return fmt.Errorf("est: HTTPS probe to %s failed: %w", probeURL, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 500 {
		return fmt.Errorf("est: HTTPS probe returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// EnrollOperational performs initial RFC 7030 /simpleenroll using Birth mTLS credentials
// and a newly generated separate operational ECDSA P-256 keypair.
func EnrollOperational(ctx context.Context, opts ESTClientOptions) (*ESTEnrollmentResult, error) {
	return runESTEnrollment(ctx, opts, false)
}

// ReenrollOperational performs RFC 7030 /simplereenroll using active operational mTLS credentials
// and a newly generated operational ECDSA P-256 keypair.
func ReenrollOperational(ctx context.Context, opts ESTClientOptions) (*ESTEnrollmentResult, error) {
	return runESTEnrollment(ctx, opts, true)
}

func runESTEnrollment(ctx context.Context, opts ESTClientOptions, isReenroll bool) (*ESTEnrollmentResult, error) {
	opts = opts.withDefaults()

	baseURL, err := ResolveESTBaseURL(opts.ESTURL, opts.HostConfigPath)
	if err != nil {
		return nil, err
	}

	birthCA, err := LoadCABundle(filepath.Join(opts.FactoryDir, "birth.ca"), opts.HostEnvironment)
	if err != nil {
		return nil, fmt.Errorf("est: load factory birth.ca: %w", err)
	}
	pinnedOpTrust, err := loadPinnedOperationalTrust(opts.OperationalCAPath, opts.HostEnvironment)
	if err != nil {
		return nil, fmt.Errorf("est: %w", err)
	}
	serialBytes, err := os.ReadFile(filepath.Join(opts.FactoryDir, "serial.txt"))
	if err != nil {
		return nil, fmt.Errorf("est: read factory serial.txt: %w", err)
	}
	serial, err := NormalizeSerial(string(serialBytes))
	if err != nil {
		return nil, fmt.Errorf("est: invalid factory serial: %w", err)
	}

	if isReenroll {
		if _, err := VerifyOperationalCredentials(OperationalVerificationOptions{
			FactoryDir:        opts.FactoryDir,
			DeviceCertsDir:    opts.DeviceCertsDir,
			OperationalCAPath: opts.OperationalCAPath,
			HostEnvironment:   opts.HostEnvironment,
			Now:               opts.Now(),
		}); err != nil {
			return nil, fmt.Errorf("est: active operational credentials failed validation: %w", err)
		}
	}

	tlsCert, err := loadClientTLSCert(opts, isReenroll)
	if err != nil {
		return nil, err
	}

	// Explicit EST server TLS trust policy: accept system WebPKI roots (e.g., Let's Encrypt)
	// and birth.ca (for private factory-PKI EST servers), while excluding operational_roots.ca
	// from EST server TLS authentication.
	serverRoots := buildESTServerTrustPool(birthCA)
	if opts.ExtraRootCAs != nil {
		// Note: ExtraRootCAs is only supplied by unit tests using httptest.NewTLSServer.
		serverRoots = opts.ExtraRootCAs
	}

	httpClient := &http.Client{
		Timeout: opts.HTTPTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS12,
				RootCAs:      serverRoots,
				Certificates: []tls.Certificate{tlsCert},
			},
		},
	}

	if !opts.SkipEgressCheck {
		if err := VerifyWANEgress(ctx, baseURL, httpClient, opts); err != nil {
			return nil, err
		}
	}

	// 1. Download candidate intermediate chain from /cacerts (never promoted to root).
	// If /cacerts returns 401/403 under Birth mTLS (e.g. server requires operational role on /cacerts),
	// defer /cacerts until immediately after /simpleenroll and authenticate with the issued operational cert.
	deferCACerts := false
	caIntermediates, caErr := fetchCACerts(ctx, baseURL, httpClient)
	if caErr != nil {
		if !isESTAuthDenied(caErr) {
			return nil, caErr
		}
		deferCACerts = true
	}

	// 2. Generate fresh operational ECDSA P-256 keypair and PKCS#10 CSR.
	opKey, opKeyPEM, err := generateOperationalKey()
	if err != nil {
		return nil, err
	}
	csrB64, err := createPKCS10Base64(serial, opKey)
	if err != nil {
		return nil, err
	}

	// 3. Call /simpleenroll or /simplereenroll (handling RFC 7030 HTTP 202 Retry-After).
	endpoint := baseURL + "/simpleenroll"
	modeName := "enroll"
	if isReenroll {
		endpoint = baseURL + "/simplereenroll"
		modeName = "reenroll"
	}
	issuedCerts, err := postESTEnroll(ctx, endpoint, csrB64, httpClient, opts)
	if err != nil {
		return nil, err
	}

	leaf, intermediates := splitLeafAndIntermediates(issuedCerts, serial, caIntermediates)
	if leaf == nil {
		return nil, errors.New("est: enrollment response did not contain a leaf end-entity certificate")
	}
	if deferCACerts {
		caIntermediates, err = fetchCACertsWithOperationalTLS(ctx, baseURL, serverRoots, opts.HTTPTimeout, leaf, intermediates, opKey)
		if err != nil {
			return nil, err
		}
		leaf, intermediates = splitLeafAndIntermediates(issuedCerts, serial, caIntermediates)
	}

	opTrust := pinnedOpTrust
	if opTrust == nil {
		opTrust, err = buildTrustBundleFromCerts(opts.HostEnvironment, caIntermediates, birthCA.Certificates)
		if err != nil {
			return nil, fmt.Errorf("est: build operational trust from /cacerts: %w", err)
		}
	}

	// 4. Validate operational credentials via Phase 1 cryptographic API before writing to disk.
	if err := ValidateCredentials(CredentialValidationOptions{
		ValidationOptions: ValidationOptions{
			Profile:        ProfileOperational,
			Leaf:           leaf,
			Intermediates:  intermediates,
			Trust:          opTrust,
			ExpectedSerial: serial,
			Now:            opts.Now(),
		},
		PrivateKey: opKey,
	}); err != nil {
		return nil, fmt.Errorf("est: issued operational certificate failed validation: %w", err)
	}

	// 5. Persist operational credentials atomically in /etc/olg/device-certs/ (never touching /etc/olg/factory).
	// If BeforeActivate is set, it runs after staging generations/<newGen> and before switching `current`.
	var beforeActivate func(newGen string) error
	if opts.BeforeActivate != nil {
		beforeActivate = func(newGen string) error {
			return opts.BeforeActivate(serial, newGen)
		}
	}
	opPEMPath, opCAPath, keyPEMPath, err := installOperationalCredentialsWithHook(opts.DeviceCertsDir, leaf, intermediates, opKeyPEM, beforeActivate)
	if err != nil {
		return nil, err
	}

	return &ESTEnrollmentResult{
		Serial:         serial,
		ESTBaseURL:     baseURL,
		Mode:           modeName,
		OperationalPEM: opPEMPath,
		OperationalCA:  opCAPath,
		PrivateKeyPath: keyPEMPath,
		NotBefore:      leaf.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:       leaf.NotAfter.UTC().Format(time.RFC3339),
	}, nil
}

func loadClientTLSCert(opts ESTClientOptions, isReenroll bool) (tls.Certificate, error) {
	var certPath, keyPath string
	if isReenroll {
		certPath = filepath.Join(opts.DeviceCertsDir, "operational.pem")
		keyPath = filepath.Join(opts.DeviceCertsDir, "key.pem")
	} else {
		certPath = filepath.Join(opts.FactoryDir, "birth.crt")
		keyPath = filepath.Join(opts.FactoryDir, "birth.key")
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("est: read mTLS cert %q: %w", certPath, err)
	}
	if isReenroll {
		caPath := filepath.Join(opts.DeviceCertsDir, "operational.ca")
		caPEM, caErr := os.ReadFile(caPath)
		if caErr != nil && !os.IsNotExist(caErr) {
			return tls.Certificate{}, fmt.Errorf("est: read mTLS CA chain %q: %w", caPath, caErr)
		}
		if len(bytes.TrimSpace(caPEM)) > 0 {
			certPEM = append(append([]byte{}, certPEM...), '\n')
			certPEM = append(certPEM, caPEM...)
		}
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("est: read mTLS key %q: %w", keyPath, err)
	}
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("est: load mTLS keypair (%s): %w", certPath, err)
	}
	return tlsCert, nil
}

func fetchCACerts(ctx context.Context, baseURL string, client *http.Client) ([]*x509.Certificate, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/cacerts", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/pkcs7-mime; smime-type=certs-only, application/pkcs7-mime")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("est: GET /cacerts failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("est: read /cacerts response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &ESTHTTPError{
			Method:     http.MethodGet,
			Endpoint:   baseURL + "/cacerts",
			StatusCode: resp.StatusCode,
			Body:       strings.TrimSpace(string(body)),
		}
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.Contains(ct, "application/pkcs7-mime") {
		return nil, fmt.Errorf("est: unexpected /cacerts Content-Type %q", resp.Header.Get("Content-Type"))
	}

	der, err := DecodeBase64Body(body)
	if err != nil {
		return nil, fmt.Errorf("est: decode /cacerts payload: %w", err)
	}
	certs, err := ParsePKCS7CertsOnly(der)
	if err != nil {
		return nil, fmt.Errorf("est: parse /cacerts PKCS#7: %w", err)
	}
	return certs, nil
}

func generateOperationalKey() (crypto.Signer, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("est: generate ECDSA P-256 key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("est: marshal PKCS#8 key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return key, pemBytes, nil
}

func createPKCS10Base64(serial string, key crypto.Signer) ([]byte, error) {
	tmpl := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:   serial,
			Organization: []string{"OpenLAN"},
		},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, fmt.Errorf("est: create PKCS#10 CSR: %w", err)
	}
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(csrDER)))
	base64.StdEncoding.Encode(encoded, csrDER)
	return encoded, nil
}

func postESTEnroll(
	ctx context.Context,
	endpoint string,
	csrB64 []byte,
	client *http.Client,
	opts ESTClientOptions,
) ([]*x509.Certificate, error) {
	const maxPolls = 5
	for attempt := 0; attempt < maxPolls; attempt++ {
		certs, err := postESTEnrollOnce(ctx, endpoint, csrB64, client, opts)
		if err == nil {
			return certs, nil
		}
		var pendingErr *ESTPendingError
		if errors.As(err, &pendingErr) {
			if sleepErr := opts.Sleep(ctx, pendingErr.RetryAfter); sleepErr != nil {
				return nil, sleepErr
			}
			continue
		}
		return nil, err
	}
	return nil, fmt.Errorf("est: %s remained in HTTP 202 pending state after %d polls", endpoint, maxPolls)
}

func parseRetryAfter(raw string, now time.Time, maxDelay time.Duration) time.Duration {
	_, d := parseRetryAfterDeadline(raw, now, maxDelay)
	return d
}

func parseRetryAfterDeadline(raw string, receiptNow time.Time, maxDelay time.Duration) (time.Time, time.Duration) {
	if receiptNow.IsZero() {
		receiptNow = time.Now().UTC()
	} else {
		receiptNow = receiptNow.UTC()
	}
	clamp := func(d time.Duration) time.Duration {
		if d < 0 {
			return 0
		}
		if maxDelay > 0 && d > maxDelay {
			return maxDelay
		}
		return d
	}

	raw = strings.TrimSpace(raw)
	if raw == "" {
		d := clamp(60 * time.Second)
		return receiptNow.Add(d), d
	}
	if secs, err := strconv.ParseInt(raw, 10, 64); err == nil && secs >= 0 {
		maxSecs := int64(math.MaxInt64 / int64(time.Second))
		var d time.Duration
		if secs > maxSecs {
			d = time.Duration(math.MaxInt64)
		} else {
			d = time.Duration(secs) * time.Second
		}
		d = clamp(d)
		return receiptNow.Add(d), d
	}
	if t, err := http.ParseTime(raw); err == nil {
		abs := t.UTC()
		d := abs.Sub(receiptNow)
		if d <= 0 {
			return receiptNow, 0
		}
		if maxDelay > 0 && d > maxDelay {
			d = maxDelay
			return receiptNow.Add(d), d
		}
		return abs, d
	}
	d := clamp(60 * time.Second)
	return receiptNow.Add(d), d
}

// ESTHTTPError represents a non-200/202 HTTP status from an EST endpoint.
type ESTHTTPError struct {
	Method     string
	Endpoint   string
	StatusCode int
	Body       string
}

func (e *ESTHTTPError) Error() string {
	method := e.Method
	if method == "" {
		method = http.MethodPost
	}
	return fmt.Sprintf("est: %s %s returned HTTP %d: %s", method, e.Endpoint, e.StatusCode, e.Body)
}

// ESTPendingError indicates the EST server returned HTTP 202 Accepted with Retry-After.
type ESTPendingError struct {
	RetryAfter time.Duration
	ReceivedAt time.Time
	NextPollAt time.Time
}

func (e *ESTPendingError) Error() string {
	return fmt.Sprintf("est: enrollment pending (HTTP 202, retry-after=%s)", e.RetryAfter)
}

func postESTEnrollOnce(
	ctx context.Context,
	endpoint string,
	csrB64 []byte,
	client *http.Client,
	opts ESTClientOptions,
) ([]*x509.Certificate, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(csrB64))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/pkcs10")
	req.Header.Set("Accept", "application/pkcs7-mime; smime-type=certs-only, application/pkcs7-mime")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("est: POST %s failed: %w", endpoint, err)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, fmt.Errorf("est: read %s response: %w", endpoint, readErr)
	}
	if resp.StatusCode == http.StatusAccepted {
		receiptNow := opts.Now().UTC()
		deadline, delay := parseRetryAfterDeadline(resp.Header.Get("Retry-After"), receiptNow, opts.MaxRetryAfter)
		return nil, &ESTPendingError{
			RetryAfter: delay,
			ReceivedAt: receiptNow,
			NextPollAt: deadline,
		}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &ESTHTTPError{
			Endpoint:   endpoint,
			StatusCode: resp.StatusCode,
			Body:       strings.TrimSpace(string(body)),
		}
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.Contains(ct, "application/pkcs7-mime") {
		return nil, fmt.Errorf("est: unexpected %s Content-Type %q", endpoint, resp.Header.Get("Content-Type"))
	}
	der, err := DecodeBase64Body(body)
	if err != nil {
		return nil, fmt.Errorf("est: decode %s payload: %w", endpoint, err)
	}
	return ParsePKCS7CertsOnly(der)
}

func isESTAuthDenied(err error) bool {
	var httpErr *ESTHTTPError
	if errors.As(err, &httpErr) {
		return httpErr.StatusCode == http.StatusUnauthorized || httpErr.StatusCode == http.StatusForbidden
	}
	return false
}

func buildESTServerTrustPool(birthCA *TrustBundle) *x509.CertPool {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if birthCA != nil {
		for _, c := range birthCA.Certificates {
			pool.AddCert(c)
		}
	}
	return pool
}

func fetchCACertsWithOperationalTLS(
	ctx context.Context,
	baseURL string,
	serverRoots *x509.CertPool,
	timeout time.Duration,
	leaf *x509.Certificate,
	intermediates []*x509.Certificate,
	opKey crypto.Signer,
) ([]*x509.Certificate, error) {
	chain := make([][]byte, 0, 1+len(intermediates))
	chain = append(chain, leaf.Raw)
	for _, ic := range intermediates {
		if ic != nil {
			chain = append(chain, ic.Raw)
		}
	}
	opClient := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    serverRoots,
				Certificates: []tls.Certificate{{
					Certificate: chain,
					PrivateKey:  opKey,
					Leaf:        leaf,
				}},
			},
		},
	}
	return fetchCACerts(ctx, baseURL, opClient)
}

func splitLeafAndIntermediates(
	issued []*x509.Certificate,
	serial string,
	caIntermediates []*x509.Certificate,
) (*x509.Certificate, []*x509.Certificate) {
	var leaf *x509.Certificate
	var ints []*x509.Certificate
	for _, c := range issued {
		if !c.IsCA && strings.EqualFold(strings.TrimSpace(c.Subject.CommonName), serial) && leaf == nil {
			leaf = c
			continue
		}
		if !c.IsCA && leaf == nil {
			leaf = c
			continue
		}
		if isTrustedCACert(c) {
			ints = append(ints, c)
		}
	}
	for _, c := range caIntermediates {
		if isTrustedCACert(c) {
			ints = append(ints, c)
		}
	}
	return leaf, ints
}

func installOperationalCredentials(
	dir string,
	leaf *x509.Certificate,
	intermediates []*x509.Certificate,
	keyPEM []byte,
) (string, string, string, error) {
	return installOperationalCredentialsWithHook(dir, leaf, intermediates, keyPEM, nil)
}

func installOperationalCredentialsWithHook(
	dir string,
	leaf *x509.Certificate,
	intermediates []*x509.Certificate,
	keyPEM []byte,
	beforeActivate func(newGen string) error,
) (string, string, string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", "", fmt.Errorf("est: mkdir %q: %w", dir, err)
	}
	generationsDir := filepath.Join(dir, "generations")
	if err := os.MkdirAll(generationsDir, 0o755); err != nil {
		return "", "", "", fmt.Errorf("est: mkdir %q: %w", generationsDir, err)
	}

	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	var caBuf bytes.Buffer
	for _, c := range intermediates {
		caBuf.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}

	// Stage the complete credential set in an isolated temporary directory first so an
	// interrupted write never mutates the active generation or mixes keys/certs.
	stageDir, err := os.MkdirTemp(generationsDir, ".staging-*")
	if err != nil {
		return "", "", "", fmt.Errorf("est: create staging generation in %q: %w", generationsDir, err)
	}
	if err := os.Chmod(stageDir, 0o755); err != nil {
		_ = os.RemoveAll(stageDir)
		return "", "", "", fmt.Errorf("est: chmod staging generation %q: %w", stageDir, err)
	}
	cleanupStage := true
	defer func() {
		if cleanupStage {
			_ = os.RemoveAll(stageDir)
		}
	}()

	if err := writeAtomicFile(filepath.Join(stageDir, "key.pem"), keyPEM, 0o600); err != nil {
		return "", "", "", err
	}
	if err := writeAtomicFile(filepath.Join(stageDir, "operational.pem"), leafPEM, 0o644); err != nil {
		return "", "", "", err
	}
	if err := writeAtomicFile(filepath.Join(stageDir, "operational.ca"), caBuf.Bytes(), 0o644); err != nil {
		return "", "", "", err
	}
	if err := syncDir(stageDir); err != nil {
		return "", "", "", err
	}

	genName := nextGenerationName(generationsDir)
	genDir := filepath.Join(generationsDir, genName)
	if err := os.Rename(stageDir, genDir); err != nil {
		return "", "", "", fmt.Errorf("est: activate generation dir %q: %w", genDir, err)
	}
	cleanupStage = false
	if err := syncDir(generationsDir); err != nil {
		return "", "", "", err
	}

	// Persist transaction journal (PREPARED) strictly BEFORE switching the active `current` symlink.
	if beforeActivate != nil {
		if err := beforeActivate(genName); err != nil {
			return "", "", "", fmt.Errorf("est: pre-activation hook failed for generation %q: %w", genName, err)
		}
	}

	// Atomically switch the `current` symlink so operational.pem, operational.ca, and key.pem
	// transition together as a single generation.
	if err := replaceSymlink(filepath.Join("generations", genName), filepath.Join(dir, "current")); err != nil {
		return "", "", "", err
	}

	opPEMPath := filepath.Join(dir, "operational.pem")
	opCAPath := filepath.Join(dir, "operational.ca")
	keyPEMPath := filepath.Join(dir, "key.pem")
	for _, link := range []struct {
		name   string
		target string
	}{
		{name: "operational.pem", target: filepath.Join("current", "operational.pem")},
		{name: "operational.ca", target: filepath.Join("current", "operational.ca")},
		{name: "key.pem", target: filepath.Join("current", "key.pem")},
		{name: "cert.pem", target: filepath.Join("current", "operational.pem")},
		{name: "ca.pem", target: filepath.Join("current", "operational.ca")},
	} {
		linkPath := filepath.Join(dir, link.name)
		if existing, err := os.Readlink(linkPath); err == nil && existing == link.target {
			continue
		}
		if err := replaceSymlink(link.target, linkPath); err != nil {
			return "", "", "", err
		}
	}
	if err := syncDir(dir); err != nil {
		return "", "", "", err
	}
	return opPEMPath, opCAPath, keyPEMPath, nil
}

func nextGenerationName(generationsDir string) string {
	entries, err := os.ReadDir(generationsDir)
	if err != nil {
		return "001"
	}
	maxGen := 0
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		if n, err := strconv.Atoi(entry.Name()); err == nil && n > maxGen {
			maxGen = n
		}
	}
	return fmt.Sprintf("%03d", maxGen+1)
}

func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("est: open dir %q for sync: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	if err := f.Sync(); err != nil {
		return fmt.Errorf("est: fsync dir %q: %w", path, err)
	}
	return nil
}

func writeAtomicFile(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".est-tmp-*")
	if err != nil {
		return fmt.Errorf("est: create temp for %q: %w", path, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("est: write temp for %q: %w", path, err)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("est: chmod %q: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("est: fsync %q: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("est: close %q: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("est: rename to %q: %w", path, err)
	}
	cleanup = false
	return nil
}

func replaceSymlink(target, linkPath string) error {
	tmpLink := linkPath + ".tmp"
	_ = os.Remove(tmpLink)
	if err := os.Symlink(target, tmpLink); err != nil {
		return fmt.Errorf("est: create symlink %q -> %q: %w", tmpLink, target, err)
	}
	if err := os.Rename(tmpLink, linkPath); err != nil {
		_ = os.Remove(tmpLink)
		return fmt.Errorf("est: activate symlink %q -> %q: %w", linkPath, target, err)
	}
	return nil
}
