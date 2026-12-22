package pki2

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	DefaultBootContextPath    = "/run/olg/boot-pki2-context.json"
	DefaultLocalStatePath     = "/run/olg/local-state.json"
	DefaultCloudStatePath     = "/run/olg/cloud-state.json"
	DefaultRebootRequiredPath = "/run/olg/reboot-required"
	DefaultLifecycleLockPath  = "/run/olg/pki2-lifecycle.lock"
	DefaultComposeFilePath    = "/opt/olg/docker-compose.yml"
	PendingEnrollFileName     = "pending-enroll.json"
)

const (
	CloudStateReady             = "CLOUD_READY"
	CloudStateEnrollmentPending = "ENROLLMENT_PENDING"
	CloudStateIsolationFailure  = "ISOLATION_FAILURE"
	CloudStateEnrollmentBlocked = "ENROLLMENT_BLOCKED"
)

var errPermanentValidation = errors.New("pki2: issued operational certificate failed validation")

// BootPKI2Context is written by startup_node.sh once local readiness is achieved.
type BootPKI2Context struct {
	BootID             string `json:"boot_id"`
	FactoryVerified    bool   `json:"factory_verified"`
	Serial             string `json:"serial"`
	IsolationConfirmed bool   `json:"isolation_confirmed"`
	ComposeFile        string `json:"compose_file"`
	FactoryDir         string `json:"factory_dir"`
	DeviceCertsDir     string `json:"device_certs_dir"`
	HostConfigPath     string `json:"host_config_path"`
	OperationalCAPath  string `json:"operational_ca_path,omitempty"`
	LocalState         string `json:"local_state"`
	UpdatedAt          string `json:"updated_at"`
}

// LocalStateRecord captures local appliance readiness independently of cloud onboarding.
type LocalStateRecord struct {
	State     string `json:"state"`
	VyOS      string `json:"vyos,omitempty"`
	NATS      string `json:"nats,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// CloudStateRecord captures cloud onboarding state independently of local readiness.
type CloudStateRecord struct {
	State      string `json:"state"`
	Serial     string `json:"serial,omitempty"`
	LastError  string `json:"last_error,omitempty"`
	NextRetry  string `json:"next_retry,omitempty"`
	Attempt    int    `json:"attempt,omitempty"`
	PendingCSR bool   `json:"pending_csr,omitempty"`
	Permanent  bool   `json:"permanent,omitempty"`
	UpdatedAt  string `json:"updated_at"`
}

// StatusReport combines local and cloud diagnostics for `pki2_client --mode status`.
type StatusReport struct {
	LocalState LocalStateRecord `json:"local"`
	CloudState CloudStateRecord `json:"cloud"`
}

// PendingEnrollState persists an in-progress HTTP 202 enrollment so the exact same
// keypair and PKCS#10 CSR are reused across polls and worker restarts.
type PendingEnrollState struct {
	Serial        string `json:"serial"`
	ESTBaseURL    string `json:"est_base_url"`
	PrivateKeyPEM []byte `json:"private_key_pem"`
	CSRB64        []byte `json:"csr_b64"`
	NextPollAt    string `json:"next_poll_at"`
	Attempt       int    `json:"attempt"`
	CreatedAt     string `json:"created_at"`
}

// LifecycleOptions configures RunLifecycle and RunLifecycleStep.
type LifecycleOptions struct {
	BootContextPath    string
	CloudStatePath     string
	LocalStatePath     string
	RebootRequiredPath string
	LifecycleLockPath  string

	ESTURL            string
	HostConfigPath    string
	FactoryDir        string
	DeviceCertsDir    string
	OperationalCAPath string
	ComposeFile       string
	HostEnvironment   Environment

	InitialBackoff    time.Duration
	MaxBackoff        time.Duration
	DockerCmdTimeout  time.Duration
	IsolationMaxWait  time.Duration
	MaxSteps          int // optional test bound; 0 means run until CLOUD_READY or ENROLLMENT_BLOCKED
	SkipEgressCheck   bool
	ExtraRootCAs      *x509.CertPool
	RouteChecker      func(expectedGateway string) error
	DNSResolver       func(ctx context.Context, host string) ([]string, error)
	Now               func() time.Time
	Sleep             func(context.Context, time.Duration) error
	VerifyIsolation   func(ctx context.Context, composeFile string) error
	StartUCentral     func(ctx context.Context, composeFile string) error
	VerifyOperational func(opts OperationalVerificationOptions) (*OperationalVerificationResult, error)
	EnrollStep        func(ctx context.Context, opts ESTClientOptions, pending *PendingEnrollState) (*ESTEnrollmentResult, *PendingEnrollState, error)
}

func (o LifecycleOptions) withDefaults() LifecycleOptions {
	if strings.TrimSpace(o.BootContextPath) == "" {
		o.BootContextPath = DefaultBootContextPath
	}
	if strings.TrimSpace(o.CloudStatePath) == "" {
		o.CloudStatePath = DefaultCloudStatePath
	}
	if strings.TrimSpace(o.LocalStatePath) == "" {
		o.LocalStatePath = DefaultLocalStatePath
	}
	if strings.TrimSpace(o.RebootRequiredPath) == "" {
		o.RebootRequiredPath = DefaultRebootRequiredPath
	}
	if strings.TrimSpace(o.LifecycleLockPath) == "" {
		o.LifecycleLockPath = DefaultLifecycleLockPath
	}
	if o.InitialBackoff <= 0 {
		o.InitialBackoff = 10 * time.Second
	}
	if o.MaxBackoff <= 0 {
		o.MaxBackoff = 60 * time.Second
	}
	if o.DockerCmdTimeout <= 0 {
		o.DockerCmdTimeout = 5 * time.Second
	}
	if o.IsolationMaxWait <= 0 {
		o.IsolationMaxWait = 15 * time.Second
	}
	if o.Now == nil {
		o.Now = func() time.Time { return time.Now().UTC() }
	}
	if o.Sleep == nil {
		o.Sleep = sleepWithContext
	}
	if o.VerifyIsolation == nil {
		o.VerifyIsolation = func(ctx context.Context, composeFile string) error {
			return verifyDockerIsolation(ctx, composeFile, o.DockerCmdTimeout, o.IsolationMaxWait, o.Now, o.Sleep)
		}
	}
	if o.StartUCentral == nil {
		o.StartUCentral = func(ctx context.Context, composeFile string) error {
			return startDockerUCentral(ctx, composeFile, 15*time.Second)
		}
	}
	if o.VerifyOperational == nil {
		o.VerifyOperational = VerifyOperationalCredentials
	}
	if o.EnrollStep == nil {
		o.EnrollStep = func(ctx context.Context, estOpts ESTClientOptions, pending *PendingEnrollState) (*ESTEnrollmentResult, *PendingEnrollState, error) {
			return runDurableEnrollStep(ctx, estOpts, pending, func() bool {
				return isResetActive(o.RebootRequiredPath) || ctx.Err() != nil
			})
		}
	}
	return o
}

// RunLifecycle executes the independent cloud-onboarding state machine until
// CLOUD_READY or permanent ENROLLMENT_BLOCKED is reached, or ctx is cancelled.
func RunLifecycle(ctx context.Context, opts LifecycleOptions) error {
	opts = opts.withDefaults()
	failureAttempt := 0
	steps := 0

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		done, wait, nextAttempt, err := runLifecycleStep(ctx, opts, failureAttempt)
		failureAttempt = nextAttempt
		steps++
		if done {
			return err
		}
		if opts.MaxSteps > 0 && steps >= opts.MaxSteps {
			return err
		}
		if wait > 0 {
			if sleepErr := opts.Sleep(ctx, wait); sleepErr != nil {
				return sleepErr
			}
		}
	}
}

// RunLifecycleStep executes a single iteration of the PKI lifecycle state machine.
func RunLifecycleStep(ctx context.Context, opts LifecycleOptions, failureAttempt int) (bool, time.Duration, int, error) {
	return runLifecycleStep(ctx, opts.withDefaults(), failureAttempt)
}

func runLifecycleStep(ctx context.Context, opts LifecycleOptions, failureAttempt int) (bool, time.Duration, int, error) {
	unlock, err := acquireFileLock(opts.LifecycleLockPath)
	if err != nil {
		return false, opts.InitialBackoff, failureAttempt + 1, err
	}
	defer unlock()

	now := opts.Now()
	if isResetActive(opts.RebootRequiredPath) {
		_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
			State:     CloudStateEnrollmentBlocked,
			LastError: "appliance reset in progress (reboot required)",
			Permanent: true,
			UpdatedAt: now.Format(time.RFC3339),
		})
		return true, 0, failureAttempt, errors.New("lifecycle: reset in progress; aborting cloud onboarding")
	}

	bootCtx, err := loadBootPKI2Context(opts.BootContextPath)
	if err != nil {
		backoff := computeBackoff(opts.InitialBackoff, opts.MaxBackoff, failureAttempt)
		_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
			State:     CloudStateEnrollmentPending,
			LastError: err.Error(),
			NextRetry: now.Add(backoff).Format(time.RFC3339),
			Attempt:   failureAttempt + 1,
			UpdatedAt: now.Format(time.RFC3339),
		})
		return false, backoff, failureAttempt + 1, err
	}

	// Merge boot context defaults with explicit CLI/option overrides.
	factoryDir := firstNonEmpty(opts.FactoryDir, bootCtx.FactoryDir, DefaultFactoryDir)
	deviceDir := firstNonEmpty(opts.DeviceCertsDir, bootCtx.DeviceCertsDir, DefaultDeviceCertsDir)
	hostCfgPath := firstNonEmpty(opts.HostConfigPath, bootCtx.HostConfigPath, DefaultRuntimeConfigPath)
	opCAPath := firstNonEmpty(opts.OperationalCAPath, bootCtx.OperationalCAPath)
	composeFile := firstNonEmpty(opts.ComposeFile, bootCtx.ComposeFile, DefaultComposeFilePath)

	if !bootCtx.FactoryVerified {
		_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
			State:     CloudStateEnrollmentBlocked,
			Serial:    bootCtx.Serial,
			LastError: "factory identity verification failed on current boot",
			Permanent: true,
			UpdatedAt: now.Format(time.RFC3339),
		})
		return true, 0, failureAttempt, errors.New("lifecycle: factory identity not verified; cloud onboarding blocked")
	}

	// F25: Always confirm cloud isolation before touching EST or uCentral.
	if err := opts.VerifyIsolation(ctx, composeFile); err != nil {
		backoff := computeBackoff(opts.InitialBackoff, opts.MaxBackoff, failureAttempt)
		_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
			State:     CloudStateIsolationFailure,
			Serial:    bootCtx.Serial,
			LastError: err.Error(),
			NextRetry: now.Add(backoff).Format(time.RFC3339),
			Attempt:   failureAttempt + 1,
			UpdatedAt: now.Format(time.RFC3339),
		})
		return false, backoff, failureAttempt + 1, err
	}

	// F52 #4: Reuse valid existing operational credentials (and consumer paths) without contacting EST.
	if err := verifyInstalledOperationalAndConsumerPaths(opts, factoryDir, deviceDir, opCAPath, now); err == nil {
		_ = os.Remove(filepath.Join(deviceDir, PendingEnrollFileName))
		if isResetActive(opts.RebootRequiredPath) || ctx.Err() != nil {
			return true, 0, failureAttempt, errors.New("lifecycle: reset or cancellation before starting ucentral-client")
		}
		if err := opts.StartUCentral(ctx, composeFile); err != nil {
			backoff := computeBackoff(opts.InitialBackoff, opts.MaxBackoff, failureAttempt)
			_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
				State:     CloudStateEnrollmentPending,
				Serial:    bootCtx.Serial,
				LastError: fmt.Sprintf("start ucentral-client: %v", err),
				NextRetry: now.Add(backoff).Format(time.RFC3339),
				Attempt:   failureAttempt + 1,
				UpdatedAt: now.Format(time.RFC3339),
			})
			return false, backoff, failureAttempt + 1, err
		}
		_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
			State:     CloudStateReady,
			Serial:    bootCtx.Serial,
			UpdatedAt: now.Format(time.RFC3339),
		})
		return true, 0, 0, nil
	}

	// Load durable HTTP 202 pending state (if any) so we preserve the same CSR & Retry-After.
	pendingPath := filepath.Join(deviceDir, PendingEnrollFileName)
	pending, _ := loadPendingEnrollState(pendingPath)
	if pending != nil && pending.Serial != bootCtx.Serial {
		_ = os.Remove(pendingPath)
		pending = nil
	}
	if pending != nil && pending.NextPollAt != "" {
		if nextPoll, parseErr := time.Parse(time.RFC3339, pending.NextPollAt); parseErr == nil && now.Before(nextPoll) {
			wait := nextPoll.Sub(now)
			_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
				State:      CloudStateEnrollmentPending,
				Serial:     bootCtx.Serial,
				LastError:  "EST HTTP 202 pending Retry-After",
				NextRetry:  nextPoll.UTC().Format(time.RFC3339),
				Attempt:    pending.Attempt,
				PendingCSR: true,
				UpdatedAt:  now.Format(time.RFC3339),
			})
			return false, wait, failureAttempt, nil
		}
	}

	estOpts := ESTClientOptions{
		ESTURL:            opts.ESTURL,
		HostConfigPath:    hostCfgPath,
		FactoryDir:        factoryDir,
		DeviceCertsDir:    deviceDir,
		OperationalCAPath: opCAPath,
		HostEnvironment:   opts.HostEnvironment,
		SkipEgressCheck:   opts.SkipEgressCheck,
		ExtraRootCAs:      opts.ExtraRootCAs,
		RouteChecker:      opts.RouteChecker,
		DNSResolver:       opts.DNSResolver,
		Now:               opts.Now,
		Sleep:             opts.Sleep,
	}

	_, nextPending, err := opts.EnrollStep(ctx, estOpts, pending)
	if err != nil {
		var pendingErr *ESTPendingError
		if errors.As(err, &pendingErr) {
			if nextPending != nil {
				nextPending.NextPollAt = now.Add(pendingErr.RetryAfter).UTC().Format(time.RFC3339)
				_ = savePendingEnrollState(pendingPath, nextPending)
			}
			_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
				State:      CloudStateEnrollmentPending,
				Serial:     bootCtx.Serial,
				LastError:  pendingErr.Error(),
				NextRetry:  now.Add(pendingErr.RetryAfter).UTC().Format(time.RFC3339),
				Attempt:    pendingAttempt(nextPending),
				PendingCSR: true,
				UpdatedAt:  now.Format(time.RFC3339),
			})
			return false, pendingErr.RetryAfter, 0, nil
		}

		if IsPermanentESTError(err) {
			_ = os.Remove(pendingPath)
			_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
				State:     CloudStateEnrollmentBlocked,
				Serial:    bootCtx.Serial,
				LastError: err.Error(),
				Permanent: true,
				UpdatedAt: now.Format(time.RFC3339),
			})
			return true, 0, failureAttempt, err
		}

		// Transient error (WAN/DNS/503/timeout): preserve pending CSR if any and retry with backoff.
		if nextPending != nil {
			_ = savePendingEnrollState(pendingPath, nextPending)
		}
		backoff := computeBackoff(opts.InitialBackoff, opts.MaxBackoff, failureAttempt)
		_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
			State:      CloudStateEnrollmentPending,
			Serial:     bootCtx.Serial,
			LastError:  err.Error(),
			NextRetry:  now.Add(backoff).UTC().Format(time.RFC3339),
			Attempt:    failureAttempt + 1,
			PendingCSR: nextPending != nil,
			UpdatedAt:  now.Format(time.RFC3339),
		})
		return false, backoff, failureAttempt + 1, err
	}

	_ = os.Remove(pendingPath)

	// Guard against reset/cancellation arriving while EST HTTP request was in flight.
	if isResetActive(opts.RebootRequiredPath) || ctx.Err() != nil {
		return true, 0, failureAttempt, errors.New("lifecycle: reset or cancellation after EST enrollment; refusing to start ucentral-client")
	}
	latestCtx, ctxErr := loadBootPKI2Context(opts.BootContextPath)
	if ctxErr != nil || latestCtx.BootID != bootCtx.BootID || !latestCtx.FactoryVerified {
		return true, 0, failureAttempt, errors.New("lifecycle: boot context changed or invalidated during EST enrollment")
	}

	// Revalidate the installed active credential set and consumer paths from disk before starting ucentral-client.
	if err := verifyInstalledOperationalAndConsumerPaths(opts, factoryDir, deviceDir, opCAPath, opts.Now()); err != nil {
		_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
			State:     CloudStateEnrollmentBlocked,
			Serial:    bootCtx.Serial,
			LastError: fmt.Sprintf("installed operational credential verification failed: %v", err),
			Permanent: true,
			UpdatedAt: opts.Now().Format(time.RFC3339),
		})
		return true, 0, failureAttempt, fmt.Errorf("%w: %v", errPermanentValidation, err)
	}

	if err := opts.StartUCentral(ctx, composeFile); err != nil {
		backoff := computeBackoff(opts.InitialBackoff, opts.MaxBackoff, failureAttempt)
		_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
			State:     CloudStateEnrollmentPending,
			Serial:    bootCtx.Serial,
			LastError: fmt.Sprintf("start ucentral-client: %v", err),
			NextRetry: now.Add(backoff).UTC().Format(time.RFC3339),
			Attempt:   failureAttempt + 1,
			UpdatedAt: now.Format(time.RFC3339),
		})
		return false, backoff, failureAttempt + 1, err
	}

	_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
		State:     CloudStateReady,
		Serial:    bootCtx.Serial,
		UpdatedAt: now.Format(time.RFC3339),
	})
	return true, 0, 0, nil
}

// IsPermanentESTError classifies non-retryable EST/validation failures that require
// operator or server correction before retrying.
func IsPermanentESTError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errPermanentValidation) {
		return true
	}
	var httpErr *ESTHTTPError
	if errors.As(err, &httpErr) {
		switch httpErr.StatusCode {
		case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
			return true
		}
	}
	return false
}

func runDurableEnrollStep(
	ctx context.Context,
	opts ESTClientOptions,
	pending *PendingEnrollState,
	aborted func() bool,
) (*ESTEnrollmentResult, *PendingEnrollState, error) {
	opts = opts.withDefaults()

	baseURL, err := ResolveESTBaseURL(opts.ESTURL, opts.HostConfigPath)
	if err != nil {
		return nil, pending, err
	}
	birthCA, err := LoadCABundle(filepath.Join(opts.FactoryDir, "birth.ca"), opts.HostEnvironment)
	if err != nil {
		return nil, pending, fmt.Errorf("est: load factory birth.ca: %w", err)
	}
	pinnedOpTrust, err := loadPinnedOperationalTrust(opts.OperationalCAPath, opts.HostEnvironment)
	if err != nil {
		return nil, pending, fmt.Errorf("est: %w", err)
	}
	serialBytes, err := os.ReadFile(filepath.Join(opts.FactoryDir, "serial.txt"))
	if err != nil {
		return nil, pending, fmt.Errorf("est: read factory serial.txt: %w", err)
	}
	serial, err := NormalizeSerial(string(serialBytes))
	if err != nil {
		return nil, pending, fmt.Errorf("est: invalid factory serial: %w", err)
	}

	tlsCert, err := loadClientTLSCert(opts, false)
	if err != nil {
		return nil, pending, err
	}

	serverRoots := x509.NewCertPool()
	for _, c := range birthCA.Certificates {
		serverRoots.AddCert(c)
	}
	if opts.ExtraRootCAs != nil {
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
			return nil, pending, err
		}
	}

	caIntermediates, err := fetchCACerts(ctx, baseURL, httpClient)
	if err != nil {
		return nil, pending, err
	}

	var opKey crypto.Signer
	var opKeyPEM []byte
	var csrB64 []byte
	var nextPending *PendingEnrollState

	if pending != nil && len(pending.PrivateKeyPEM) > 0 && len(pending.CSRB64) > 0 && pending.ESTBaseURL == baseURL {
		parsedKey, keyErr := ParsePrivateKeyPEM(pending.PrivateKeyPEM)
		if keyErr == nil {
			opKey = parsedKey
			opKeyPEM = pending.PrivateKeyPEM
			csrB64 = pending.CSRB64
			nextPending = &PendingEnrollState{
				Serial:        serial,
				ESTBaseURL:    baseURL,
				PrivateKeyPEM: opKeyPEM,
				CSRB64:        csrB64,
				Attempt:       pending.Attempt + 1,
				CreatedAt:     pending.CreatedAt,
			}
		}
	}
	if opKey == nil {
		opKey, opKeyPEM, err = generateOperationalKey()
		if err != nil {
			return nil, pending, err
		}
		csrB64, err = createPKCS10Base64(serial, opKey)
		if err != nil {
			return nil, pending, err
		}
		nextPending = &PendingEnrollState{
			Serial:        serial,
			ESTBaseURL:    baseURL,
			PrivateKeyPEM: opKeyPEM,
			CSRB64:        csrB64,
			Attempt:       1,
			CreatedAt:     opts.Now().UTC().Format(time.RFC3339),
		}
	}

	issuedCerts, err := postESTEnrollOnce(ctx, baseURL+"/simpleenroll", csrB64, httpClient, opts)
	if err != nil {
		return nil, nextPending, err
	}

	leaf, intermediates := splitLeafAndIntermediates(issuedCerts, serial, caIntermediates)
	if leaf == nil {
		return nil, nextPending, fmt.Errorf("%w: enrollment response did not contain a leaf end-entity certificate", errPermanentValidation)
	}

	opTrust := pinnedOpTrust
	if opTrust == nil {
		opTrust, err = buildTrustBundleFromCerts(opts.HostEnvironment, caIntermediates, birthCA.Certificates)
		if err != nil {
			return nil, nextPending, fmt.Errorf("%w: %v", errPermanentValidation, err)
		}
	}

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
		return nil, nextPending, fmt.Errorf("%w: %v", errPermanentValidation, err)
	}

	if aborted != nil && aborted() {
		return nil, nil, errors.New("lifecycle: aborted before installing operational credentials")
	}

	opPEMPath, opCAPath, keyPEMPath, err := installOperationalCredentials(opts.DeviceCertsDir, leaf, intermediates, opKeyPEM)
	if err != nil {
		return nil, nextPending, err
	}

	return &ESTEnrollmentResult{
		Serial:         serial,
		ESTBaseURL:     baseURL,
		Mode:           "enroll",
		OperationalPEM: opPEMPath,
		OperationalCA:  opCAPath,
		PrivateKeyPath: keyPEMPath,
		NotBefore:      leaf.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:       leaf.NotAfter.UTC().Format(time.RFC3339),
	}, nil, nil
}

// LoadStatusReport reads the separated local and cloud diagnostic states.
func LoadStatusReport(localPath, cloudPath string) (*StatusReport, error) {
	if strings.TrimSpace(localPath) == "" {
		localPath = DefaultLocalStatePath
	}
	if strings.TrimSpace(cloudPath) == "" {
		cloudPath = DefaultCloudStatePath
	}
	rep := &StatusReport{
		LocalState: LocalStateRecord{State: "UNKNOWN"},
		CloudState: CloudStateRecord{State: "UNKNOWN"},
	}
	if data, err := os.ReadFile(localPath); err == nil {
		_ = json.Unmarshal(data, &rep.LocalState)
	}
	if data, err := os.ReadFile(cloudPath); err == nil {
		_ = json.Unmarshal(data, &rep.CloudState)
	}
	return rep, nil
}

func verifyDockerIsolation(
	ctx context.Context,
	composeFile string,
	cmdTimeout, maxWait time.Duration,
	now func() time.Time,
	sleep func(context.Context, time.Duration) error,
) error {
	if strings.TrimSpace(composeFile) == "" {
		return errors.New("ISOLATION_FAILURE: compose file path is empty")
	}
	if _, err := os.Stat(composeFile); err != nil {
		return fmt.Errorf("ISOLATION_FAILURE: compose file %q unavailable: %w", composeFile, err)
	}

	deadline := now().Add(maxWait)
	for attempt := 1; attempt <= 3; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if now().After(deadline) {
			break
		}

		stopCtx, cancelStop := context.WithTimeout(ctx, cmdTimeout)
		stopErr := exec.CommandContext(stopCtx, "docker", "compose", "-f", composeFile, "stop", "ucentral-client").Run()
		cancelStop()
		if stopErr != nil && attempt > 1 {
			killCtx, cancelKill := context.WithTimeout(ctx, cmdTimeout)
			_ = exec.CommandContext(killCtx, "docker", "compose", "-f", composeFile, "kill", "ucentral-client").Run()
			cancelKill()
		}

		psCtx, cancelPS := context.WithTimeout(ctx, cmdTimeout)
		out, psErr := exec.CommandContext(psCtx, "docker", "compose", "-f", composeFile, "ps", "-q", "--status", "running", "ucentral-client").Output()
		cancelPS()

		if psErr == nil && strings.TrimSpace(string(out)) == "" {
			return nil
		}
		if attempt < 3 && now().Before(deadline) {
			_ = sleep(ctx, time.Second)
		}
	}
	return errors.New("ISOLATION_FAILURE: unable to confirm ucentral-client is stopped")
}

func startDockerUCentral(ctx context.Context, composeFile string, cmdTimeout time.Duration) error {
	cmdCtx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, "docker", "compose", "-f", composeFile, "up", "-d", "ucentral-client").CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker compose up ucentral-client: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func acquireFileLock(lockPath string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lifecycle: another PKI lifecycle worker is already active: %w", err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func isResetActive(rebootRequiredPath string) bool {
	_, err := os.Stat(rebootRequiredPath)
	return err == nil
}

func loadBootPKI2Context(path string) (*BootPKI2Context, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read boot PKI2 context %q: %w", path, err)
	}
	var out BootPKI2Context
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("parse boot PKI2 context %q: %w", path, err)
	}
	return &out, nil
}

func writeCloudState(path string, rec CloudStateRecord) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicFile(path, append(data, '\n'), 0o644)
}

func loadPendingEnrollState(path string) (*PendingEnrollState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st PendingEnrollState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func savePendingEnrollState(path string, st *PendingEnrollState) error {
	if st == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicFile(path, append(data, '\n'), 0o600)
}

func computeBackoff(initial, max time.Duration, attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	d := initial
	for i := 0; i < attempt && d < max; i++ {
		d *= 2
	}
	if d > max {
		return max
	}
	return d
}

func pendingAttempt(p *PendingEnrollState) int {
	if p == nil {
		return 0
	}
	return p.Attempt
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func verifyInstalledOperationalAndConsumerPaths(
	opts LifecycleOptions,
	factoryDir, deviceDir, opCAPath string,
	now time.Time,
) error {
	if _, err := opts.VerifyOperational(OperationalVerificationOptions{
		FactoryDir:        factoryDir,
		DeviceCertsDir:    deviceDir,
		OperationalCAPath: opCAPath,
		HostEnvironment:   opts.HostEnvironment,
		Now:               now,
	}); err != nil {
		return err
	}
	for _, name := range []string{"cert.pem", "ca.pem", "key.pem"} {
		p := filepath.Join(deviceDir, name)
		data, err := os.ReadFile(p)
		if err != nil {
			return fmt.Errorf("consumer path %q unreadable: %w", p, err)
		}
		if len(bytes.TrimSpace(data)) == 0 {
			return fmt.Errorf("consumer path %q is empty", p)
		}
	}
	return nil
}
