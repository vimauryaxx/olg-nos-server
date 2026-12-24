package pki2

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

var errDiscoveryDeferredByLifecycle = errors.New("discovery deferred: lifecycle authorization not ready")

// DiscoveryState represents the 5-state Cloud Discovery FSM (REQ-DISC-01).
type DiscoveryState string

const (
	DiscoveryStateDiscover   DiscoveryState = "DISCOVER"
	DiscoveryStateValidating DiscoveryState = "VALIDATING"
	DiscoveryStateOnline     DiscoveryState = "ONLINE"
	DiscoveryStateOffline    DiscoveryState = "OFFLINE"
	DiscoveryStateOrphan     DiscoveryState = "ORPHAN"
)

const (
	DefaultDiscoveryStatePath  = "/run/olg/discovery.state.json"
	DefaultDiscoveryCredsPath  = "/etc/olg/client/discovery.creds"
	DefaultNATSServerURL       = "tls://127.0.0.1:4222"
	DefaultNATSCAPath          = "/opt/olg/config/certs/ca.crt"
	DefaultFlashGatewayPath    = "/etc/olg/gateway.flash"
	DefaultImageDetailsPath    = "/etc/olg/image_details.json"
	DefaultLocalControllerFQDN = "openwifi.wlan.local:15002"
	DefaultUCentralPort        = "15002"
	DefaultClientConfigPath    = "/etc/olg/client/config.json"
	DefaultDiscoveryBucket     = "discovery_state"
	DefaultDiscoveryLeaseKey   = "wan_dhcp"
	DefaultValidateTimeout     = 120 * time.Second
	DefaultOfflineTimeout      = 4 * time.Hour
)

// WANDHCPLease mirrors the JSON payload published by vyos-nats-agent to NATS KV `discovery_state.wan_dhcp`.
type WANDHCPLease struct {
	EventType   string `json:"event_type"`
	LeaseIP     string `json:"lease_ip"`
	LeaseExpiry int64  `json:"lease_expiry"`
	Option138   string `json:"option_138,omitempty"`
	Option224   string `json:"option_224,omitempty"`
	Timestamp   int64  `json:"timestamp"`
}

// DiscoveryCandidate describes a resolved controller candidate.
type DiscoveryCandidate struct {
	Source   string `json:"source"`
	Endpoint string `json:"endpoint"`
}

// DiscoveryStateRecord persists the Phase 5 FSM state to discovery.state.json.
type DiscoveryStateRecord struct {
	State               DiscoveryState      `json:"state"`
	Candidate           *DiscoveryCandidate `json:"candidate,omitempty"`
	LastError           string              `json:"last_error,omitempty"`
	ESTBootstrapPending bool                `json:"est_bootstrap_pending,omitempty"`
	ValidatingSince     string              `json:"validating_since,omitempty"`
	OfflineSince        string              `json:"offline_since,omitempty"`
	LastLeaseOption138  string              `json:"last_lease_option_138,omitempty"`
	LastLeaseOption224  string              `json:"last_lease_option_224,omitempty"`
	LastLeaseExpiry     int64               `json:"last_lease_expiry,omitempty"`
	PendingClear        bool                `json:"pending_clear,omitempty"`
	AttemptedCandidates []string            `json:"attempted_candidates,omitempty"`
	UpdatedAt           string              `json:"updated_at"`
}

// DiscoveryOptions configures Phase 5 cloud discovery and FSM execution.
type DiscoveryOptions struct {
	Serial                 string
	HostEnvironment        string
	DiscoveryStatePath     string
	NATSServerURL          string
	DiscoveryCredsPath     string
	NATSCAPath             string
	FlashGatewayPath       string
	ImageDetailsPath       string
	LocalFQDN              string
	CDSBaseURL             string
	DeviceCertsDir         string
	FactoryDir             string
	OperationalCAPath      string
	ClientConfigPath       string
	ComposeFile            string
	ValidateTimeout        time.Duration
	OfflineTimeout         time.Duration
	ExtraRootCAs           *x509.CertPool
	Now                    func() time.Time
	DNSResolver            func(ctx context.Context, host string) ([]string, error)
	ReadDHCPLease          func(ctx context.Context) (*WANDHCPLease, error)
	VerifyOperationalCreds func(now time.Time) error
	QueryCDS               func(ctx context.Context, serial string) (string, error)
	ApplyCandidate         func(ctx context.Context, candidate DiscoveryCandidate) error
	ClearCandidate         func(ctx context.Context) error
	CheckControllerOnline  func(ctx context.Context, candidate DiscoveryCandidate) (bool, error)
}

func (o DiscoveryOptions) withDefaults() DiscoveryOptions {
	if strings.TrimSpace(o.DiscoveryStatePath) == "" {
		o.DiscoveryStatePath = DefaultDiscoveryStatePath
	}
	if strings.TrimSpace(o.NATSServerURL) == "" {
		o.NATSServerURL = DefaultNATSServerURL
	}
	if strings.TrimSpace(o.DiscoveryCredsPath) == "" {
		o.DiscoveryCredsPath = DefaultDiscoveryCredsPath
	}
	if strings.TrimSpace(o.NATSCAPath) == "" {
		o.NATSCAPath = DefaultNATSCAPath
	}
	if strings.TrimSpace(o.FlashGatewayPath) == "" {
		o.FlashGatewayPath = DefaultFlashGatewayPath
	}
	if strings.TrimSpace(o.ImageDetailsPath) == "" {
		o.ImageDetailsPath = DefaultImageDetailsPath
	}
	if strings.TrimSpace(o.LocalFQDN) == "" {
		o.LocalFQDN = DefaultLocalControllerFQDN
	}
	if strings.TrimSpace(o.DeviceCertsDir) == "" {
		o.DeviceCertsDir = DefaultDeviceCertsDir
	}
	if strings.TrimSpace(o.FactoryDir) == "" {
		o.FactoryDir = DefaultFactoryDir
	}
	if strings.TrimSpace(o.ClientConfigPath) == "" {
		o.ClientConfigPath = DefaultClientConfigPath
	}
	if strings.TrimSpace(o.ComposeFile) == "" {
		o.ComposeFile = DefaultComposeFilePath
	}
	if o.ValidateTimeout <= 0 {
		o.ValidateTimeout = DefaultValidateTimeout
	}
	if o.OfflineTimeout <= 0 {
		o.OfflineTimeout = DefaultOfflineTimeout
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.DNSResolver == nil {
		o.DNSResolver = func(ctx context.Context, host string) ([]string, error) {
			return net.DefaultResolver.LookupHost(ctx, host)
		}
	}
	if o.ReadDHCPLease == nil {
		o.ReadDHCPLease = func(ctx context.Context) (*WANDHCPLease, error) {
			return FetchNATSBufferedDHCPLease(ctx, o.NATSServerURL, o.DiscoveryCredsPath, o.NATSCAPath)
		}
	}
	if o.VerifyOperationalCreds == nil {
		o.VerifyOperationalCreds = func(now time.Time) error {
			res, err := VerifyOperationalCredentials(OperationalVerificationOptions{
				FactoryDir:        o.FactoryDir,
				DeviceCertsDir:    o.DeviceCertsDir,
				OperationalCAPath: o.OperationalCAPath,
				HostEnvironment:   Environment(o.HostEnvironment),
				Now:               now,
			})
			if err != nil {
				return err
			}
			if strings.TrimSpace(o.Serial) != "" && res != nil && !strings.EqualFold(strings.TrimSpace(res.Serial), strings.TrimSpace(o.Serial)) {
				return fmt.Errorf("operational cert serial %q does not match %q", res.Serial, o.Serial)
			}
			return nil
		}
	}
	if o.QueryCDS == nil {
		o.QueryCDS = func(ctx context.Context, serial string) (string, error) {
			return queryCDSWithOperationalMTLS(ctx, o, serial)
		}
	}
	return o
}

// ValidateWANDHCPLease enforces REQ-OLG-DISC-05.1 lease lifecycle and freshness checks.
func ValidateWANDHCPLease(lease *WANDHCPLease, now time.Time) error {
	if lease == nil {
		return errors.New("discovery: dhcp lease is nil")
	}
	switch strings.ToUpper(strings.TrimSpace(lease.EventType)) {
	case "BOUND", "RENEW", "REBIND":
	case "EXPIRE", "RELEASE":
		return fmt.Errorf("discovery: dhcp lease released/expired (%s)", lease.EventType)
	default:
		return fmt.Errorf("discovery: unsupported dhcp event_type %q", lease.EventType)
	}
	if lease.Timestamp <= 0 || lease.LeaseExpiry <= 0 {
		return errors.New("discovery: dhcp lease missing timestamp or lease_expiry")
	}
	nowUnix := now.UTC().Unix()
	if nowUnix < lease.Timestamp || nowUnix >= lease.LeaseExpiry {
		return fmt.Errorf("discovery: dhcp lease stale or expired (now=%d, ts=%d, expiry=%d)", nowUnix, lease.Timestamp, lease.LeaseExpiry)
	}
	return nil
}

// FetchNATSBufferedDHCPLease reads `wan_dhcp` from the `discovery_state` NATS JetStream KV bucket.
func FetchNATSBufferedDHCPLease(ctx context.Context, serverURL, credsPath, caPath string) (*WANDHCPLease, error) {
	opts := []nats.Option{
		nats.UserCredentials(credsPath),
		nats.Timeout(5 * time.Second),
	}
	if strings.TrimSpace(caPath) != "" {
		caPEM, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("read NATS CA %q: %w", caPath, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("parse NATS CA %q", caPath)
		}
		opts = append(opts, nats.Secure(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}))
	}
	nc, err := nats.Connect(serverURL, opts...)
	if err != nil {
		return nil, fmt.Errorf("connect NATS %s: %w", serverURL, err)
	}
	defer nc.Close()

	js, err := jetstream.New(nc)
	if err != nil {
		return nil, fmt.Errorf("init jetstream: %w", err)
	}
	kv, err := js.KeyValue(ctx, DefaultDiscoveryBucket)
	if err != nil {
		return nil, fmt.Errorf("open KV bucket %s: %w", DefaultDiscoveryBucket, err)
	}
	entry, err := kv.Get(ctx, DefaultDiscoveryLeaseKey)
	if err != nil {
		if errors.Is(err, jetstream.ErrKeyNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("get %s.%s: %w", DefaultDiscoveryBucket, DefaultDiscoveryLeaseKey, err)
	}
	var lease WANDHCPLease
	if err := json.Unmarshal(entry.Value(), &lease); err != nil {
		return nil, fmt.Errorf("decode %s.%s: %w", DefaultDiscoveryBucket, DefaultDiscoveryLeaseKey, err)
	}
	return &lease, nil
}

// ValidateEndpointTLSConfig enforces strict TLS 1.2+ certificate and hostname/IP SAN verification.
func ValidateEndpointTLSConfig(candidate DiscoveryCandidate, serverCAs *x509.CertPool) (*tls.Config, error) {
	_, host, err := normalizeCandidateURL(candidate.Endpoint)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		RootCAs:    serverCAs,
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}, nil
}

// ResolveDiscoveryCandidates evaluates discovery sources in strict REQ-DISC-02 / REQ-OLG-DISC-05.2 priority.
func ResolveDiscoveryCandidates(ctx context.Context, opts DiscoveryOptions) ([]DiscoveryCandidate, bool, *WANDHCPLease, error) {
	cands, estPending, lease, _, err := resolveDiscoveryCandidatesWithLeaseStatus(ctx, opts, true)
	return cands, estPending, lease, err
}

func resolveDiscoveryCandidatesWithLeaseStatus(ctx context.Context, opts DiscoveryOptions, includeCDS bool) ([]DiscoveryCandidate, bool, *WANDHCPLease, error, error) {
	opts = opts.withDefaults()
	now := opts.Now().UTC()
	var candidates []DiscoveryCandidate
	var validLease *WANDHCPLease
	var leaseReadErr error

	appendIfValid := func(c DiscoveryCandidate) {
		normalized, _, err := normalizeCandidateURL(c.Endpoint)
		if err != nil {
			return
		}
		c.Endpoint = normalized
		candidates = append(candidates, c)
	}

	// 1. DHCP Options 224 / 138 via NATS KV discovery_state.
	// Distinguish valid active lease, confirmed absence/withdrawal/expiry (leaseReadErr==nil, validLease==nil),
	// and transient KV read failure (leaseReadErr!=nil).
	lease, rErr := opts.ReadDHCPLease(ctx)
	if rErr != nil {
		leaseReadErr = rErr
	} else if lease != nil && ValidateWANDHCPLease(lease, now) == nil {
		validLease = lease
		if ep := strings.TrimSpace(lease.Option224); ep != "" {
			appendIfValid(DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: ep})
		}
		if ep := strings.TrimSpace(lease.Option138); ep != "" {
			appendIfValid(DiscoveryCandidate{Source: "dhcp_option_138", Endpoint: ep})
		}
	}

	// 2. Static Flash Gateway (/etc/olg/gateway.flash or cloud_gateway_url in image_details.json).
	if ep := readStaticFlashGateway(opts.FlashGatewayPath, opts.ImageDetailsPath); ep != "" {
		appendIfValid(DiscoveryCandidate{Source: "flash_gateway", Endpoint: ep})
	}

	// 3. Standard Local FQDN (openwifi.wlan.local:15002).
	if fqdn := strings.TrimSpace(opts.LocalFQDN); fqdn != "" {
		if _, host, err := normalizeCandidateURL(fqdn); err == nil {
			if addrs, err := opts.DNSResolver(ctx, host); err == nil && len(addrs) > 0 {
				appendIfValid(DiscoveryCandidate{Source: "local_fqdn", Endpoint: fqdn})
			}
		}
	}

	// 4. Cloud Discovery Service (CDS) Redirector — strictly gated on valid operational credentials.
	if !includeCDS {
		return candidates, false, validLease, leaseReadErr, nil
	}
	if err := opts.VerifyOperationalCreds(now); err != nil {
		// EST_BOOTSTRAP_PENDING: operational credentials absent/invalid; block CDS queries completely.
		return candidates, true, validLease, leaseReadErr, nil
	}

	if cdsEP, err := opts.QueryCDS(ctx, opts.Serial); err != nil {
		return candidates, false, validLease, leaseReadErr, fmt.Errorf("CDS query failed: %w", err)
	} else if strings.TrimSpace(cdsEP) != "" {
		appendIfValid(DiscoveryCandidate{Source: "cds", Endpoint: strings.TrimSpace(cdsEP)})
	}
	return candidates, false, validLease, leaseReadErr, nil
}

// StepDiscoveryFSM advances the 5-state discovery FSM by one step and persists discovery.state.json.
func StepDiscoveryFSM(ctx context.Context, opts DiscoveryOptions, rec *DiscoveryStateRecord) (*DiscoveryStateRecord, error) {
	opts = opts.withDefaults()
	now := opts.Now().UTC()
	if rec == nil {
		rec = &DiscoveryStateRecord{State: DiscoveryStateDiscover}
	}
	next := *rec
	next.UpdatedAt = now.Format(time.RFC3339)

	// Resolve local candidates only first so healthy ONLINE/VALIDATING/local-selected states
	// never hammer CDS every poll tick. CDS is queried lazily only in DISCOVER/ORPHAN after all
	// higher-priority local candidates are absent or exhausted.
	candidates, estPending, lease, leaseReadErr, err := resolveDiscoveryCandidatesWithLeaseStatus(ctx, opts, false)
	next.ESTBootstrapPending = estPending
	if err != nil {
		next.LastError = err.Error()
	}

	purgedDHCP := false
	purgeActiveDHCP := func() {
		next.LastLeaseOption138 = ""
		next.LastLeaseOption224 = ""
		next.LastLeaseExpiry = 0
		next.AttemptedCandidates = nil
		if next.Candidate != nil && (next.Candidate.Source == "dhcp_option_138" || next.Candidate.Source == "dhcp_option_224") {
			purgedDHCP = true
			next.PendingClear = true
			next.State = DiscoveryStateDiscover
			next.Candidate = nil
			next.OfflineSince = ""
			next.ValidatingSince = ""
		}
	}

	// Detect changed DHCP Option 138/224 endpoint, transient KV read errors, or confirmed withdrawal/expiry.
	if lease != nil {
		next.LastLeaseExpiry = lease.LeaseExpiry
		if lease.Option138 != rec.LastLeaseOption138 || lease.Option224 != rec.LastLeaseOption224 {
			next.LastLeaseOption138 = lease.Option138
			next.LastLeaseOption224 = lease.Option224
			next.AttemptedCandidates = nil
			if next.State == DiscoveryStateValidating || next.State == DiscoveryStateOnline || next.State == DiscoveryStateOffline {
				next.State = DiscoveryStateDiscover
				next.Candidate = nil
				next.OfflineSince = ""
				next.ValidatingSince = ""
			}
		}
	} else if leaseReadErr != nil {
		// Transient NATS KV read error: retain the active DHCP lease until its original expiry
		// without extending LastLeaseExpiry. Purge only if that original expiry has passed.
		if rec.LastLeaseExpiry > 0 && now.Unix() >= rec.LastLeaseExpiry {
			purgeActiveDHCP()
		} else if next.LastError == "" {
			next.LastError = fmt.Sprintf("transient DHCP KV read error (retaining active lease): %v", leaseReadErr)
		}
	} else if rec.LastLeaseOption138 != "" || rec.LastLeaseOption224 != "" || rec.LastLeaseExpiry != 0 {
		// Confirmed withdrawal (EXPIRE/RELEASE), missing key, or expired lease: purge DHCP candidate.
		purgeActiveDHCP()
	}

	switch next.State {
	case DiscoveryStateDiscover, DiscoveryStateOrphan:
		// Check whether any local candidate has not yet been attempted in this cycle.
		hasUnattemptedLocal := false
		if len(candidates) > 0 {
			seen := make(map[string]struct{}, len(next.AttemptedCandidates))
			for _, k := range next.AttemptedCandidates {
				seen[k] = struct{}{}
			}
			for _, c := range candidates {
				if _, ok := seen[candidateKey(c)]; !ok {
					hasUnattemptedLocal = true
					break
				}
			}
		}
		if !hasUnattemptedLocal {
			if vErr := opts.VerifyOperationalCreds(now); vErr != nil {
				estPending = true
				next.ESTBootstrapPending = true
			} else if cdsEP, qErr := opts.QueryCDS(ctx, opts.Serial); qErr != nil {
				err = fmt.Errorf("CDS query failed: %w", qErr)
				next.LastError = err.Error()
			} else if strings.TrimSpace(cdsEP) != "" {
				if normalized, _, nErr := normalizeCandidateURL(strings.TrimSpace(cdsEP)); nErr == nil {
					candidates = append(candidates, DiscoveryCandidate{Source: "cds", Endpoint: normalized})
				}
			}
		}
		if len(candidates) == 0 {
			next.State = DiscoveryStateDiscover
			next.AttemptedCandidates = nil
			if (purgedDHCP || next.PendingClear) && opts.ClearCandidate != nil {
				if clearErr := opts.ClearCandidate(ctx); clearErr != nil {
					next.PendingClear = true
					next.LastError = fmt.Sprintf("clear withdrawn DHCP controller: %v", clearErr)
					if saveErr := saveDiscoveryState(opts.DiscoveryStatePath, next); saveErr != nil {
						return &next, errors.Join(clearErr, fmt.Errorf("save discovery state: %w", saveErr))
					}
					return &next, clearErr
				}
				next.PendingClear = false
			}
			if estPending {
				next.LastError = "EST_BOOTSTRAP_PENDING: operational credentials unavailable; CDS blocked"
			} else if err != nil {
				next.LastError = err.Error()
			} else {
				next.LastError = "no discovery candidates available"
			}
			if saveErr := saveDiscoveryState(opts.DiscoveryStatePath, next); saveErr != nil {
				return &next, fmt.Errorf("save discovery state: %w", saveErr)
			}
			return &next, nil
		}
		cand, resetAttempted := selectNextCandidate(candidates, next.AttemptedCandidates)
		if resetAttempted {
			next.AttemptedCandidates = nil
		}
		if opts.ApplyCandidate != nil {
			if applyErr := opts.ApplyCandidate(ctx, cand); applyErr != nil {
				if !errors.Is(applyErr, errDiscoveryDeferredByLifecycle) {
					next.AttemptedCandidates = markCandidateAttempted(next.AttemptedCandidates, cand)
				}
				next.State = DiscoveryStateDiscover
				next.LastError = fmt.Sprintf("apply discovery candidate %q: %v", cand.Endpoint, applyErr)
				if saveErr := saveDiscoveryState(opts.DiscoveryStatePath, next); saveErr != nil {
					return &next, errors.Join(applyErr, fmt.Errorf("save discovery state: %w", saveErr))
				}
				return &next, applyErr
			}
		}
		next.Candidate = &cand
		next.PendingClear = false
		next.State = DiscoveryStateValidating
		next.ValidatingSince = now.Format(time.RFC3339)
		next.OfflineSince = ""
		next.LastError = ""
		if opts.CheckControllerOnline != nil {
			if ok, cErr := opts.CheckControllerOnline(ctx, cand); ok && cErr == nil {
				next.State = DiscoveryStateOnline
				next.ValidatingSince = ""
				next.AttemptedCandidates = nil
			} else if cErr != nil {
				next.LastError = cErr.Error()
			}
		}

	case DiscoveryStateValidating:
		if next.Candidate == nil {
			next.State = DiscoveryStateDiscover
			break
		}
		if opts.CheckControllerOnline != nil {
			if ok, cErr := opts.CheckControllerOnline(ctx, *next.Candidate); ok && cErr == nil {
				next.State = DiscoveryStateOnline
				next.ValidatingSince = ""
				next.LastError = ""
				next.AttemptedCandidates = nil
				break
			} else if cErr != nil {
				next.LastError = cErr.Error()
			}
		}
		if vs, parseErr := time.Parse(time.RFC3339, next.ValidatingSince); parseErr == nil {
			if now.Sub(vs) > opts.ValidateTimeout {
				next.AttemptedCandidates = markCandidateAttempted(next.AttemptedCandidates, *next.Candidate)
				next.State = DiscoveryStateDiscover
				next.Candidate = nil
				next.ValidatingSince = ""
				next.LastError = "controller validation timeout exceeded"
			}
		}

	case DiscoveryStateOnline:
		if next.Candidate == nil {
			next.State = DiscoveryStateDiscover
			break
		}
		if opts.CheckControllerOnline != nil {
			if ok, cErr := opts.CheckControllerOnline(ctx, *next.Candidate); !ok || cErr != nil {
				next.State = DiscoveryStateOffline
				next.OfflineSince = now.Format(time.RFC3339)
				if cErr != nil {
					next.LastError = cErr.Error()
				}
			}
		}

	case DiscoveryStateOffline:
		if next.Candidate != nil && opts.CheckControllerOnline != nil {
			if ok, cErr := opts.CheckControllerOnline(ctx, *next.Candidate); ok && cErr == nil {
				next.State = DiscoveryStateOnline
				next.OfflineSince = ""
				next.LastError = ""
				break
			}
		}
		if osince, parseErr := time.Parse(time.RFC3339, next.OfflineSince); parseErr == nil {
			if now.Sub(osince) > opts.OfflineTimeout {
				next.State = DiscoveryStateOrphan
				next.Candidate = nil
				next.OfflineSince = ""
			}
		}
	}

	if saveErr := saveDiscoveryState(opts.DiscoveryStatePath, next); saveErr != nil {
		return &next, saveErr
	}
	return &next, nil
}

func readStaticFlashGateway(flashPath, imageDetailsPath string) string {
	if data, err := os.ReadFile(flashPath); err == nil {
		if ep := strings.TrimSpace(string(data)); ep != "" {
			return ep
		}
	}
	if data, err := os.ReadFile(imageDetailsPath); err == nil {
		var details struct {
			CloudGatewayURL string `json:"cloud_gateway_url"`
		}
		if json.Unmarshal(data, &details) == nil && strings.TrimSpace(details.CloudGatewayURL) != "" {
			return strings.TrimSpace(details.CloudGatewayURL)
		}
	}
	return ""
}

func queryCDSWithOperationalMTLS(ctx context.Context, opts DiscoveryOptions, serial string) (string, error) {
	if strings.TrimSpace(opts.CDSBaseURL) == "" {
		return "", errors.New("discovery: cds_url is not configured")
	}
	if strings.TrimSpace(serial) == "" {
		return "", errors.New("discovery: serial is required for CDS query")
	}
	certPath := filepath.Join(opts.DeviceCertsDir, "operational.pem")
	keyPath := filepath.Join(opts.DeviceCertsDir, "key.pem")
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return "", fmt.Errorf("load operational keypair for CDS: %w", err)
	}
	caPath := opts.OperationalCAPath
	if strings.TrimSpace(caPath) == "" {
		caPath = filepath.Join(opts.DeviceCertsDir, "operational.ca")
	}
	roots := opts.ExtraRootCAs
	if roots == nil {
		caPEM, err := os.ReadFile(caPath)
		if err != nil {
			return "", fmt.Errorf("read CDS CA %q: %w", caPath, err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(caPEM) {
			return "", fmt.Errorf("parse CDS CA %q", caPath)
		}
	}
	client := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				Certificates: []tls.Certificate{cert},
				RootCAs:      roots,
				MinVersion:   tls.VersionTLS12,
			},
		},
	}
	cdsSerial := formatSerialForCDS(serial)
	endpoint := strings.TrimRight(opts.CDSBaseURL, "/") + "/" + url.PathEscape(cdsSerial)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("CDS returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var payload struct {
		ControllerEndpoint string `json:"controller_endpoint"`
		Redirector         string `json:"redirector"`
		Controller         string `json:"controller"`
		Gateway            string `json:"gateway"`
		Address            string `json:"address"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", fmt.Errorf("decode CDS response: %w", err)
	}
	return firstNonEmpty(payload.ControllerEndpoint, payload.Controller, payload.Gateway, payload.Redirector, payload.Address), nil
}

// formatSerialForCDS formats a 12-hex-character MAC-derived serial (e.g. "089798eeb450")
// into colon-separated lowercase form ("08:97:98:ee:b4:50") as expected by the CDS API.
func formatSerialForCDS(serial string) string {
	s := strings.ToLower(strings.TrimSpace(serial))
	if len(s) != 12 {
		return strings.TrimSpace(serial)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return strings.TrimSpace(serial)
		}
	}
	return fmt.Sprintf("%s:%s:%s:%s:%s:%s", s[0:2], s[2:4], s[4:6], s[6:8], s[8:10], s[10:12])
}

func candidateKey(c DiscoveryCandidate) string {
	return c.Source + "|" + c.Endpoint
}

func markCandidateAttempted(attempted []string, c DiscoveryCandidate) []string {
	key := candidateKey(c)
	for _, existing := range attempted {
		if existing == key {
			return attempted
		}
	}
	return append(append([]string(nil), attempted...), key)
}

func selectNextCandidate(candidates []DiscoveryCandidate, attempted []string) (DiscoveryCandidate, bool) {
	seen := make(map[string]struct{}, len(attempted))
	for _, k := range attempted {
		seen[k] = struct{}{}
	}
	for _, c := range candidates {
		if _, skip := seen[candidateKey(c)]; !skip {
			return c, false
		}
	}
	// All candidates attempted in this cycle: reset tracking and start a new retry cycle.
	return candidates[0], true
}

func saveDiscoveryState(path string, rec DiscoveryStateRecord) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicFile(path, append(raw, '\n'), 0o644)
}

func normalizeCandidateURL(endpoint string) (string, string, error) {
	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		return "", "", errors.New("empty candidate endpoint")
	}
	if !strings.Contains(ep, "://") {
		ep = "wss://" + ep
	}
	u, err := url.Parse(ep)
	if err != nil {
		return "", "", fmt.Errorf("invalid candidate endpoint %q: %w", endpoint, err)
	}
	if !strings.EqualFold(u.Scheme, "wss") {
		return "", "", fmt.Errorf("unsupported candidate scheme %q (only wss:// is allowed)", u.Scheme)
	}
	if u.User != nil {
		return "", "", fmt.Errorf("candidate endpoint %q must not contain embedded credentials", endpoint)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return "", "", fmt.Errorf("invalid candidate endpoint %q: missing hostname", endpoint)
	}
	if portStr := u.Port(); portStr != "" {
		p, pErr := strconv.Atoi(portStr)
		if pErr != nil || p < 1 || p > 65535 {
			return "", "", fmt.Errorf("invalid candidate port %q in %q", portStr, endpoint)
		}
	} else {
		u.Host = net.JoinHostPort(host, DefaultUCentralPort)
	}
	return u.String(), host, nil
}

// DefaultApplyDiscoveryCandidate updates ucentral-client's config.json (`cloud.url` and `cloud.tls.server_name`)
// and restarts the running ucentral-client container under the shared PKI lifecycle lock.
// If PKI lifecycle has blocked cloud onboarding or credentials are not ready, config updates and restarts are refused.
func DefaultApplyDiscoveryCandidate(ctx context.Context, configPath, composeFile string, candidate DiscoveryCandidate) error {
	return applyDiscoveryCandidateSerialized(ctx, configPath, composeFile, DefaultLifecycleLockPath, DefaultCloudStatePath, DefaultRebootRequiredPath, candidate)
}

func applyDiscoveryCandidateSerialized(ctx context.Context, configPath, composeFile, lockPath, cloudStatePath, rebootMarkerPath string, candidate DiscoveryCandidate) error {
	targetURL, hostName, err := normalizeCandidateURL(candidate.Endpoint)
	if err != nil {
		return err
	}
	if strings.TrimSpace(lockPath) == "" {
		lockPath = DefaultLifecycleLockPath
	}
	return withAuthLock(lockPath, 10*time.Second, func() error {
		if err := checkLifecycleAllowsDiscoveryApply(cloudStatePath, rebootMarkerPath); err != nil {
			return err
		}
		raw, err := os.ReadFile(configPath)
		if err != nil {
			return fmt.Errorf("read ucentral config %q: %w", configPath, err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf("parse ucentral config %q: %w", configPath, err)
		}
		cloudMap, ok := cfg["cloud"].(map[string]any)
		if !ok {
			cloudMap = map[string]any{}
			cfg["cloud"] = cloudMap
		}
		tlsMap, ok := cloudMap["tls"].(map[string]any)
		if !ok {
			tlsMap = map[string]any{}
			cloudMap["tls"] = tlsMap
		}
		curURL, _ := cloudMap["url"].(string)
		curSN, _ := tlsMap["server_name"].(string)
		configChanged := curURL != targetURL || curSN != hostName
		if configChanged {
			cloudMap["url"] = targetURL
			tlsMap["server_name"] = hostName

			updated, err := json.MarshalIndent(cfg, "", "  ")
			if err != nil {
				return err
			}
			if err := writeAtomicFile(configPath, append(updated, '\n'), 0o600); err != nil {
				return fmt.Errorf("write ucentral config %q: %w", configPath, err)
			}
		}

		if strings.TrimSpace(composeFile) != "" {
			st, iErr := inspectDockerUCentral(ctx, composeFile, 5*time.Second)
			if iErr != nil {
				return fmt.Errorf("inspect ucentral-client before apply: %w", iErr)
			}
			if st != nil && st.Running {
				needsRestart := configChanged
				if !needsRestart {
					initURL, _, scanErr := readUCentralWSStatusFromDocker(ctx, st.ContainerID)
					if scanErr != nil || initURL != targetURL {
						needsRestart = true
					}
				}
				if needsRestart {
					rCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
					defer cancel()
					if out, rErr := exec.CommandContext(rCtx, "docker", "compose", "-f", composeFile, "restart", "ucentral-client").CombinedOutput(); rErr != nil {
						return fmt.Errorf("restart ucentral-client after discovery update: %w (%s)", rErr, strings.TrimSpace(string(out)))
					}
				}
			} else {
				// Lifecycle authorization (CREDENTIALS_READY, no reset/reboot marker) was already verified
				// under the shared lifecycle lock. Start ucentral-client if it was stopped by an earlier
				// DHCP withdrawal with no fallback.
				sCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
				defer cancel()
				if out, sErr := exec.CommandContext(sCtx, "docker", "compose", "-f", composeFile, "up", "-d", "ucentral-client").CombinedOutput(); sErr != nil {
					return fmt.Errorf("start ucentral-client after discovery update: %w (%s)", sErr, strings.TrimSpace(string(out)))
				}
			}
		}
		return nil
	})
}

// DefaultClearDiscoveryCandidate clears `cloud.url` and `cloud.tls.server_name` in config.json
// and stops ucentral-client under the shared PKI lifecycle lock when a DHCP lease is withdrawn
// and no fallback candidate is available. Local VyOS routing is untouched.
func DefaultClearDiscoveryCandidate(ctx context.Context, configPath, composeFile string) error {
	return clearDiscoveryCandidateSerialized(ctx, configPath, composeFile, DefaultLifecycleLockPath)
}

func clearDiscoveryCandidateSerialized(ctx context.Context, configPath, composeFile, lockPath string) error {
	if strings.TrimSpace(lockPath) == "" {
		lockPath = DefaultLifecycleLockPath
	}
	return withAuthLock(lockPath, 10*time.Second, func() error {
		if strings.TrimSpace(configPath) != "" {
			raw, err := os.ReadFile(configPath)
			if err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("read ucentral config %q: %w", configPath, err)
			}
			if err == nil {
				var cfg map[string]any
				if err := json.Unmarshal(raw, &cfg); err != nil {
					return fmt.Errorf("parse ucentral config %q: %w", configPath, err)
				}
				changed := false
				if cloudMap, ok := cfg["cloud"].(map[string]any); ok {
					if curURL, _ := cloudMap["url"].(string); curURL != "" {
						delete(cloudMap, "url")
						changed = true
					}
					if tlsMap, ok := cloudMap["tls"].(map[string]any); ok {
						if curSN, _ := tlsMap["server_name"].(string); curSN != "" {
							delete(tlsMap, "server_name")
							changed = true
						}
					}
				}
				if changed {
					updated, err := json.MarshalIndent(cfg, "", "  ")
					if err != nil {
						return err
					}
					if err := writeAtomicFile(configPath, append(updated, '\n'), 0o600); err != nil {
						return fmt.Errorf("write cleared ucentral config %q: %w", configPath, err)
					}
				}
			}
		}

		if strings.TrimSpace(composeFile) != "" {
			st, iErr := inspectDockerUCentral(ctx, composeFile, 5*time.Second)
			if iErr != nil {
				return fmt.Errorf("inspect ucentral-client before stop: %w", iErr)
			}
			if st != nil && st.Running {
				sCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
				defer cancel()
				if out, sErr := exec.CommandContext(sCtx, "docker", "compose", "-f", composeFile, "stop", "ucentral-client").CombinedOutput(); sErr != nil {
					return fmt.Errorf("stop ucentral-client after DHCP withdrawal: %w (%s)", sErr, strings.TrimSpace(string(out)))
				}
			}
		}
		return nil
	})
}

func checkLifecycleAllowsDiscoveryApply(cloudStatePath, rebootMarkerPath string) error {
	if strings.TrimSpace(rebootMarkerPath) != "" {
		if _, err := os.Stat(rebootMarkerPath); err == nil {
			return fmt.Errorf("%w: blocked by reboot-required/reset marker %q", errDiscoveryDeferredByLifecycle, rebootMarkerPath)
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("%w: stat reboot-required marker %q: %v", errDiscoveryDeferredByLifecycle, rebootMarkerPath, err)
		}
	}
	if strings.TrimSpace(cloudStatePath) == "" {
		return nil
	}
	raw, err := os.ReadFile(cloudStatePath)
	if err != nil {
		return fmt.Errorf("%w: read lifecycle cloud state %q: %v", errDiscoveryDeferredByLifecycle, cloudStatePath, err)
	}
	var cs CloudStateRecord
	if err := json.Unmarshal(raw, &cs); err != nil {
		return fmt.Errorf("%w: parse lifecycle cloud state %q: %v", errDiscoveryDeferredByLifecycle, cloudStatePath, err)
	}
	if cs.State == CloudStateEnrollmentBlocked || cs.State == CloudStateIsolationFailure {
		return fmt.Errorf("%w: blocked by PKI lifecycle state %q", errDiscoveryDeferredByLifecycle, cs.State)
	}
	if cs.CredentialsState != CloudStateCredentialsReady {
		return fmt.Errorf("%w: operational credentials not ready (credentials_state=%q)", errDiscoveryDeferredByLifecycle, cs.CredentialsState)
	}
	return nil
}

// DefaultCheckUCentralControllerOnline verifies that ucentral-client is running, initialized with
// the active candidate URL, and most recently transitioned to `[WS STATE] Changed to: connected`
// since container start (scanning the full stream since StartedAt rather than a fixed tail window).
func DefaultCheckUCentralControllerOnline(ctx context.Context, composeFile, configPath string, candidate DiscoveryCandidate) (bool, error) {
	targetURL, _, err := normalizeCandidateURL(candidate.Endpoint)
	if err != nil {
		return false, err
	}
	psCtx, cancelPS := context.WithTimeout(ctx, 5*time.Second)
	cidOut, psErr := exec.CommandContext(psCtx, "docker", "compose", "-f", composeFile, "ps", "-q", "--status", "running", "ucentral-client").Output()
	cancelPS()
	if psErr != nil {
		return false, fmt.Errorf("docker compose ps ucentral-client: %w", psErr)
	}
	cid := strings.TrimSpace(string(cidOut))
	if cid == "" {
		return false, nil
	}
	if idx := strings.IndexByte(cid, '\n'); idx >= 0 {
		cid = strings.TrimSpace(cid[:idx])
	}

	initURL, wsState, scanErr := readUCentralWSStatusFromDocker(ctx, cid)
	if scanErr != nil {
		return false, scanErr
	}
	return initURL == targetURL && strings.EqualFold(wsState, "connected"), nil
}

var ucentralLogCursor struct {
	mu        sync.Mutex
	cid       string
	startedAt string
	initURL   string
	wsState   string
	since     string
}

func resetUCentralLogCursor() {
	ucentralLogCursor.mu.Lock()
	defer ucentralLogCursor.mu.Unlock()
	ucentralLogCursor.cid = ""
	ucentralLogCursor.startedAt = ""
	ucentralLogCursor.initURL = ""
	ucentralLogCursor.wsState = ""
	ucentralLogCursor.since = ""
}

func readUCentralWSStatusFromDocker(ctx context.Context, cid string) (string, string, error) {
	inspCtx, cancelInsp := context.WithTimeout(ctx, 5*time.Second)
	startedOut, inspErr := exec.CommandContext(inspCtx, "docker", "inspect", "--format", "{{.State.StartedAt}}", cid).Output()
	cancelInsp()
	if inspErr != nil {
		return "", "", fmt.Errorf("docker inspect ucentral-client StartedAt: %w", inspErr)
	}
	startedAt := strings.TrimSpace(string(startedOut))

	ucentralLogCursor.mu.Lock()
	sameInstance := ucentralLogCursor.cid == cid && ucentralLogCursor.startedAt == startedAt && ucentralLogCursor.since != ""
	since := startedAt
	prevURL := ""
	prevState := ""
	if sameInstance {
		since = ucentralLogCursor.since
		prevURL = ucentralLogCursor.initURL
		prevState = ucentralLogCursor.wsState
	}
	ucentralLogCursor.mu.Unlock()

	scanStart := time.Now().UTC().Format(time.RFC3339Nano)
	logArgs := []string{"logs"}
	if since != "" {
		logArgs = append(logArgs, "--since", since)
	}
	logArgs = append(logArgs, cid)
	logCtx, cancelLog := context.WithTimeout(ctx, 10*time.Second)
	defer cancelLog()
	cmd := exec.CommandContext(logCtx, "docker", logArgs...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", "", err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return "", "", fmt.Errorf("start docker logs ucentral-client: %w", err)
	}
	newURL, newState := scanUCentralWSStatus(stdout)
	if waitErr := cmd.Wait(); waitErr != nil {
		return "", "", fmt.Errorf("docker logs ucentral-client: %w", waitErr)
	}

	initURL := prevURL
	if newURL != "" {
		initURL = newURL
	}
	wsState := prevState
	if newState != "" {
		wsState = newState
	}

	ucentralLogCursor.mu.Lock()
	ucentralLogCursor.cid = cid
	ucentralLogCursor.startedAt = startedAt
	ucentralLogCursor.initURL = initURL
	ucentralLogCursor.wsState = wsState
	ucentralLogCursor.since = scanStart
	ucentralLogCursor.mu.Unlock()

	return initURL, wsState, nil
}

func scanUCentralWSStatus(r io.Reader) (string, string) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	initURL := ""
	wsState := ""
	for scanner.Scan() {
		line := scanner.Text()
		if idx := strings.Index(line, "Initializing WSClient for "); idx >= 0 {
			rawURL := strings.TrimSpace(line[idx+len("Initializing WSClient for "):])
			rawURL = strings.TrimSuffix(rawURL, "...")
			initURL = strings.TrimSpace(rawURL)
		}
		if idx := strings.Index(line, "[WS STATE] Changed to:"); idx >= 0 {
			wsState = strings.TrimSpace(line[idx+len("[WS STATE] Changed to:"):])
		}
	}
	return initURL, wsState
}

func parseUCentralWSConnectedFromLogs(logs, expectedURL string) bool {
	initURL, wsState := scanUCentralWSStatus(strings.NewReader(logs))
	urlMatched := expectedURL == "" || initURL == expectedURL
	return urlMatched && strings.EqualFold(wsState, "connected")
}
