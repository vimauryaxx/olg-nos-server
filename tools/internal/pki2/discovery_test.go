package pki2

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidateWANDHCPLease(t *testing.T) {
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)

	valid := &WANDHCPLease{
		EventType:   "BOUND",
		LeaseIP:     "203.0.113.15",
		Timestamp:   now.Add(-5 * time.Minute).Unix(),
		LeaseExpiry: now.Add(55 * time.Minute).Unix(),
		Option138:   "198.51.100.10:15002",
	}
	if err := ValidateWANDHCPLease(valid, now); err != nil {
		t.Fatalf("expected valid lease, got %v", err)
	}

	for _, bad := range []struct {
		name  string
		lease WANDHCPLease
	}{
		{"expired_event", WANDHCPLease{EventType: "EXPIRE", Timestamp: now.Unix(), LeaseExpiry: now.Add(time.Hour).Unix()}},
		{"released_event", WANDHCPLease{EventType: "RELEASE", Timestamp: now.Unix(), LeaseExpiry: now.Add(time.Hour).Unix()}},
		{"expired_time", WANDHCPLease{EventType: "RENEW", Timestamp: now.Add(-2 * time.Hour).Unix(), LeaseExpiry: now.Add(-time.Minute).Unix()}},
		{"future_timestamp", WANDHCPLease{EventType: "REBIND", Timestamp: now.Add(time.Minute).Unix(), LeaseExpiry: now.Add(time.Hour).Unix()}},
	} {
		l := bad.lease
		if err := ValidateWANDHCPLease(&l, now); err == nil {
			t.Fatalf("%s: expected error, got nil", bad.name)
		}
	}
}

func TestResolveDiscoveryCandidatesPriorityAndESTGating(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	flashPath := filepath.Join(tmp, "gateway.flash")
	_ = os.WriteFile(flashPath, []byte("flash-gw.example.com:15002\n"), 0o644)

	var cdsCalls atomic.Int32
	opts := DiscoveryOptions{
		Serial:           "089798eeb450",
		HostEnvironment:  string(EnvProduction),
		FlashGatewayPath: flashPath,
		ImageDetailsPath: filepath.Join(tmp, "missing.json"),
		Now:              func() time.Time { return now },
		DNSResolver: func(_ context.Context, host string) ([]string, error) {
			if host == "openwifi.wlan.local" {
				return []string{"192.0.2.50"}, nil
			}
			return nil, errors.New("not found")
		},
		ReadDHCPLease: func(context.Context) (*WANDHCPLease, error) {
			return &WANDHCPLease{
				EventType:   "BOUND",
				LeaseIP:     "203.0.113.15",
				Timestamp:   now.Add(-time.Minute).Unix(),
				LeaseExpiry: now.Add(time.Hour).Unix(),
				Option224:   "opt224.corp.example:15002",
				Option138:   "198.51.100.10:15002",
			}, nil
		},
		VerifyOperationalCreds: func(time.Time) error {
			return errors.New("operational.pem missing")
		},
		QueryCDS: func(context.Context, string) (string, error) {
			cdsCalls.Add(1)
			return "cds.example.com:15002", nil
		},
	}

	// 1. Without operational credentials: CDS is blocked (EST_BOOTSTRAP_PENDING), local candidates preserved in priority order.
	cands, estPending, _, err := ResolveDiscoveryCandidates(context.Background(), opts)
	if err != nil {
		t.Fatalf("ResolveDiscoveryCandidates failed: %v", err)
	}
	if !estPending {
		t.Fatal("expected estPending=true when operational credentials are missing")
	}
	if cdsCalls.Load() != 0 {
		t.Fatalf("expected 0 CDS calls when operational credentials are missing, got %d", cdsCalls.Load())
	}
	wantOrder := []string{"dhcp_option_224", "dhcp_option_138", "flash_gateway", "local_fqdn"}
	if len(cands) != len(wantOrder) {
		t.Fatalf("expected %d candidates, got %d: %+v", len(wantOrder), len(cands), cands)
	}
	for i, src := range wantOrder {
		if cands[i].Source != src {
			t.Fatalf("candidate %d: expected source %q, got %q", i, src, cands[i].Source)
		}
	}

	// 2. Once operational credentials are valid: CDS is unblocked and appended as priority 4.
	opts.VerifyOperationalCreds = func(time.Time) error { return nil }
	cands, estPending, _, err = ResolveDiscoveryCandidates(context.Background(), opts)
	if err != nil {
		t.Fatalf("ResolveDiscoveryCandidates with creds failed: %v", err)
	}
	if estPending || cdsCalls.Load() != 1 || len(cands) != 5 || cands[4].Source != "cds" {
		t.Fatalf("expected CDS candidate appended after operational verification, got estPending=%v cdsCalls=%d cands=%+v", estPending, cdsCalls.Load(), cands)
	}
}

func TestOption138TLSPolicy(t *testing.T) {
	now := time.Now().UTC()
	trustedCA := newTestCA(t, "Trusted Controller CA", true, nil, now)
	roots := x509.NewCertPool()
	roots.AddCert(trustedCA.Cert)

	strictCfg, err := ValidateEndpointTLSConfig(DiscoveryCandidate{
		Source:   "dhcp_option_138",
		Endpoint: "198.51.100.10:15002",
	}, roots)
	if err != nil {
		t.Fatalf("ValidateEndpointTLSConfig strict failed: %v", err)
	}
	if strictCfg.InsecureSkipVerify || strictCfg.VerifyConnection != nil || strictCfg.ServerName != "198.51.100.10" || strictCfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("expected strict TLS 1.2+ IP/hostname verification, got InsecureSkipVerify=%v VerifyConnection=%v ServerName=%q MinVersion=%x",
			strictCfg.InsecureSkipVerify, strictCfg.VerifyConnection != nil, strictCfg.ServerName, strictCfg.MinVersion)
	}
}

func TestNormalizeCandidateURLRejectsInsecureAndMalformedEndpoints(t *testing.T) {
	for _, valid := range []struct {
		in   string
		want string
	}{
		{"controller.example.com", "wss://controller.example.com:15002"},
		{"controller.example.com:15002", "wss://controller.example.com:15002"},
		{"wss://controller.example.com:15002", "wss://controller.example.com:15002"},
		{"wss://198.51.100.10:15002", "wss://198.51.100.10:15002"},
	} {
		got, _, err := normalizeCandidateURL(valid.in)
		if err != nil || got != valid.want {
			t.Fatalf("normalizeCandidateURL(%q): got %q err=%v, want %q", valid.in, got, err, valid.want)
		}
	}
	for _, bad := range []string{
		"",
		"ws://controller.example.com:15002",
		"http://controller.example.com:15002",
		"https://controller.example.com:15002",
		"ftp://controller.example.com",
		"wss://user:pass@controller.example.com:15002",
		"wss://controller.example.com:99999",
		"wss://controller.example.com:abc",
		"wss://:15002",
	} {
		if got, _, err := normalizeCandidateURL(bad); err == nil {
			t.Fatalf("expected error for invalid endpoint %q, got %q", bad, got)
		}
	}
}

func TestDiscoveryFSMTransitions(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	statePath := filepath.Join(tmp, "discovery.state.json")
	flashPath := filepath.Join(tmp, "gateway.flash")
	_ = os.WriteFile(flashPath, []byte("gw1.example.com:15002\n"), 0o644)

	var online atomic.Bool
	opts := DiscoveryOptions{
		DiscoveryStatePath:     statePath,
		FlashGatewayPath:       flashPath,
		ImageDetailsPath:       filepath.Join(tmp, "missing.json"),
		ValidateTimeout:        120 * time.Second,
		OfflineTimeout:         4 * time.Hour,
		Now:                    func() time.Time { return now },
		DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no") },
		ReadDHCPLease:          func(context.Context) (*WANDHCPLease, error) { return nil, errors.New("none") },
		VerifyOperationalCreds: func(time.Time) error { return errors.New("pending") },
		CheckControllerOnline: func(context.Context, DiscoveryCandidate) (bool, error) {
			return online.Load(), nil
		},
	}

	// DISCOVER -> VALIDATING
	rec, err := StepDiscoveryFSM(context.Background(), opts, nil)
	if err != nil || rec.State != DiscoveryStateValidating {
		t.Fatalf("expected VALIDATING, got %+v err=%v", rec, err)
	}

	// Validation timeout (>120s) -> back to DISCOVER
	now = now.Add(121 * time.Second)
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateDiscover {
		t.Fatalf("expected DISCOVER after validation timeout, got %+v err=%v", rec, err)
	}

	// Connect succeeds -> ONLINE
	online.Store(true)
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateOnline {
		t.Fatalf("expected ONLINE, got %+v err=%v", rec, err)
	}

	// Connection lost -> OFFLINE
	online.Store(false)
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateOffline {
		t.Fatalf("expected OFFLINE, got %+v err=%v", rec, err)
	}

	// Offline > 4 hours -> ORPHAN -> re-discovers on next step
	now = now.Add(4*time.Hour + time.Second)
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateOrphan {
		t.Fatalf("expected ORPHAN after >4h offline, got %+v err=%v", rec, err)
	}
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateValidating {
		t.Fatalf("expected ORPHAN -> VALIDATING on re-scan, got %+v err=%v", rec, err)
	}

	// Persisted discovery.state.json exists and is valid JSON.
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("expected persisted discovery.state.json: %v", err)
	}
}

func TestCDSMTLSQuery(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	opKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	opCert, _, _ := newTestLeaf(t, leafSpec{
		CN:        f.serial,
		NotBefore: f.now.Add(-time.Hour),
		NotAfter:  f.now.AddDate(2, 0, 0),
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:    x509.ECDSAWithSHA256,
		SignerKey: opKey,
		Parent:    f.intCA,
	})
	opKeyDER, _ := x509.MarshalPKCS8PrivateKey(opKey)
	if _, _, _, err := installOperationalCredentials(f.deviceDir, opCert, []*x509.Certificate{f.intCA.Cert}, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: opKeyDER})); err != nil {
		t.Fatalf("installOperationalCredentials: %v", err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "missing client cert", http.StatusUnauthorized)
			return
		}
		wantSerial := formatSerialForCDS(f.serial)
		if !strings.HasSuffix(r.URL.Path, "/"+wantSerial) {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"controller_endpoint": "owgw.open-lan.org"})
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	ep, err := queryCDSWithOperationalMTLS(context.Background(), DiscoveryOptions{
		Serial:         f.serial,
		DeviceCertsDir: f.deviceDir,
		CDSBaseURL:     srv.URL + "/v1/devices",
		ExtraRootCAs:   pool,
	}, f.serial)
	if err != nil {
		t.Fatalf("queryCDSWithOperationalMTLS failed: %v", err)
	}
	if ep != "owgw.open-lan.org" {
		t.Fatalf("expected owgw.open-lan.org, got %q", ep)
	}
	if got := formatSerialForCDS("089798eeb450"); got != "08:97:98:ee:b4:50" {
		t.Fatalf("expected colon-formatted serial 08:97:98:ee:b4:50, got %q", got)
	}

	if _, err := queryCDSWithOperationalMTLS(context.Background(), DiscoveryOptions{
		Serial:         f.serial,
		DeviceCertsDir: f.deviceDir,
		ExtraRootCAs:   pool,
	}, f.serial); err == nil {
		t.Fatal("expected error when CDSBaseURL is not configured")
	}

	// Cross-origin redirect must NOT be followed (operational mTLS cert must not be sent elsewhere).
	var targetHits atomic.Int32
	targetSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]string{"controller_endpoint": "evil.example.com"})
	}))
	targetSrv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	targetSrv.StartTLS()
	defer targetSrv.Close()
	pool.AddCert(targetSrv.Certificate())

	redirectSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/steal", http.StatusFound)
	}))
	redirectSrv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	redirectSrv.StartTLS()
	defer redirectSrv.Close()
	pool.AddCert(redirectSrv.Certificate())

	if _, err := queryCDSWithOperationalMTLS(context.Background(), DiscoveryOptions{
		Serial:         f.serial,
		DeviceCertsDir: f.deviceDir,
		CDSBaseURL:     redirectSrv.URL + "/v1/devices",
		ExtraRootCAs:   pool,
	}, f.serial); err == nil {
		t.Fatal("expected cross-origin CDS redirect to be rejected")
	}
	if targetHits.Load() != 0 {
		t.Fatalf("expected 0 requests to redirect target, got %d", targetHits.Load())
	}
}

func TestApplyDiscoveryCandidateAndParseWSLogs(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	initial := `{
  "cloud": {
    "url": "wss://openwifi.wlan.local:15002",
    "tls": {
      "ca_file": "/etc/olg/device-certs/ca.pem",
      "server_name": "openwifi.wlan.local"
    }
  }
}`
	if err := os.WriteFile(cfgPath, []byte(initial), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	lockPath := filepath.Join(t.TempDir(), "pki2-lifecycle.lock")
	if err := applyDiscoveryCandidateSerialized(context.Background(), cfgPath, "", lockPath, "", "", DiscoveryCandidate{
		Source:   "dhcp_option_224",
		Endpoint: "controller.corp.com:15002",
	}); err != nil {
		t.Fatalf("applyDiscoveryCandidateSerialized: %v", err)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	cloud := parsed["cloud"].(map[string]any)
	tlsMap := cloud["tls"].(map[string]any)
	if cloud["url"] != "wss://controller.corp.com:15002" || tlsMap["server_name"] != "controller.corp.com" {
		t.Fatalf("unexpected updated config: %+v", parsed)
	}

	if parseUCentralWSConnectedFromLogs("Initializing WSClient for wss://other:15002\n[WS STATE] Changed to: connected\n", "wss://controller.corp.com:15002") {
		t.Fatal("must reject connected status for a different WS URL")
	}
	if parseUCentralWSConnectedFromLogs("Initializing WSClient for wss://controller.corp.com:15002\n[WS STATE] Changed to: connected\n[WS STATE] Changed to: disconnected\n", "wss://controller.corp.com:15002") {
		t.Fatal("must return false when latest state is disconnected")
	}
	if !parseUCentralWSConnectedFromLogs("Initializing WSClient for wss://controller.corp.com:15002\n[WS STATE] Changed to: connecting\n[WS STATE] Changed to: connected\n", "wss://controller.corp.com:15002") {
		t.Fatal("expected connected=true when URL matches and latest state is connected")
	}
}

func TestDiscoveryFSMFallbackAcrossCandidates(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	statePath := filepath.Join(tmp, "discovery.state.json")
	flashPath := filepath.Join(tmp, "gateway.flash")
	_ = os.WriteFile(flashPath, []byte("flash-gw.example.com:15002\n"), 0o644)

	opts := DiscoveryOptions{
		DiscoveryStatePath:     statePath,
		FlashGatewayPath:       flashPath,
		ImageDetailsPath:       filepath.Join(tmp, "missing.json"),
		ValidateTimeout:        120 * time.Second,
		OfflineTimeout:         4 * time.Hour,
		Now:                    func() time.Time { return now },
		DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no") },
		VerifyOperationalCreds: func(time.Time) error { return errors.New("pending") },
		ReadDHCPLease: func(context.Context) (*WANDHCPLease, error) {
			return &WANDHCPLease{
				EventType:   "BOUND",
				LeaseIP:     "203.0.113.15",
				Timestamp:   now.Add(-time.Minute).Unix(),
				LeaseExpiry: now.Add(time.Hour).Unix(),
				Option224:   "bad-opt224.example.com:15002",
				Option138:   "timeout-opt138.example.com:15002",
			}, nil
		},
		ApplyCandidate: func(_ context.Context, c DiscoveryCandidate) error {
			if c.Source == "dhcp_option_224" {
				return errors.New("apply failed")
			}
			return nil
		},
		CheckControllerOnline: func(_ context.Context, c DiscoveryCandidate) (bool, error) {
			return c.Source == "flash_gateway", nil
		},
	}

	// 1. Highest priority (dhcp_option_224) fails ApplyCandidate -> marked attempted, stays DISCOVER.
	rec, err := StepDiscoveryFSM(context.Background(), opts, nil)
	if err == nil || rec.State != DiscoveryStateDiscover {
		t.Fatalf("expected DISCOVER after option 224 apply failure, got %+v err=%v", rec, err)
	}

	// 2. Next step skips option 224 and tries dhcp_option_138 -> enters VALIDATING.
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateValidating || rec.Candidate == nil || rec.Candidate.Source != "dhcp_option_138" {
		t.Fatalf("expected VALIDATING on dhcp_option_138, got %+v err=%v", rec, err)
	}

	// 3. dhcp_option_138 times out -> marked attempted, returns to DISCOVER.
	now = now.Add(121 * time.Second)
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateDiscover {
		t.Fatalf("expected DISCOVER after option 138 timeout, got %+v err=%v", rec, err)
	}

	// 4. Next step skips both DHCP options and selects flash_gateway -> succeeds to ONLINE and clears blocklist.
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateOnline || rec.Candidate == nil || rec.Candidate.Source != "flash_gateway" {
		t.Fatalf("expected ONLINE on flash_gateway fallback, got %+v err=%v", rec, err)
	}
	if len(rec.AttemptedCandidates) != 0 {
		t.Fatalf("expected AttemptedCandidates cleared on ONLINE, got %v", rec.AttemptedCandidates)
	}
}

func TestParseUCentralWSConnectedAfterSustainedLogging(t *testing.T) {
	var b strings.Builder
	b.WriteString("Initializing WSClient for wss://controller.corp.com:15002...\n")
	b.WriteString("[WS STATE] Changed to: connecting\n")
	b.WriteString("[WS STATE] Changed to: connected\n")
	for i := 0; i < 250; i++ {
		b.WriteString("telemetry: heartbeat forwarded\n")
	}
	if !parseUCentralWSConnectedFromLogs(b.String(), "wss://controller.corp.com:15002") {
		t.Fatal("expected connected=true even after 250+ subsequent log lines")
	}
}

func TestDiscoveryFSMDHCPChangeDuringValidating(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	statePath := filepath.Join(tmp, "discovery.state.json")
	activeOpt224 := "controller-a.example.com:15002"

	opts := DiscoveryOptions{
		DiscoveryStatePath:     statePath,
		FlashGatewayPath:       filepath.Join(tmp, "missing.flash"),
		ImageDetailsPath:       filepath.Join(tmp, "missing.json"),
		ValidateTimeout:        120 * time.Second,
		OfflineTimeout:         4 * time.Hour,
		Now:                    func() time.Time { return now },
		DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no") },
		VerifyOperationalCreds: func(time.Time) error { return errors.New("pending") },
		ReadDHCPLease: func(context.Context) (*WANDHCPLease, error) {
			return &WANDHCPLease{
				EventType:   "BOUND",
				LeaseIP:     "203.0.113.15",
				Timestamp:   now.Add(-time.Minute).Unix(),
				LeaseExpiry: now.Add(time.Hour).Unix(),
				Option224:   activeOpt224,
			}, nil
		},
		CheckControllerOnline: func(_ context.Context, c DiscoveryCandidate) (bool, error) {
			return c.Endpoint == "wss://controller-b.example.com:15002", nil
		},
	}

	// Step 1: Enter VALIDATING on controller A.
	rec, err := StepDiscoveryFSM(context.Background(), opts, nil)
	if err != nil || rec.State != DiscoveryStateValidating || rec.Candidate.Endpoint != "wss://controller-a.example.com:15002" {
		t.Fatalf("expected VALIDATING on controller A, got %+v err=%v", rec, err)
	}

	// Step 2: DHCP renewal changes Option 224 to controller B during VALIDATING.
	activeOpt224 = "controller-b.example.com:15002"
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateOnline || rec.Candidate.Endpoint != "wss://controller-b.example.com:15002" {
		t.Fatalf("expected immediate switch to controller B and ONLINE, got %+v err=%v", rec, err)
	}
}

func TestApplyDiscoveryCandidateRetriesFailedRestartAndPropagatesInspectError(t *testing.T) {
	binDir := t.TempDir()
	composeFile := filepath.Join(t.TempDir(), "docker-compose.yml")
	_ = os.WriteFile(composeFile, []byte("services:\n  ucentral-client:\n    image: ucentral-client:latest\n"), 0o644)
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	_ = os.WriteFile(cfgPath, []byte(`{"cloud":{"url":"wss://old.example.com:15002","tls":{"server_name":"old.example.com"}}}`), 0o600)

	stateFile := filepath.Join(t.TempDir(), "docker-mode")
	restartCountFile := filepath.Join(t.TempDir(), "restarts")
	_ = os.WriteFile(restartCountFile, []byte("0"), 0o644)

	dockerScript := `#!/bin/sh
mode=$(cat "` + stateFile + `")
if [ "$1" = "compose" ] && [ "$3" = "` + composeFile + `" ] && [ "$4" = "ps" ]; then
  if [ "$mode" = "inspect-fail" ]; then
    echo "docker down" >&2
    exit 1
  fi
  echo "cid-1"
  exit 0
fi
if [ "$1" = "compose" ] && [ "$4" = "restart" ]; then
  n=$(cat "` + restartCountFile + `")
  echo $((n + 1)) > "` + restartCountFile + `"
  if [ "$mode" = "restart-fail" ]; then
    echo "restart boom" >&2
    exit 1
  fi
  exit 0
fi
if [ "$1" = "inspect" ]; then
  case "$2" in
    --format)
      case "$3" in
        *StartedAt*) echo "2026-12-23T06:00:00Z" ;;
        *) printf "ucentral-client:latest\nsha256:expected\n" ;;
      esac
      ;;
  esac
  exit 0
fi
if [ "$1" = "logs" ]; then
  if [ "$mode" = "restart-done" ]; then
    echo "Initializing WSClient for wss://new.example.com:15002..."
  else
    echo "Initializing WSClient for wss://old.example.com:15002..."
  fi
  exit 0
fi
exit 1
`
	_ = os.WriteFile(filepath.Join(binDir, "docker"), []byte(dockerScript), 0o755)
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	cand := DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "new.example.com:15002"}
	lockPath := filepath.Join(t.TempDir(), "pki2-lifecycle.lock")

	// 1. Inspect error must be propagated.
	_ = os.WriteFile(stateFile, []byte("inspect-fail"), 0o644)
	if err := applyDiscoveryCandidateSerialized(context.Background(), cfgPath, composeFile, lockPath, "", "", cand); err == nil {
		t.Fatal("expected docker inspect error to be propagated")
	}

	// 2. Restart failure after config write returns error.
	_ = os.WriteFile(stateFile, []byte("restart-fail"), 0o644)
	if err := applyDiscoveryCandidateSerialized(context.Background(), cfgPath, composeFile, lockPath, "", "", cand); err == nil {
		t.Fatal("expected restart error on first attempt")
	}

	// 3. Even though config.json already contains new.example.com, the running container still
	// logs old.example.com -> next call MUST retry restart!
	_ = os.WriteFile(stateFile, []byte("restart-ok-old-log"), 0o644)
	if err := applyDiscoveryCandidateSerialized(context.Background(), cfgPath, composeFile, lockPath, "", "", cand); err != nil {
		t.Fatalf("expected restart retry to succeed, got %v", err)
	}
	rawCount, _ := os.ReadFile(restartCountFile)
	if strings.TrimSpace(string(rawCount)) != "2" {
		t.Fatalf("expected 2 restart attempts (initial failure + retry), got %q", strings.TrimSpace(string(rawCount)))
	}
}

func TestApplyDiscoveryCandidateBlockedByLifecycleAndSerialized(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	lockPath := filepath.Join(dir, "pki2-lifecycle.lock")
	cloudStatePath := filepath.Join(dir, "cloud-state.json")
	rebootMarkerPath := filepath.Join(dir, "reboot-required")
	originalCfg := `{"cloud":{"url":"wss://old.example.com:15002","tls":{"server_name":"old.example.com"}}}`
	_ = os.WriteFile(cfgPath, []byte(originalCfg), 0o600)

	cand := DiscoveryCandidate{Source: "cds", Endpoint: "new.example.com:15002"}

	// 1. Missing cloud-state.json must fail closed.
	if err := applyDiscoveryCandidateSerialized(context.Background(), cfgPath, "", lockPath, cloudStatePath, rebootMarkerPath, cand); err == nil {
		t.Fatal("expected error when cloud-state.json is missing")
	}

	// 2. Empty credentials_state must fail closed.
	emptyCredsJSON, _ := json.Marshal(CloudStateRecord{
		State: CloudStateUCentralStarted,
	})
	_ = os.WriteFile(cloudStatePath, emptyCredsJSON, 0o600)
	if err := applyDiscoveryCandidateSerialized(context.Background(), cfgPath, "", lockPath, cloudStatePath, rebootMarkerPath, cand); err == nil {
		t.Fatal("expected error when credentials_state is empty")
	}

	// 3. Lifecycle ENROLLMENT_BLOCKED prevents config update and container restart.
	blockedJSON, _ := json.Marshal(CloudStateRecord{
		State:            CloudStateEnrollmentBlocked,
		CredentialsState: CloudStateEnrollmentPending,
	})
	_ = os.WriteFile(cloudStatePath, blockedJSON, 0o600)
	if err := applyDiscoveryCandidateSerialized(context.Background(), cfgPath, "", lockPath, cloudStatePath, rebootMarkerPath, cand); err == nil {
		t.Fatal("expected error when lifecycle state is ENROLLMENT_BLOCKED")
	}
	afterBlocked, _ := os.ReadFile(cfgPath)
	if string(afterBlocked) != originalCfg {
		t.Fatalf("config.json must not be modified when lifecycle blocks onboarding, got %s", string(afterBlocked))
	}

	// 4. Present reboot-required marker must fail closed even when cloud-state.json is READY.
	readyJSON, _ := json.Marshal(CloudStateRecord{
		State:            CloudStateUCentralStarted,
		CredentialsState: CloudStateCredentialsReady,
	})
	_ = os.WriteFile(cloudStatePath, readyJSON, 0o600)
	_ = os.WriteFile(rebootMarkerPath, []byte("reset in progress\n"), 0o600)
	if err := applyDiscoveryCandidateSerialized(context.Background(), cfgPath, "", lockPath, cloudStatePath, rebootMarkerPath, cand); err == nil {
		t.Fatal("expected error when reboot-required marker is present")
	}
	_ = os.Remove(rebootMarkerPath)

	// 5. Holding the lifecycle lock blocks applyDiscoveryCandidateSerialized until released.
	unlock, err := acquireFileLock(lockPath)
	if err != nil {
		t.Fatalf("acquireFileLock: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- applyDiscoveryCandidateSerialized(context.Background(), cfgPath, "", lockPath, cloudStatePath, rebootMarkerPath, cand)
	}()

	select {
	case err := <-done:
		unlock()
		t.Fatalf("expected applyDiscoveryCandidateSerialized to wait for lifecycle lock, returned early: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	unlock()
	if err := <-done; err != nil {
		t.Fatalf("expected applyDiscoveryCandidateSerialized to succeed after lock release: %v", err)
	}
	afterOK, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(afterOK), "wss://new.example.com:15002") {
		t.Fatalf("expected config.json to be updated after lock release, got %s", string(afterOK))
	}

	// 6. Deferral from lifecycle does NOT mark candidate as attempted in StepDiscoveryFSM.
	now := time.Now().UTC()
	lease := &WANDHCPLease{
		EventType:   "BOUND",
		LeaseIP:     "192.0.2.1",
		LeaseExpiry: now.Add(time.Hour).Unix(),
		Option224:   "wss://primary.example.com:15002",
		Timestamp:   now.Add(-time.Minute).Unix(),
	}
	opts := DiscoveryOptions{
		DiscoveryStatePath:     filepath.Join(dir, "discovery.state.json"),
		FlashGatewayPath:       filepath.Join(dir, "no-flash"),
		ImageDetailsPath:       filepath.Join(dir, "no-img"),
		LocalFQDN:              "",
		DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
		Now:                    func() time.Time { return now },
		ReadDHCPLease:          func(context.Context) (*WANDHCPLease, error) { return lease, nil },
		VerifyOperationalCreds: func(time.Time) error { return errors.New("pending") },
		ApplyCandidate: func(context.Context, DiscoveryCandidate) error {
			return errDiscoveryDeferredByLifecycle
		},
	}
	rec, err := StepDiscoveryFSM(context.Background(), opts, nil)
	if err == nil || rec.State != DiscoveryStateDiscover || len(rec.AttemptedCandidates) != 0 {
		t.Fatalf("expected deferred apply to stay DISCOVER without marking candidate attempted, got rec=%+v err=%v", rec, err)
	}
	var appliedEndpoint string
	opts.ApplyCandidate = func(_ context.Context, c DiscoveryCandidate) error {
		appliedEndpoint = c.Endpoint
		return nil
	}
	rec2, err := StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec2.State != DiscoveryStateValidating || appliedEndpoint != "wss://primary.example.com:15002" {
		t.Fatalf("expected same primary candidate applied once authorized, got ep=%q rec=%+v err=%v", appliedEndpoint, rec2, err)
	}
}

func TestDiscoveryFSMRetainsActiveLeaseAcrossTransientKVReadError(t *testing.T) {
	now := time.Now().UTC()
	expiry := now.Add(10 * time.Minute).Unix()
	statePath := filepath.Join(t.TempDir(), "discovery.state.json")

	applyCalls := 0
	opts := DiscoveryOptions{
		DiscoveryStatePath:     statePath,
		FlashGatewayPath:       filepath.Join(t.TempDir(), "no-flash"),
		ImageDetailsPath:       filepath.Join(t.TempDir(), "no-img"),
		LocalFQDN:              "",
		DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
		Now:                    func() time.Time { return now },
		VerifyOperationalCreds: func(time.Time) error { return errors.New("pending") },
		ApplyCandidate: func(context.Context, DiscoveryCandidate) error {
			applyCalls++
			return nil
		},
		CheckControllerOnline: func(context.Context, DiscoveryCandidate) (bool, error) {
			return true, nil
		},
	}

	// Start ONLINE via Option 224.
	rec := &DiscoveryStateRecord{
		State:              DiscoveryStateOnline,
		Candidate:          &DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "wss://opt224.example.com:15002"},
		LastLeaseOption224: "opt224.example.com:15002",
		LastLeaseExpiry:    expiry,
	}

	// 1. Transient KV read error BEFORE expiry -> stays ONLINE, no apply/restart, expiry unchanged.
	opts.ReadDHCPLease = func(context.Context) (*WANDHCPLease, error) {
		return nil, errors.New("nats timeout")
	}
	rec, err := StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateOnline || rec.LastLeaseExpiry != expiry || applyCalls != 0 {
		t.Fatalf("expected ONLINE retained across transient KV error, got rec=%+v applyCalls=%d err=%v", rec, applyCalls, err)
	}

	// 2. Transient KV read error PAST original expiry -> withdraws active DHCP candidate.
	now = time.Unix(expiry+1, 0).UTC()
	recExpired, err := StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || recExpired.State != DiscoveryStateDiscover || recExpired.Candidate != nil || recExpired.LastLeaseExpiry != 0 {
		t.Fatalf("expected withdrawal once original expiry passed, got rec=%+v err=%v", recExpired, err)
	}

	// 3. Confirmed RELEASE before expiry -> withdraws immediately and invokes ClearCandidate when no fallback exists.
	clearCalls := 0
	opts.ClearCandidate = func(context.Context) error {
		clearCalls++
		return nil
	}
	now = time.Unix(expiry-60, 0).UTC()
	rec.LastLeaseExpiry = expiry
	rec.State = DiscoveryStateOnline
	rec.Candidate = &DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "wss://opt224.example.com:15002"}
	rec.LastLeaseOption224 = "opt224.example.com:15002"
	opts.ReadDHCPLease = func(context.Context) (*WANDHCPLease, error) {
		return &WANDHCPLease{EventType: "RELEASE", LeaseExpiry: 0, Timestamp: now.Unix()}, nil
	}
	recReleased, err := StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || recReleased.State != DiscoveryStateDiscover || recReleased.Candidate != nil || recReleased.LastLeaseOption224 != "" || clearCalls != 1 {
		t.Fatalf("expected immediate withdrawal and ClearCandidate on confirmed RELEASE, got rec=%+v clearCalls=%d err=%v", recReleased, clearCalls, err)
	}

	// 4. Verify clearDiscoveryCandidateSerialized removes cloud.url and cloud.tls.server_name.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	lockPath := filepath.Join(dir, "pki2-lifecycle.lock")
	_ = os.WriteFile(cfgPath, []byte(`{"cloud":{"url":"wss://opt224.example.com:15002","tls":{"server_name":"opt224.example.com","ca_file":"/etc/olg/device-certs/ca.pem"}}}`), 0o600)
	if err := clearDiscoveryCandidateSerialized(context.Background(), cfgPath, "", lockPath); err != nil {
		t.Fatalf("clearDiscoveryCandidateSerialized failed: %v", err)
	}
	raw, _ := os.ReadFile(cfgPath)
	if strings.Contains(string(raw), "opt224.example.com") {
		t.Fatalf("expected withdrawn controller cleared from config.json, got %s", string(raw))
	}
}

func TestDiscoveryFSMLazyCDSNotCalledWhenOnlineOrLocalAvailable(t *testing.T) {
	now := time.Now().UTC()
	statePath := filepath.Join(t.TempDir(), "discovery.state.json")
	var cdsCalls atomic.Int32

	opts := DiscoveryOptions{
		DiscoveryStatePath:     statePath,
		FlashGatewayPath:       filepath.Join(t.TempDir(), "no-flash"),
		ImageDetailsPath:       filepath.Join(t.TempDir(), "no-img"),
		LocalFQDN:              "",
		DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
		Now:                    func() time.Time { return now },
		VerifyOperationalCreds: func(time.Time) error { return nil },
		QueryCDS: func(context.Context, string) (string, error) {
			cdsCalls.Add(1)
			return "cds.example.com:15002", nil
		},
		ReadDHCPLease: func(context.Context) (*WANDHCPLease, error) {
			return &WANDHCPLease{
				EventType:   "BOUND",
				LeaseIP:     "192.0.2.10",
				LeaseExpiry: now.Add(time.Hour).Unix(),
				Option224:   "opt224.example.com:15002",
				Timestamp:   now.Add(-time.Minute).Unix(),
			}, nil
		},
		ApplyCandidate:        func(context.Context, DiscoveryCandidate) error { return nil },
		CheckControllerOnline: func(context.Context, DiscoveryCandidate) (bool, error) { return true, nil },
	}

	// 1. Selecting local Option 224 and staying ONLINE across repeated polls -> 0 CDS calls.
	rec, err := StepDiscoveryFSM(context.Background(), opts, nil)
	if err != nil || rec.State != DiscoveryStateOnline {
		t.Fatalf("expected ONLINE via Option 224, got rec=%+v err=%v", rec, err)
	}
	for i := 0; i < 5; i++ {
		rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
		if err != nil || rec.State != DiscoveryStateOnline {
			t.Fatalf("poll %d failed: rec=%+v err=%v", i, rec, err)
		}
	}
	if cdsCalls.Load() != 0 {
		t.Fatalf("expected 0 CDS calls while local Option 224 is selected/ONLINE, got %d", cdsCalls.Load())
	}

	// 2. Exhausted local candidate -> lazily calls CDS and recovers!
	rec.State = DiscoveryStateDiscover
	rec.Candidate = nil
	rec.AttemptedCandidates = markCandidateAttempted(nil, DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "wss://opt224.example.com:15002"})
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.State != DiscoveryStateOnline || rec.Candidate == nil || rec.Candidate.Source != "cds" {
		t.Fatalf("expected lazy CDS recovery after local candidates exhausted, got rec=%+v err=%v", rec, err)
	}
	if cdsCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 CDS call when local exhausted, got %d", cdsCalls.Load())
	}

	// 3. EST_BOOTSTRAP_PENDING with no local candidates -> 0 additional CDS calls.
	opts.ReadDHCPLease = func(context.Context) (*WANDHCPLease, error) { return nil, nil }
	opts.VerifyOperationalCreds = func(time.Time) error { return errors.New("no operational cert") }
	recPending, err := StepDiscoveryFSM(context.Background(), opts, nil)
	if err != nil || !recPending.ESTBootstrapPending || cdsCalls.Load() != 1 {
		t.Fatalf("expected 0 CDS calls when EST pending, got rec=%+v cdsCalls=%d err=%v", recPending, cdsCalls.Load(), err)
	}
}

func TestDiscoveryFSMSurfacesSaveStateErrors(t *testing.T) {
	now := time.Now().UTC()
	// Use a path where the parent is a regular file so saveDiscoveryState fails deterministically.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	_ = os.WriteFile(blocker, []byte("x"), 0o644)
	badStatePath := filepath.Join(blocker, "discovery.state.json")

	opts := DiscoveryOptions{
		DiscoveryStatePath:     badStatePath,
		FlashGatewayPath:       filepath.Join(t.TempDir(), "no-flash"),
		ImageDetailsPath:       filepath.Join(t.TempDir(), "no-img"),
		LocalFQDN:              "",
		DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
		ReadDHCPLease:          func(context.Context) (*WANDHCPLease, error) { return nil, nil },
		VerifyOperationalCreds: func(time.Time) error { return errors.New("pending") },
		Now:                    func() time.Time { return now },
	}

	// 1. No-candidate early return surfaces saveDiscoveryState error.
	rec, err := StepDiscoveryFSM(context.Background(), opts, nil)
	if err == nil || !strings.Contains(err.Error(), "save discovery state") || rec == nil {
		t.Fatalf("expected save discovery state error on no-candidate branch, got rec=%+v err=%v", rec, err)
	}

	// 2. Failed-apply early return preserves BOTH apply error and saveDiscoveryState error.
	opts.ReadDHCPLease = func(context.Context) (*WANDHCPLease, error) {
		return &WANDHCPLease{
			EventType:   "BOUND",
			LeaseIP:     "192.0.2.10",
			LeaseExpiry: now.Add(time.Hour).Unix(),
			Option224:   "ctrl.example.com:15002",
			Timestamp:   now.Add(-time.Minute).Unix(),
		}, nil
	}
	opts.ApplyCandidate = func(context.Context, DiscoveryCandidate) error {
		return errors.New("apply boom")
	}
	rec, err = StepDiscoveryFSM(context.Background(), opts, nil)
	if err == nil || !strings.Contains(err.Error(), "apply boom") || !strings.Contains(err.Error(), "save discovery state") {
		t.Fatalf("expected both apply and save errors preserved, got rec=%+v err=%v", rec, err)
	}
	if rec == nil || len(rec.AttemptedCandidates) != 1 {
		t.Fatalf("expected in-memory attempted candidate preserved for retry, got %+v", rec)
	}
}

func TestDiscoveryFSMPendingClearRetryAndStartStoppedClient(t *testing.T) {
	now := time.Now().UTC()
	statePath := filepath.Join(t.TempDir(), "discovery.state.json")

	clearCalls := 0
	failClear := true
	opts := DiscoveryOptions{
		DiscoveryStatePath:     statePath,
		FlashGatewayPath:       filepath.Join(t.TempDir(), "no-flash"),
		ImageDetailsPath:       filepath.Join(t.TempDir(), "no-img"),
		LocalFQDN:              "",
		DNSResolver:            func(context.Context, string) ([]string, error) { return nil, errors.New("no dns") },
		VerifyOperationalCreds: func(time.Time) error { return errors.New("pending") },
		Now:                    func() time.Time { return now },
		ReadDHCPLease: func(context.Context) (*WANDHCPLease, error) {
			return &WANDHCPLease{EventType: "RELEASE", LeaseExpiry: 0, Timestamp: now.Unix()}, nil
		},
		ClearCandidate: func(context.Context) error {
			clearCalls++
			if failClear {
				return errors.New("docker stop timeout")
			}
			return nil
		},
	}

	// 1. Initial RELEASE where ClearCandidate fails -> PendingClear stays true.
	rec := &DiscoveryStateRecord{
		State:              DiscoveryStateOnline,
		Candidate:          &DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "wss://old.example.com:15002"},
		LastLeaseOption224: "old.example.com:15002",
		LastLeaseExpiry:    now.Add(time.Hour).Unix(),
	}
	rec, err := StepDiscoveryFSM(context.Background(), opts, rec)
	if err == nil || !rec.PendingClear || clearCalls != 1 {
		t.Fatalf("expected PendingClear=true after failed ClearCandidate, got rec=%+v calls=%d err=%v", rec, clearCalls, err)
	}

	// 2. Next poll retries ClearCandidate even though Candidate is already nil; clears PendingClear on success.
	failClear = false
	rec, err = StepDiscoveryFSM(context.Background(), opts, rec)
	if err != nil || rec.PendingClear || clearCalls != 2 {
		t.Fatalf("expected PendingClear retried and cleared on success, got rec=%+v calls=%d err=%v", rec, clearCalls, err)
	}

	// 3. When ucentral-client is stopped and lifecycle authorizes onboarding, apply starts it (`up -d`).
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	_ = os.MkdirAll(binDir, 0o755)
	cfgPath := filepath.Join(dir, "config.json")
	composeFile := filepath.Join(dir, "docker-compose.yml")
	lockPath := filepath.Join(dir, "pki2-lifecycle.lock")
	cloudStatePath := filepath.Join(dir, "cloud-state.json")
	rebootMarkerPath := filepath.Join(dir, "reboot-required")
	upLog := filepath.Join(dir, "up.log")

	_ = os.WriteFile(cfgPath, []byte(`{"cloud":{"tls":{"ca_file":"/etc/olg/device-certs/ca.pem"}}}`), 0o600)
	_ = os.WriteFile(composeFile, []byte("services: {}\n"), 0o644)
	readyJSON, _ := json.Marshal(CloudStateRecord{
		State:            CloudStateUCentralStarted,
		CredentialsState: CloudStateCredentialsReady,
	})
	_ = os.WriteFile(cloudStatePath, readyJSON, 0o600)

	dockerScript := `#!/bin/sh
if [ "$1" = "compose" ] && [ "$4" = "ps" ]; then
  exit 0
fi
if [ "$1" = "compose" ] && [ "$4" = "up" ]; then
  echo "$*" >> "` + upLog + `"
  exit 0
fi
exit 0
`
	_ = os.WriteFile(filepath.Join(binDir, "docker"), []byte(dockerScript), 0o755)
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	cand := DiscoveryCandidate{Source: "dhcp_option_224", Endpoint: "new.example.com:15002"}
	if err := applyDiscoveryCandidateSerialized(context.Background(), cfgPath, composeFile, lockPath, cloudStatePath, rebootMarkerPath, cand); err != nil {
		t.Fatalf("expected apply to start stopped client, got %v", err)
	}
	rawUp, _ := os.ReadFile(upLog)
	if !strings.Contains(string(rawUp), "up -d ucentral-client") {
		t.Fatalf("expected docker compose up -d ucentral-client invoked, got %q", string(rawUp))
	}
}

func TestReadUCentralWSStatusIncrementalCursor(t *testing.T) {
	resetUCentralLogCursor()
	defer resetUCentralLogCursor()

	binDir := t.TempDir()
	modeFile := filepath.Join(t.TempDir(), "mode")
	dockerScript := `#!/bin/sh
mode=$(cat "` + modeFile + `" 2>/dev/null || echo "initial")
if [ "$1" = "inspect" ]; then
  if [ "$mode" = "restarted" ]; then
    echo "2026-12-24T08:00:00Z"
  else
    echo "2026-12-24T07:00:00Z"
  fi
  exit 0
fi
if [ "$1" = "logs" ]; then
  if [ "$mode" = "initial" ]; then
    echo "Initializing WSClient for wss://openwifi3.routerarchitects.com:15002..."
    echo "[WS STATE] Changed to: connected"
  elif [ "$mode" = "rotated" ]; then
    echo "heartbeat ok"
  elif [ "$mode" = "restarted" ]; then
    echo "Initializing WSClient for wss://other.example.com:15002..."
    echo "[WS STATE] Changed to: connecting"
  fi
  exit 0
fi
exit 1
`
	_ = os.WriteFile(filepath.Join(binDir, "docker"), []byte(dockerScript), 0o755)
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	// 1. Initial read captures initURL + connected.
	_ = os.WriteFile(modeFile, []byte("initial"), 0o644)
	u, st, err := readUCentralWSStatusFromDocker(context.Background(), "cid-1")
	if err != nil || u != "wss://openwifi3.routerarchitects.com:15002" || st != "connected" {
		t.Fatalf("initial read failed: url=%q state=%q err=%v", u, st, err)
	}

	// 2. Subsequent incremental read with no WS state lines (simulating log rotation) retains cached state.
	_ = os.WriteFile(modeFile, []byte("rotated"), 0o644)
	u, st, err = readUCentralWSStatusFromDocker(context.Background(), "cid-1")
	if err != nil || u != "wss://openwifi3.routerarchitects.com:15002" || st != "connected" {
		t.Fatalf("incremental read dropped cached state: url=%q state=%q err=%v", u, st, err)
	}

	// 3. Container restart (new StartedAt) resets cache and reads new state.
	_ = os.WriteFile(modeFile, []byte("restarted"), 0o644)
	u, st, err = readUCentralWSStatusFromDocker(context.Background(), "cid-1")
	if err != nil || u != "wss://other.example.com:15002" || st != "connecting" {
		t.Fatalf("restart did not reset cached state: url=%q state=%q err=%v", u, st, err)
	}
}
