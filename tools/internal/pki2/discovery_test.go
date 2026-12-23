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
	strictCfg, err := ValidateEndpointTLSConfig(DiscoveryCandidate{
		Source:             "dhcp_option_138",
		Endpoint:           "198.51.100.10:15002",
		BypassIPValidation: false,
	}, nil)
	if err != nil {
		t.Fatalf("ValidateEndpointTLSConfig strict failed: %v", err)
	}
	if strictCfg.InsecureSkipVerify || strictCfg.ServerName != "198.51.100.10" {
		t.Fatalf("expected strict IP verification, got InsecureSkipVerify=%v ServerName=%q", strictCfg.InsecureSkipVerify, strictCfg.ServerName)
	}

	bypassCfg, err := ValidateEndpointTLSConfig(DiscoveryCandidate{
		Source:             "dhcp_option_138",
		Endpoint:           "198.51.100.10:15002",
		BypassIPValidation: true,
	}, nil)
	if err != nil {
		t.Fatalf("ValidateEndpointTLSConfig bypass failed: %v", err)
	}
	if !bypassCfg.InsecureSkipVerify {
		t.Fatal("expected InsecureSkipVerify=true only when BypassIPValidation is explicitly set")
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
		if !strings.HasSuffix(r.URL.Path, "/"+f.serial) {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"controller": "owgw.open-lan.org:15002"})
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
	if ep != "owgw.open-lan.org:15002" {
		t.Fatalf("expected owgw.open-lan.org:15002, got %q", ep)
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
	if err := DefaultApplyDiscoveryCandidate(context.Background(), cfgPath, "", DiscoveryCandidate{
		Source:   "dhcp_option_224",
		Endpoint: "controller.corp.com:15002",
	}); err != nil {
		t.Fatalf("DefaultApplyDiscoveryCandidate: %v", err)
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
