package pki2

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type lifecycleFixture struct {
	rootDir       string
	factoryDir    string
	deviceDir     string
	cfgPath       string
	bootCtxPath   string
	localPath     string
	cloudPath     string
	rebootPath    string
	lockPath      string
	authLockPath  string
	composePath   string
	rootCA        *testCA
	intCA         *testCA
	serial        string
	now           time.Time
	estServerPool *x509.CertPool
}

func newLifecycleFixture(t *testing.T, factoryVerified, isolationConfirmed bool) *lifecycleFixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	rootCA := newTestCA(t, "OpenLAN Root CA", true, nil, now)
	intCA := newTestCA(t, "OpenLAN Issuing CA", true, rootCA, now)
	const serial = "089798eeb450"

	birthKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, _, birthPEM := newTestLeaf(t, leafSpec{
		CN:        serial,
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.AddDate(15, 0, 0),
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:    x509.ECDSAWithSHA256,
		SignerKey: birthKey,
		Parent:    intCA,
	})
	birthKeyDER, _ := x509.MarshalPKCS8PrivateKey(birthKey)
	birthKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: birthKeyDER})

	rootDir := t.TempDir()
	f := &lifecycleFixture{
		rootDir:     rootDir,
		factoryDir:  filepath.Join(rootDir, "factory"),
		deviceDir:   filepath.Join(rootDir, "device-certs"),
		cfgPath:     filepath.Join(rootDir, "config.json"),
		bootCtxPath: filepath.Join(rootDir, "run/boot-pki2-context.json"),
		localPath:   filepath.Join(rootDir, "run/local-state.json"),
		cloudPath:   filepath.Join(rootDir, "run/cloud-state.json"),
		rebootPath:   filepath.Join(rootDir, "run/reboot-required"),
		lockPath:     filepath.Join(rootDir, "run/lifecycle.lock"),
		authLockPath: filepath.Join(rootDir, "run/auth.lock"),
		composePath:  filepath.Join(rootDir, "docker-compose.yml"),
		rootCA:      rootCA,
		intCA:       intCA,
		serial:      serial,
		now:         now,
	}
	_ = os.MkdirAll(f.factoryDir, 0o755)
	_ = os.MkdirAll(f.deviceDir, 0o755)
	_ = os.MkdirAll(filepath.Dir(f.bootCtxPath), 0o755)
	_ = os.WriteFile(f.composePath, []byte("services:\n  ucentral-client:\n    image: test\n"), 0o644)
	_ = os.WriteFile(filepath.Join(f.factoryDir, "birth.ca"), rootCA.PEM, 0o444)
	_ = os.WriteFile(filepath.Join(f.factoryDir, "birth.crt"), append(birthPEM, intCA.PEM...), 0o444)
	_ = os.WriteFile(filepath.Join(f.factoryDir, "birth.key"), birthKeyPEM, 0o400)
	_ = os.WriteFile(filepath.Join(f.factoryDir, "serial.txt"), []byte(serial+"\n"), 0o444)

	ctxBytes, _ := json.Marshal(BootPKI2Context{
		BootID:             "boot-123",
		ExecutionID:        "exec-1",
		FactoryVerified:    factoryVerified,
		Serial:             serial,
		IsolationConfirmed: isolationConfirmed,
		ComposeFile:        f.composePath,
		FactoryDir:         f.factoryDir,
		DeviceCertsDir:     f.deviceDir,
		HostConfigPath:     f.cfgPath,
		LocalState:         "READY",
	})
	_ = os.WriteFile(f.bootCtxPath, ctxBytes, 0o600)
	_ = os.WriteFile(f.localPath, []byte(`{"state":"READY","vyos":"reachable","nats":"ready"}`), 0o644)
	return f
}

func testBootIDReader() func() (string, error) {
	return func() (string, error) { return "boot-123", nil }
}

func (f *lifecycleFixture) readCloudState(t *testing.T) CloudStateRecord {
	t.Helper()
	data, err := os.ReadFile(f.cloudPath)
	if err != nil {
		t.Fatalf("read cloud state: %v", err)
	}
	var rec CloudStateRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatalf("parse cloud state: %v", err)
	}
	return rec
}

func TestLifecycleHTTP202Exceeds600sPreservesSameCSRAndRecovers(t *testing.T) {
	f := newLifecycleFixture(t, true, false)

	var seenCSRs [][]byte
	var pollCount atomic.Int32

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/est/cacerts", func(w http.ResponseWriter, r *http.Request) {
		der, _ := EncodePKCS7CertsOnly([]*x509.Certificate{f.intCA.Cert})
		w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(der)))
	})
	mux.HandleFunc("/.well-known/est/simpleenroll", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seenCSRs = append(seenCSRs, body)
		n := pollCount.Add(1)
		if n == 1 {
			w.Header().Set("Retry-After", "300")
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if n <= 4 {
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusAccepted)
			return
		}
		csrDER, _ := DecodeBase64Body(body)
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		opTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(100 + int64(n)),
			Subject:      pkix.Name{CommonName: f.serial, Organization: []string{"OpenLAN"}},
			NotBefore:    f.now.Add(-time.Hour),
			NotAfter:     f.now.AddDate(2, 0, 0),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		opDER, err := x509.CreateCertificate(rand.Reader, opTmpl, f.intCA.Cert, csr.PublicKey, f.intCA.Key)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		opCert, _ := x509.ParseCertificate(opDER)
		p7, _ := EncodePKCS7CertsOnly([]*x509.Certificate{opCert})
		w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(p7)))
	})

	clientCAPool := x509.NewCertPool()
	clientCAPool.AddCert(f.rootCA.Cert)
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  clientCAPool,
	}
	srv.StartTLS()
	defer srv.Close()

	_ = os.WriteFile(f.cfgPath, []byte(`{"est_url":"`+srv.URL+`/.well-known/est","environment":"production"}`), 0o444)
	srvPool := x509.NewCertPool()
	srvPool.AddCert(srv.Certificate())

	curTime := f.now
	var isolationCalls, ucentralStarts atomic.Int32
	opts := LifecycleOptions{
		BootContextPath:    f.bootCtxPath,
		LocalStatePath:     f.localPath,
		CloudStatePath:     f.cloudPath,
		RebootRequiredPath: f.rebootPath,
		LifecycleLockPath:  f.lockPath,
		JournalPath:        filepath.Join(filepath.Dir(f.lockPath), "credential-generation.json"),
		AuthLockPath:       f.authLockPath,
		ReadBootID:         testBootIDReader(),
		HostEnvironment:    EnvProduction,
		SkipEgressCheck:    true,
		ExtraRootCAs:       srvPool,
		InitialBackoff:     10 * time.Second,
		MaxBackoff:         60 * time.Second,
		Now:                func() time.Time { return curTime },
		Sleep: func(_ context.Context, d time.Duration) error {
			curTime = curTime.Add(d)
			return nil
		},
		VerifyIsolation: func(context.Context, string) error {
			// Fail isolation on first attempt (F25), then confirm on second.
			if isolationCalls.Add(1) == 1 {
				return errors.New("ISOLATION_FAILURE: docker daemon busy")
			}
			return nil
		},
		StartUCentral: func(context.Context, string) error {
			ucentralStarts.Add(1)
			return nil
		},
	}

	// Simulate worker restart mid-202:
	// Step 1: VerifyIsolation fails (10s backoff)
	// Step 2: Isolation succeeds, /simpleenroll returns 202 with Retry-After: 300
	partialOpts := opts
	partialOpts.MaxSteps = 2
	_ = RunLifecycle(context.Background(), partialOpts)
	if ucentralStarts.Load() != 0 {
		t.Fatal("ucentral-client must not start while isolation failed or HTTP 202 is pending")
	}
	if pollCount.Load() != 1 {
		t.Fatalf("expected 1 EST poll after step 2, got %d", pollCount.Load())
	}
	rec := f.readCloudState(t)
	if rec.State != CloudStateEnrollmentPending || !rec.PendingCSR {
		t.Fatalf("expected ENROLLMENT_PENDING with PendingCSR=true, got %+v", rec)
	}
	wantNext300 := f.now.Add(10*time.Second + 300*time.Second).UTC().Format(time.RFC3339)
	if rec.NextRetry != wantNext300 {
		t.Fatalf("expected Retry-After: 300 to be honored (%s), got NextRetry=%s", wantNext300, rec.NextRetry)
	}

	// Simulate an early worker restart at +120s (before 300s has elapsed): must NOT poll EST early.
	curTime = f.now.Add(10*time.Second + 120*time.Second)
	done, wait, _, stepErr := RunLifecycleStep(context.Background(), opts, 0)
	if done || stepErr != nil {
		t.Fatalf("expected early step before Retry-After: 300 to remain pending, got done=%v err=%v", done, stepErr)
	}
	if pollCount.Load() != 1 {
		t.Fatalf("worker must NOT poll EST before Retry-After: 300 expires (polls=%d)", pollCount.Load())
	}
	if wait != 180*time.Second {
		t.Fatalf("expected remaining wait of 180s before 300s deadline, got %s", wait)
	}
	curTime = curTime.Add(wait)

	// Resume lifecycle in a new worker run; total 202 wait exceeds 600s (300s + 3*120s = 660s).
	if err := RunLifecycle(context.Background(), opts); err != nil {
		t.Fatalf("RunLifecycle failed: %v", err)
	}
	if pollCount.Load() != 5 {
		t.Fatalf("expected 5 EST polls (1 x 300s + 3 x 120s + 1 x 200), got %d", pollCount.Load())
	}
	for i := 1; i < len(seenCSRs); i++ {
		if !bytes.Equal(seenCSRs[0], seenCSRs[i]) {
			t.Fatalf("poll %d used a different CSR than poll 0", i)
		}
	}
	if curTime.Sub(f.now) < 660*time.Second {
		t.Fatalf("expected simulated clock to advance >= 660s across 300s+3x120s 202s, got %s", curTime.Sub(f.now))
	}
	if ucentralStarts.Load() != 1 {
		t.Fatalf("expected ucentral-client to start once, got %d", ucentralStarts.Load())
	}
	if rec := f.readCloudState(t); rec.State != CloudStateUCentralStarted || rec.CredentialsState != CloudStateCredentialsReady || rec.ConnectivityState != ConnectivityUnknown {
		t.Fatalf("expected UCENTRAL_STARTED with CREDENTIALS_READY and UNKNOWN connectivity, got %+v", rec)
	}
	if _, err := os.Stat(filepath.Join(f.deviceDir, PendingEnrollFileName)); !os.IsNotExist(err) {
		t.Fatal("pending-enroll.json must be removed after enrollment succeeds")
	}
}

func TestLifecycleTransientRecoveryAndPermanentBlock(t *testing.T) {
	f := newLifecycleFixture(t, true, true)

	var mode atomic.Int32 // 0 = 503 transient, 1 = 200 success, 2 = 403 permanent
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/est/cacerts", func(w http.ResponseWriter, r *http.Request) {
		der, _ := EncodePKCS7CertsOnly([]*x509.Certificate{f.intCA.Cert})
		w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(der)))
	})
	mux.HandleFunc("/.well-known/est/simpleenroll", func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0:
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		case 2:
			http.Error(w, "forbidden", http.StatusForbidden)
		default:
			body, _ := io.ReadAll(r.Body)
			csrDER, _ := DecodeBase64Body(body)
			csr, _ := x509.ParseCertificateRequest(csrDER)
			opTmpl := &x509.Certificate{
				SerialNumber: big.NewInt(200),
				Subject:      pkix.Name{CommonName: f.serial, Organization: []string{"OpenLAN"}},
				NotBefore:    f.now.Add(-time.Hour),
				NotAfter:     f.now.AddDate(2, 0, 0),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			}
			opDER, _ := x509.CreateCertificate(rand.Reader, opTmpl, f.intCA.Cert, csr.PublicKey, f.intCA.Key)
			opCert, _ := x509.ParseCertificate(opDER)
			p7, _ := EncodePKCS7CertsOnly([]*x509.Certificate{opCert})
			w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
			_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(p7)))
		}
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	_ = os.WriteFile(f.cfgPath, []byte(`{"est_url":"`+srv.URL+`/.well-known/est","environment":"production"}`), 0o444)
	srvPool := x509.NewCertPool()
	srvPool.AddCert(srv.Certificate())

	curTime := f.now
	var egressCalls, ucentralStarts atomic.Int32
	opts := LifecycleOptions{
		BootContextPath:    f.bootCtxPath,
		LocalStatePath:     f.localPath,
		CloudStatePath:     f.cloudPath,
		RebootRequiredPath: f.rebootPath,
		LifecycleLockPath:  f.lockPath,
		JournalPath:        filepath.Join(filepath.Dir(f.lockPath), "credential-generation.json"),
		AuthLockPath:       f.authLockPath,
		ReadBootID:         testBootIDReader(),
		HostEnvironment:    EnvProduction,
		ExtraRootCAs:       srvPool,
		InitialBackoff:     10 * time.Second,
		MaxBackoff:         time.Minute,
		RouteChecker: func(string) error {
			if egressCalls.Add(1) == 1 {
				return errors.New("WAN down")
			}
			return nil
		},
		DNSResolver: func(context.Context, string) ([]string, error) {
			return []string{"127.0.0.1"}, nil
		},
		Now: func() time.Time { return curTime },
		Sleep: func(_ context.Context, d time.Duration) error {
			curTime = curTime.Add(d)
			return nil
		},
		VerifyIsolation: func(context.Context, string) error { return nil },
		StartUCentral: func(context.Context, string) error {
			ucentralStarts.Add(1)
			return nil
		},
	}

	// Step 1: WAN down -> transient ENROLLMENT_PENDING
	done, wait, attempt, err := RunLifecycleStep(context.Background(), opts, 0)
	if done || err == nil || wait != 10*time.Second || attempt != 1 {
		t.Fatalf("expected transient WAN failure with 10s backoff, got done=%v wait=%s attempt=%d err=%v", done, wait, attempt, err)
	}

	// Step 2: HTTP 503 -> transient ENROLLMENT_PENDING with exponential backoff (20s)
	opts.SkipEgressCheck = true
	done, wait, attempt, err = RunLifecycleStep(context.Background(), opts, attempt)
	if done || err == nil || wait != 20*time.Second || attempt != 2 {
		t.Fatalf("expected transient 503 with 20s backoff, got done=%v wait=%s attempt=%d err=%v", done, wait, attempt, err)
	}

	// Step 3: HTTP 403 -> permanent ENROLLMENT_BLOCKED (stops rapid retries)
	mode.Store(2)
	done, _, _, err = RunLifecycleStep(context.Background(), opts, attempt)
	if !done || !IsPermanentESTError(err) {
		t.Fatalf("expected permanent stop on HTTP 403, got done=%v err=%v", done, err)
	}
	if rec := f.readCloudState(t); rec.State != CloudStateEnrollmentBlocked || !rec.Permanent {
		t.Fatalf("expected ENROLLMENT_BLOCKED permanent state, got %+v", rec)
	}

	// Step 4: Recover to HTTP 200 -> CLOUD_READY without reboot
	mode.Store(1)
	if err := RunLifecycle(context.Background(), opts); err != nil {
		t.Fatalf("expected recovery to CLOUD_READY, got %v", err)
	}
	if ucentralStarts.Load() != 1 {
		t.Fatalf("expected 1 ucentral start after recovery, got %d", ucentralStarts.Load())
	}

	// Step 5: Reboot with valid operational credentials while EST is completely down -> reuses cert, no EST call.
	_ = os.WriteFile(f.cfgPath, []byte(`{"est_url":"https://127.0.0.1:1/.well-known/est","environment":"production"}`), 0o444)
	if err := RunLifecycle(context.Background(), opts); err != nil {
		t.Fatalf("expected valid operational credentials to succeed while EST is down: %v", err)
	}
	if ucentralStarts.Load() != 2 {
		t.Fatalf("expected second start on reboot with valid cert, got %d", ucentralStarts.Load())
	}
}

func TestLifecycleBlocksInvalidFactoryAndResetRace(t *testing.T) {
	// 1. Invalid factory identity -> ENROLLMENT_BLOCKED, no EST, no uCentral.
	f := newLifecycleFixture(t, false, true)
	var estCalled, ucentralCalled atomic.Bool
	opts := LifecycleOptions{
		BootContextPath:    f.bootCtxPath,
		LocalStatePath:     f.localPath,
		CloudStatePath:     f.cloudPath,
		RebootRequiredPath: f.rebootPath,
		LifecycleLockPath:  f.lockPath,
		JournalPath:        filepath.Join(filepath.Dir(f.lockPath), "credential-generation.json"),
		AuthLockPath:       f.authLockPath,
		ReadBootID:         testBootIDReader(),
		HostEnvironment:    EnvProduction,
		VerifyIsolation:    func(context.Context, string) error { return nil },
		StartUCentral:      func(context.Context, string) error { ucentralCalled.Store(true); return nil },
		EnrollStep: func(context.Context, ESTClientOptions, *PendingEnrollState) (*ESTEnrollmentResult, *PendingEnrollState, error) {
			estCalled.Store(true)
			return nil, nil, nil
		},
	}
	if err := RunLifecycle(context.Background(), opts); err == nil {
		t.Fatal("expected error when factory_verified=false")
	}
	if estCalled.Load() || ucentralCalled.Load() {
		t.Fatal("EST and ucentral-client must never run when factory_verified=false")
	}
	if rec := f.readCloudState(t); rec.State != CloudStateEnrollmentBlocked || !rec.Permanent {
		t.Fatalf("expected ENROLLMENT_BLOCKED, got %+v", rec)
	}

	// 2. Reset marker created mid-enrollment must block ucentral-client start.
	f2 := newLifecycleFixture(t, true, true)
	opts2 := opts
	opts2.BootContextPath = f2.bootCtxPath
	opts2.LocalStatePath = f2.localPath
	opts2.CloudStatePath = f2.cloudPath
	opts2.RebootRequiredPath = f2.rebootPath
	opts2.LifecycleLockPath = f2.lockPath
	opts2.EnrollStep = func(context.Context, ESTClientOptions, *PendingEnrollState) (*ESTEnrollmentResult, *PendingEnrollState, error) {
		// Simulate reset_appliance.sh establishing reboot-required while EST response was in flight.
		_ = os.WriteFile(f2.rebootPath, []byte("factory-reset\n"), 0o644)
		return &ESTEnrollmentResult{Serial: f2.serial}, nil, nil
	}
	if err := RunLifecycle(context.Background(), opts2); err == nil || !strings.Contains(err.Error(), "reset") {
		t.Fatalf("expected reset race guard error, got %v", err)
	}
	if ucentralCalled.Load() {
		t.Fatal("ucentral-client must not start after reset marker is created")
	}

	// 3. /cacerts returning HTTP 403 must be classified as permanent (ENROLLMENT_BLOCKED).
	f3 := newLifecycleFixture(t, true, true)
	srv403 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/cacerts") {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		http.Error(w, "unexpected endpoint", http.StatusBadRequest)
	}))
	defer srv403.Close()
	_ = os.WriteFile(f3.cfgPath, []byte(`{"est_url":"`+srv403.URL+`/.well-known/est","environment":"production"}`), 0o444)
	srv403Pool := x509.NewCertPool()
	srv403Pool.AddCert(srv403.Certificate())

	var ucentral403Called atomic.Bool
	done, _, _, err := RunLifecycleStep(context.Background(), LifecycleOptions{
		BootContextPath:    f3.bootCtxPath,
		LocalStatePath:     f3.localPath,
		CloudStatePath:     f3.cloudPath,
		RebootRequiredPath: f3.rebootPath,
		LifecycleLockPath:  f3.lockPath,
		JournalPath:        filepath.Join(filepath.Dir(f3.lockPath), "credential-generation.json"),
		AuthLockPath:       f3.authLockPath,
		ReadBootID:         testBootIDReader(),
		HostEnvironment:    EnvProduction,
		SkipEgressCheck:    true,
		ExtraRootCAs:       srv403Pool,
		VerifyIsolation:    func(context.Context, string) error { return nil },
		StartUCentral:      func(context.Context, string) error { ucentral403Called.Store(true); return nil },
	}, 0)
	if !done || !IsPermanentESTError(err) {
		t.Fatalf("expected /cacerts 403 to be permanent and stop retries, got done=%v err=%v", done, err)
	}
	if ucentral403Called.Load() {
		t.Fatal("ucentral-client must not start on /cacerts 403")
	}
	if rec := f3.readCloudState(t); rec.State != CloudStateEnrollmentBlocked || !rec.Permanent {
		t.Fatalf("expected ENROLLMENT_BLOCKED permanent state on /cacerts 403, got %+v", rec)
	}

	// 4. Missing consumer path (cert.pem) after EnrollStep must block ucentral-client start.
	f4 := newLifecycleFixture(t, true, true)
	var ucentralMissingConsumer atomic.Bool
	done, _, _, err = RunLifecycleStep(context.Background(), LifecycleOptions{
		BootContextPath:    f4.bootCtxPath,
		LocalStatePath:     f4.localPath,
		CloudStatePath:     f4.cloudPath,
		RebootRequiredPath: f4.rebootPath,
		LifecycleLockPath:  f4.lockPath,
		JournalPath:        filepath.Join(filepath.Dir(f4.lockPath), "credential-generation.json"),
		AuthLockPath:       f4.authLockPath,
		ReadBootID:         testBootIDReader(),
		HostEnvironment:    EnvProduction,
		VerifyIsolation:    func(context.Context, string) error { return nil },
		StartUCentral:      func(context.Context, string) error { ucentralMissingConsumer.Store(true); return nil },
		EnrollStep: func(ctx context.Context, estOpts ESTClientOptions, pending *PendingEnrollState) (*ESTEnrollmentResult, *PendingEnrollState, error) {
			// Write valid operational.pem/operational.ca/key.pem, but omit consumer cert.pem symlink.
			opKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			_, _, opCertPEM := newTestLeaf(t, leafSpec{
				CN:           f4.serial,
				NotBefore:    f4.now.Add(-time.Hour),
				NotAfter:     f4.now.AddDate(2, 0, 0),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKU:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
				SigAlg:       x509.ECDSAWithSHA256,
				SignerKey:    opKey,
				Parent:       f4.intCA,
			})
			opKeyDER, _ := x509.MarshalPKCS8PrivateKey(opKey)
			_ = os.WriteFile(filepath.Join(f4.deviceDir, "operational.pem"), opCertPEM, 0o644)
			_ = os.WriteFile(filepath.Join(f4.deviceDir, "operational.ca"), f4.intCA.PEM, 0o644)
			_ = os.WriteFile(filepath.Join(f4.deviceDir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: opKeyDER}), 0o600)
			return &ESTEnrollmentResult{Serial: f4.serial}, nil, nil
		},
	}, 0)
	if !done || err == nil || !strings.Contains(err.Error(), "cert.pem") {
		t.Fatalf("expected missing consumer path cert.pem to fail post-install verification, got done=%v err=%v", done, err)
	}
	if ucentralMissingConsumer.Load() {
		t.Fatal("ucentral-client must not start when consumer path cert.pem is missing")
	}
}

func TestLifecycleUCentralImageMissingCorruptTimeoutAndRecovery(t *testing.T) {
	f := newLifecycleFixture(t, true, true)

	// Pre-install valid operational credentials + consumer symlinks so we verify
	// zero EST enrollment calls occur during uCentral image recovery.
	opKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	opCert, _, opCertPEM := newTestLeaf(t, leafSpec{
		CN:           f.serial,
		NotBefore:    f.now.Add(-time.Hour),
		NotAfter:     f.now.AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKU:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:       x509.ECDSAWithSHA256,
		SignerKey:    opKey,
		Parent:       f.intCA,
	})
	opKeyDER, _ := x509.MarshalPKCS8PrivateKey(opKey)
	opKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: opKeyDER})
	if _, _, _, err := installOperationalCredentials(f.deviceDir, opCert, []*x509.Certificate{f.intCA.Cert}, opKeyPEM); err != nil {
		t.Fatalf("installOperationalCredentials: %v", err)
	}
	_ = opCertPEM

	var estCalls, ucentralStarts atomic.Int32
	var imgState atomic.Int32 // 0 = missing, 1 = corrupt/timeout, 2 = restored
	curTime := f.now

	opts := LifecycleOptions{
		BootContextPath:    f.bootCtxPath,
		LocalStatePath:     f.localPath,
		CloudStatePath:     f.cloudPath,
		RebootRequiredPath: f.rebootPath,
		LifecycleLockPath:  f.lockPath,
		JournalPath:        filepath.Join(filepath.Dir(f.lockPath), "credential-generation.json"),
		AuthLockPath:       f.authLockPath,
		ReadBootID:         testBootIDReader(),
		HostEnvironment:    EnvProduction,
		InitialBackoff:     10 * time.Second,
		MaxBackoff:         60 * time.Second,
		Now:                func() time.Time { return curTime },
		Sleep: func(_ context.Context, d time.Duration) error {
			curTime = curTime.Add(d)
			return nil
		},
		VerifyIsolation: func(context.Context, string) error { return nil },
		EnsureUCentralImg: func(context.Context, string, string) error {
			switch imgState.Load() {
			case 0:
				return errors.New(`cloud image "ucentral-client:latest" missing from local Docker cache`)
			case 1:
				return errors.New(`cloud image "ucentral-client:latest" unavailable and offline load failed: ucentral-client.tar: context deadline exceeded`)
			default:
				return nil
			}
		},
		EnrollStep: func(context.Context, ESTClientOptions, *PendingEnrollState) (*ESTEnrollmentResult, *PendingEnrollState, error) {
			estCalls.Add(1)
			return nil, nil, errors.New("EST must not be called when valid operational certs exist")
		},
		StartUCentral: func(context.Context, string) error {
			ucentralStarts.Add(1)
			return nil
		},
	}

	// Step 1: Missing image -> ENROLLMENT_PENDING with explicit missing-image reason, 0 EST calls.
	done, wait, attempt, err := RunLifecycleStep(context.Background(), opts, 0)
	if done || err == nil || wait != 10*time.Second || attempt != 1 {
		t.Fatalf("expected missing image retry, got done=%v wait=%s attempt=%d err=%v", done, wait, attempt, err)
	}
	if rec := f.readCloudState(t); rec.State != CloudStateCredentialsReady || rec.ContainerState != "IMAGE_UNAVAILABLE" || !strings.Contains(rec.LastError, "missing") {
		t.Fatalf("expected CREDENTIALS_READY + IMAGE_UNAVAILABLE in cloud state, got %+v", rec)
	}
	if ucentralStarts.Load() != 0 || estCalls.Load() != 0 {
		t.Fatalf("expected 0 starts and 0 EST calls, got starts=%d est=%d", ucentralStarts.Load(), estCalls.Load())
	}

	// Step 2: Corrupt/timed-out archive -> ENROLLMENT_PENDING with 20s backoff, 0 EST calls.
	imgState.Store(1)
	done, wait, attempt, err = RunLifecycleStep(context.Background(), opts, attempt)
	if done || err == nil || wait != 20*time.Second || attempt != 2 {
		t.Fatalf("expected corrupt/timeout image retry, got done=%v wait=%s attempt=%d err=%v", done, wait, attempt, err)
	}
	if rec := f.readCloudState(t); rec.State != CloudStateCredentialsReady || rec.ContainerState != "IMAGE_UNAVAILABLE" || !strings.Contains(rec.LastError, "offline load failed") {
		t.Fatalf("expected CREDENTIALS_READY + IMAGE_UNAVAILABLE offline load failure in cloud state, got %+v", rec)
	}

	// Step 3: Restore image -> recovers automatically without reboot or EST enrollment.
	imgState.Store(2)
	if err := RunLifecycle(context.Background(), opts); err != nil {
		t.Fatalf("expected automatic recovery when ucentral image is restored, got %v", err)
	}
	if ucentralStarts.Load() != 1 {
		t.Fatalf("expected 1 ucentral start after image recovery, got %d", ucentralStarts.Load())
	}
	if estCalls.Load() != 0 {
		t.Fatalf("expected zero EST enrollment calls during image recovery, got %d", estCalls.Load())
	}
	if rec := f.readCloudState(t); rec.State != CloudStateUCentralStarted || rec.ConnectivityState != ConnectivityUnknown {
		t.Fatalf("expected UCENTRAL_STARTED with UNKNOWN connectivity after image recovery, got %+v", rec)
	}
}

func TestLifecycleRevokesStaleAuthorizationAndSerializesActivation(t *testing.T) {
	// 1. Reject wrong boot_id, non-READY local state, missing execution_id, and symlinked handoff.
	f := newLifecycleFixture(t, true, true)
	baseOpts := LifecycleOptions{
		BootContextPath:    f.bootCtxPath,
		LocalStatePath:     f.localPath,
		CloudStatePath:     f.cloudPath,
		RebootRequiredPath: f.rebootPath,
		LifecycleLockPath:  f.lockPath,
		JournalPath:        filepath.Join(filepath.Dir(f.lockPath), "credential-generation.json"),
		AuthLockPath:       f.authLockPath,
		HostEnvironment:    EnvProduction,
		ReadBootID:         func() (string, error) { return "different-boot-id", nil },
		VerifyIsolation:    func(context.Context, string) error { return nil },
		StartUCentral:      func(context.Context, string) error { t.Fatal("must not start ucentral"); return nil },
	}
	if done, _, _, err := RunLifecycleStep(context.Background(), baseOpts, 0); !done || err == nil || !strings.Contains(err.Error(), "boot_id mismatch") {
		t.Fatalf("expected boot_id mismatch rejection, got done=%v err=%v", done, err)
	}

	// Non-READY local state (INITIALIZING) must wait pending, not authorize EST.
	baseOpts.ReadBootID = testBootIDReader()
	_ = os.WriteFile(f.localPath, []byte(`{"state":"INITIALIZING"}`), 0o644)
	if done, _, _, err := RunLifecycleStep(context.Background(), baseOpts, 0); done || err == nil || !strings.Contains(err.Error(), "INITIALIZING") {
		t.Fatalf("expected INITIALIZING local state to pause pending, got done=%v err=%v", done, err)
	}
	_ = os.WriteFile(f.localPath, []byte(`{"state":"READY"}`), 0o644)

	// Symlinked boot context must be rejected.
	realCtx := f.bootCtxPath + ".real"
	_ = os.Rename(f.bootCtxPath, realCtx)
	_ = os.Symlink(realCtx, f.bootCtxPath)
	if done, _, _, err := RunLifecycleStep(context.Background(), baseOpts, 0); !done || err == nil || !strings.Contains(err.Error(), "non-regular") {
		t.Fatalf("expected symlinked boot context to be rejected, got done=%v err=%v", done, err)
	}
	_ = os.Remove(f.bootCtxPath)
	_ = os.Rename(realCtx, f.bootCtxPath)

	// 2. Orchestrator restart supersedes execution_id during an in-flight EST 200 response:
	//    late response must NOT install credentials or start ucentral-client.
	f2 := newLifecycleFixture(t, true, true)
	var ucentralStarts2 atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/est/cacerts", func(w http.ResponseWriter, r *http.Request) {
		der, _ := EncodePKCS7CertsOnly([]*x509.Certificate{f2.intCA.Cert})
		w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(der)))
	})
	mux.HandleFunc("/.well-known/est/simpleenroll", func(w http.ResponseWriter, r *http.Request) {
		// Simulate orchestrator restarting and revoking execution_id "exec-1" while EST is in flight.
		_ = withAuthLock(f2.authLockPath, 2*time.Second, func() error {
			_ = os.WriteFile(f2.localPath, []byte(`{"state":"INITIALIZING"}`), 0o644)
			_ = os.Remove(f2.bootCtxPath)
			return nil
		})

		body, _ := io.ReadAll(r.Body)
		csrDER, _ := DecodeBase64Body(body)
		csr, _ := x509.ParseCertificateRequest(csrDER)
		opTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(500),
			Subject:      pkix.Name{CommonName: f2.serial, Organization: []string{"OpenLAN"}},
			NotBefore:    f2.now.Add(-time.Hour),
			NotAfter:     f2.now.AddDate(2, 0, 0),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		opDER, _ := x509.CreateCertificate(rand.Reader, opTmpl, f2.intCA.Cert, csr.PublicKey, f2.intCA.Key)
		opCert, _ := x509.ParseCertificate(opDER)
		p7, _ := EncodePKCS7CertsOnly([]*x509.Certificate{opCert})
		w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(p7)))
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	_ = os.WriteFile(f2.cfgPath, []byte(`{"est_url":"`+srv.URL+`/.well-known/est","environment":"production"}`), 0o444)
	srvPool := x509.NewCertPool()
	srvPool.AddCert(srv.Certificate())

	_, _, _, err := RunLifecycleStep(context.Background(), LifecycleOptions{
		BootContextPath:    f2.bootCtxPath,
		LocalStatePath:     f2.localPath,
		CloudStatePath:     f2.cloudPath,
		RebootRequiredPath: f2.rebootPath,
		LifecycleLockPath:  f2.lockPath,
		JournalPath:        filepath.Join(filepath.Dir(f2.lockPath), "credential-generation.json"),
		AuthLockPath:       f2.authLockPath,
		HostEnvironment:    EnvProduction,
		SkipEgressCheck:    true,
		ExtraRootCAs:       srvPool,
		ReadBootID:         testBootIDReader(),
		Now:                func() time.Time { return f2.now },
		VerifyIsolation:    func(context.Context, string) error { return nil },
		EnsureUCentralImg:  func(context.Context, string, string) error { return nil },
		StartUCentral:      func(context.Context, string) error { ucentralStarts2.Add(1); return nil },
	}, 0)
	if err == nil || !errors.Is(err, errAuthorizationRevoked) {
		t.Fatalf("expected errAuthorizationRevoked when orchestrator restarted mid-EST, got %v", err)
	}
	if ucentralStarts2.Load() != 0 {
		t.Fatal("ucentral-client must not start after execution_id revocation")
	}
	if _, statErr := os.Stat(filepath.Join(f2.deviceDir, "operational.pem")); !os.IsNotExist(statErr) {
		t.Fatal("operational.pem must not be installed after execution_id revocation")
	}

	// 3. Reuse path raced against authorization invalidation must block start, then recover on new handoff.
	f3 := newLifecycleFixture(t, true, true)
	opKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	opCert, _, _ := newTestLeaf(t, leafSpec{
		CN:           f3.serial,
		NotBefore:    f3.now.Add(-time.Hour),
		NotAfter:     f3.now.AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKU:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:       x509.ECDSAWithSHA256,
		SignerKey:    opKey,
		Parent:       f3.intCA,
	})
	opKeyDER, _ := x509.MarshalPKCS8PrivateKey(opKey)
	if _, _, _, instErr := installOperationalCredentials(f3.deviceDir, opCert, []*x509.Certificate{f3.intCA.Cert}, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: opKeyDER})); instErr != nil {
		t.Fatalf("installOperationalCredentials: %v", instErr)
	}
	var ucentralStarts3 atomic.Int32
	opts3 := LifecycleOptions{
		BootContextPath:    f3.bootCtxPath,
		LocalStatePath:     f3.localPath,
		CloudStatePath:     f3.cloudPath,
		RebootRequiredPath: f3.rebootPath,
		LifecycleLockPath:  f3.lockPath,
		JournalPath:        filepath.Join(filepath.Dir(f3.lockPath), "credential-generation.json"),
		AuthLockPath:       f3.authLockPath,
		HostEnvironment:    EnvProduction,
		ReadBootID:         testBootIDReader(),
		Now:                func() time.Time { return f3.now },
		VerifyIsolation:    func(context.Context, string) error { return nil },
		EnsureUCentralImg: func(context.Context, string, string) error {
			// Supersede execution_id right before StartUCentral is authorized.
			newCtxBytes, _ := json.Marshal(BootPKI2Context{
				BootID:             "boot-123",
				ExecutionID:        "exec-2",
				FactoryVerified:    true,
				Serial:             f3.serial,
				IsolationConfirmed: true,
				ComposeFile:        f3.composePath,
				FactoryDir:         f3.factoryDir,
				DeviceCertsDir:     f3.deviceDir,
				HostConfigPath:     f3.cfgPath,
				LocalState:         "READY",
			})
			return os.WriteFile(f3.bootCtxPath, newCtxBytes, 0o600)
		},
		StartUCentral: func(context.Context, string) error { ucentralStarts3.Add(1); return nil },
	}
	if done, _, _, rErr := RunLifecycleStep(context.Background(), opts3, 0); !done || rErr == nil || !strings.Contains(rErr.Error(), "superseded") {
		t.Fatalf("expected superseded execution_id on reuse path, got done=%v err=%v", done, rErr)
	}
	if ucentralStarts3.Load() != 0 {
		t.Fatal("ucentral-client must not start when execution_id was superseded on reuse path")
	}

	// Recover on the new valid handoff ("exec-2").
	opts3.EnsureUCentralImg = func(context.Context, string, string) error { return nil }
	if err := RunLifecycle(context.Background(), opts3); err != nil {
		t.Fatalf("expected recovery on valid new handoff, got %v", err)
	}
	if ucentralStarts3.Load() != 1 {
		t.Fatalf("expected 1 ucentral start after valid new handoff, got %d", ucentralStarts3.Load())
	}
}

func TestLifecycleRetryAfterUsesReceiptTimeAndHandlesPersistenceErrors(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	curTime := f.now

	var seenCSRs [][]byte
	var pollCount atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/est/cacerts", func(w http.ResponseWriter, r *http.Request) {
		// Simulate 120s elapsed during WAN/cacerts before /simpleenroll.
		curTime = curTime.Add(120 * time.Second)
		der, _ := EncodePKCS7CertsOnly([]*x509.Certificate{f.intCA.Cert})
		w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(der)))
	})
	mux.HandleFunc("/.well-known/est/simpleenroll", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seenCSRs = append(seenCSRs, body)
		n := pollCount.Add(1)
		if n == 1 {
			// Simulate another 70s network delay before HTTP 202 is received (total 190s after iteration start).
			curTime = curTime.Add(70 * time.Second)
			w.Header().Set("Retry-After", "300")
			w.WriteHeader(http.StatusAccepted)
			return
		}
		csrDER, _ := DecodeBase64Body(body)
		csr, _ := x509.ParseCertificateRequest(csrDER)
		opTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(700),
			Subject:      pkix.Name{CommonName: f.serial, Organization: []string{"OpenLAN"}},
			NotBefore:    curTime.Add(-time.Hour),
			NotAfter:     curTime.AddDate(2, 0, 0),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		opDER, _ := x509.CreateCertificate(rand.Reader, opTmpl, f.intCA.Cert, csr.PublicKey, f.intCA.Key)
		opCert, _ := x509.ParseCertificate(opDER)
		p7, _ := EncodePKCS7CertsOnly([]*x509.Certificate{opCert})
		w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(p7)))
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	_ = os.WriteFile(f.cfgPath, []byte(`{"est_url":"`+srv.URL+`/.well-known/est","environment":"production"}`), 0o444)
	srvPool := x509.NewCertPool()
	srvPool.AddCert(srv.Certificate())

	var ucentralStarts atomic.Int32
	opts := LifecycleOptions{
		BootContextPath:    f.bootCtxPath,
		LocalStatePath:     f.localPath,
		CloudStatePath:     f.cloudPath,
		RebootRequiredPath: f.rebootPath,
		LifecycleLockPath:  f.lockPath,
		JournalPath:        filepath.Join(filepath.Dir(f.lockPath), "credential-generation.json"),
		AuthLockPath:       f.authLockPath,
		HostEnvironment:    EnvProduction,
		SkipEgressCheck:    true,
		ExtraRootCAs:       srvPool,
		ReadBootID:         testBootIDReader(),
		Now:                func() time.Time { return curTime },
		Sleep: func(_ context.Context, d time.Duration) error {
			curTime = curTime.Add(d)
			return nil
		},
		VerifyIsolation:   func(context.Context, string) error { return nil },
		EnsureUCentralImg: func(context.Context, string, string) error { return nil },
		StartUCentral:     func(context.Context, string) error { ucentralStarts.Add(1); return nil },
	}

	// Iteration starts at f.now, HTTP 202 received at f.now + 190s -> deadline must be f.now + 490s.
	done, wait, _, err := RunLifecycleStep(context.Background(), opts, 0)
	if done || err != nil {
		t.Fatalf("expected HTTP 202 pending step, got done=%v err=%v", done, err)
	}
	wantDeadline := f.now.Add((190 + 300) * time.Second).UTC().Format(time.RFC3339)
	if rec := f.readCloudState(t); rec.NextRetry != wantDeadline {
		t.Fatalf("expected NextRetry=%s (from receipt time), got %s", wantDeadline, rec.NextRetry)
	}
	if wait != 300*time.Second {
		t.Fatalf("expected wait=300s, got %s", wait)
	}

	// Advance to f.now + 350s (past iteration-start+300s, but BEFORE receipt-time+300s): must NOT poll!
	curTime = f.now.Add(350 * time.Second)
	done, wait, _, err = RunLifecycleStep(context.Background(), opts, 0)
	if done || err != nil || pollCount.Load() != 1 {
		t.Fatalf("must not poll before receipt-time deadline; polls=%d done=%v err=%v", pollCount.Load(), done, err)
	}
	if wait != 140*time.Second {
		t.Fatalf("expected remaining wait 140s, got %s", wait)
	}

	// Corrupt pending-enroll.json -> must surface error and NOT issue a replacement CSR.
	pendingPath := filepath.Join(f.deviceDir, PendingEnrollFileName)
	savedPending, _ := os.ReadFile(pendingPath)
	_ = os.WriteFile(pendingPath, []byte("{corrupt-json"), 0o600)
	done, _, _, readErr := RunLifecycleStep(context.Background(), opts, 0)
	if done || readErr == nil || pollCount.Load() != 1 {
		t.Fatalf("expected corrupt pending state to fail without polling EST, got done=%v err=%v polls=%d", done, readErr, pollCount.Load())
	}

	// Restore valid pending state and advance to receipt-time deadline -> completes with same CSR.
	_ = os.WriteFile(pendingPath, savedPending, 0o600)
	curTime = f.now.Add(490 * time.Second)
	if err := RunLifecycle(context.Background(), opts); err != nil {
		t.Fatalf("expected RunLifecycle completion at deadline, got %v", err)
	}
	if pollCount.Load() != 2 || len(seenCSRs) != 2 || !bytes.Equal(seenCSRs[0], seenCSRs[1]) {
		t.Fatalf("expected 2 polls with identical CSR, polls=%d len=%d", pollCount.Load(), len(seenCSRs))
	}
	if ucentralStarts.Load() != 1 {
		t.Fatalf("expected 1 ucentral start, got %d", ucentralStarts.Load())
	}
}

func TestLifecycleIdempotentUCentralReconciliation(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	authPath := filepath.Join(f.rootDir, "run/ucentral-auth.json")

	// Install valid operational credentials (generations/001).
	opKey1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	opCert1, _, _ := newTestLeaf(t, leafSpec{
		CN:           f.serial,
		NotBefore:    f.now.Add(-time.Hour),
		NotAfter:     f.now.AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKU:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:       x509.ECDSAWithSHA256,
		SignerKey:    opKey1,
		Parent:       f.intCA,
	})
	opKey1DER, _ := x509.MarshalPKCS8PrivateKey(opKey1)
	if _, _, _, err := installOperationalCredentials(f.deviceDir, opCert1, []*x509.Certificate{f.intCA.Cert}, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: opKey1DER})); err != nil {
		t.Fatalf("installOperationalCredentials gen1: %v", err)
	}

	var running atomic.Bool
	var curCID string
	var inspectErr error
	var isolationCalls, startCalls, estCalls atomic.Int32

	opts := LifecycleOptions{
		BootContextPath:    f.bootCtxPath,
		LocalStatePath:     f.localPath,
		CloudStatePath:     f.cloudPath,
		RebootRequiredPath: f.rebootPath,
		LifecycleLockPath:  f.lockPath,
		JournalPath:        filepath.Join(filepath.Dir(f.lockPath), "credential-generation.json"),
		AuthLockPath:       f.authLockPath,
		UCentralAuthPath:   authPath,
		HostEnvironment:    EnvProduction,
		ReadBootID:         testBootIDReader(),
		Now:                func() time.Time { return f.now },
		InspectUCentral: func(context.Context, string) (*UCentralContainerState, error) {
			if inspectErr != nil {
				return nil, inspectErr
			}
			return &UCentralContainerState{
				Running:     running.Load(),
				ContainerID: curCID,
				Image:       DefaultUCentralImage,
			}, nil
		},
		VerifyIsolation: func(context.Context, string) error {
			isolationCalls.Add(1)
			running.Store(false)
			curCID = ""
			return nil
		},
		EnsureUCentralImg: func(context.Context, string, string) error { return nil },
		StartUCentral: func(context.Context, string) error {
			n := startCalls.Add(1)
			running.Store(true)
			curCID = "cid-" + string(rune('0'+n))
			return nil
		},
		EnrollStep: func(context.Context, ESTClientOptions, *PendingEnrollState) (*ESTEnrollmentResult, *PendingEnrollState, error) {
			estCalls.Add(1)
			return nil, nil, errors.New("EST must not be called")
		},
	}

	// 1. Initial start when container is not running -> starts cid-1, records ucentral-auth.json.
	if err := RunLifecycle(context.Background(), opts); err != nil {
		t.Fatalf("initial start failed: %v", err)
	}
	if startCalls.Load() != 1 || isolationCalls.Load() != 0 || estCalls.Load() != 0 {
		t.Fatalf("unexpected counts after initial start: start=%d iso=%d est=%d", startCalls.Load(), isolationCalls.Load(), estCalls.Load())
	}

	// 2. Repeated worker triggers while healthy -> NO-OP (0 stop, 0 start, 0 EST, same cid-1).
	for i := 0; i < 3; i++ {
		if err := RunLifecycle(context.Background(), opts); err != nil {
			t.Fatalf("repeated no-op run %d failed: %v", i, err)
		}
	}
	if startCalls.Load() != 1 || isolationCalls.Load() != 0 || estCalls.Load() != 0 || curCID != "cid-1" {
		t.Fatalf("expected pure no-op preserving cid-1, got start=%d iso=%d est=%d cid=%s", startCalls.Load(), isolationCalls.Load(), estCalls.Load(), curCID)
	}

	// 3. Container stops/crashes -> restarts without EST -> cid-2.
	running.Store(false)
	curCID = ""
	if err := RunLifecycle(context.Background(), opts); err != nil {
		t.Fatalf("container recovery failed: %v", err)
	}
	if startCalls.Load() != 2 || isolationCalls.Load() != 0 || curCID != "cid-2" {
		t.Fatalf("expected container recovery to cid-2 without isolation stop, got start=%d iso=%d cid=%s", startCalls.Load(), isolationCalls.Load(), curCID)
	}

	// 4. Unrecognized running container -> must isolate (stop) first, then start cid-3.
	curCID = "rogue-container-99"
	if err := RunLifecycle(context.Background(), opts); err != nil {
		t.Fatalf("unrecognized container reconciliation failed: %v", err)
	}
	if isolationCalls.Load() != 1 || startCalls.Load() != 3 || curCID != "cid-3" {
		t.Fatalf("expected isolation+restart for rogue container, got iso=%d start=%d cid=%s", isolationCalls.Load(), startCalls.Load(), curCID)
	}

	// 5. Credential generation changes (generations/002) -> deliberate reload once -> cid-4.
	opKey2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	opCert2, _, _ := newTestLeaf(t, leafSpec{
		CN:           f.serial,
		NotBefore:    f.now.Add(-time.Hour),
		NotAfter:     f.now.AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKU:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:       x509.ECDSAWithSHA256,
		SignerKey:    opKey2,
		Parent:       f.intCA,
	})
	opKey2DER, _ := x509.MarshalPKCS8PrivateKey(opKey2)
	if _, _, _, err := installOperationalCredentials(f.deviceDir, opCert2, []*x509.Certificate{f.intCA.Cert}, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: opKey2DER})); err != nil {
		t.Fatalf("installOperationalCredentials gen2: %v", err)
	}
	if err := RunLifecycle(context.Background(), opts); err != nil {
		t.Fatalf("credential generation reload failed: %v", err)
	}
	if isolationCalls.Load() != 2 || startCalls.Load() != 4 || curCID != "cid-4" {
		t.Fatalf("expected deliberate reload on gen2, got iso=%d start=%d cid=%s", isolationCalls.Load(), startCalls.Load(), curCID)
	}

	// 6. Docker inspect failure -> ISOLATION_FAILURE, no start, no EST.
	inspectErr = errors.New("docker daemon unresponsive")
	done, _, _, err := RunLifecycleStep(context.Background(), opts, 0)
	if done || err == nil {
		t.Fatalf("expected transient ISOLATION_FAILURE on inspect error, got done=%v err=%v", done, err)
	}
	if rec := f.readCloudState(t); rec.State != CloudStateIsolationFailure {
		t.Fatalf("expected ISOLATION_FAILURE state, got %+v", rec)
	}
}

func TestLifecyclePersistsKeyAndCSRBeforeSubmittingESTRequest(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	pendingPath := filepath.Join(f.deviceDir, PendingEnrollFileName)

	var seenCSRs [][]byte
	var postCount atomic.Int32
	ctx1, cancel1 := context.WithCancel(context.Background())

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/est/cacerts", func(w http.ResponseWriter, r *http.Request) {
		der, _ := EncodePKCS7CertsOnly([]*x509.Certificate{f.intCA.Cert})
		w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(der)))
	})
	mux.HandleFunc("/.well-known/est/simpleenroll", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seenCSRs = append(seenCSRs, body)
		n := postCount.Add(1)
		if n == 1 {
			// Verify pending-enroll.json was ALREADY persisted on disk before the request was sent.
			if _, statErr := os.Stat(pendingPath); statErr != nil {
				t.Errorf("pending-enroll.json must exist before /simpleenroll is submitted: %v", statErr)
			}
			// Simulate worker termination after request submission but before response processing.
			cancel1()
			return
		}
		csrDER, _ := DecodeBase64Body(body)
		csr, _ := x509.ParseCertificateRequest(csrDER)
		opTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(900),
			Subject:      pkix.Name{CommonName: f.serial, Organization: []string{"OpenLAN"}},
			NotBefore:    f.now.Add(-time.Hour),
			NotAfter:     f.now.AddDate(2, 0, 0),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		opDER, _ := x509.CreateCertificate(rand.Reader, opTmpl, f.intCA.Cert, csr.PublicKey, f.intCA.Key)
		opCert, _ := x509.ParseCertificate(opDER)
		p7, _ := EncodePKCS7CertsOnly([]*x509.Certificate{opCert})
		w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(p7)))
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	_ = os.WriteFile(f.cfgPath, []byte(`{"est_url":"`+srv.URL+`/.well-known/est","environment":"production"}`), 0o444)
	srvPool := x509.NewCertPool()
	srvPool.AddCert(srv.Certificate())

	var ucentralStarts atomic.Int32
	opts := LifecycleOptions{
		BootContextPath:    f.bootCtxPath,
		LocalStatePath:     f.localPath,
		CloudStatePath:     f.cloudPath,
		RebootRequiredPath: f.rebootPath,
		LifecycleLockPath:  f.lockPath,
		JournalPath:        filepath.Join(filepath.Dir(f.lockPath), "credential-generation.json"),
		AuthLockPath:       f.authLockPath,
		HostEnvironment:    EnvProduction,
		SkipEgressCheck:    true,
		ExtraRootCAs:       srvPool,
		ReadBootID:         testBootIDReader(),
		Now:                func() time.Time { return f.now },
		Sleep:              func(_ context.Context, d time.Duration) error { f.now = f.now.Add(d); return nil },
		VerifyIsolation:    func(context.Context, string) error { return nil },
		EnsureUCentralImg:  func(context.Context, string, string) error { return nil },
		StartUCentral:      func(context.Context, string) error { ucentralStarts.Add(1); return nil },
	}

	// 1. Run with ctx1 cancelled mid-request: must fail without starting uCentral, leaving pending-enroll.json on disk.
	_, _, _, err := RunLifecycleStep(ctx1, opts, 0)
	if err == nil {
		t.Fatal("expected error when worker terminated mid-request")
	}
	if postCount.Load() != 1 {
		t.Fatalf("expected 1 POST before termination, got %d", postCount.Load())
	}

	// 2. Resume in a fresh worker: must reuse the exact same CSR and complete.
	if err := RunLifecycle(context.Background(), opts); err != nil {
		t.Fatalf("expected resumed worker to complete: %v", err)
	}
	if postCount.Load() != 2 || len(seenCSRs) != 2 || !bytes.Equal(seenCSRs[0], seenCSRs[1]) {
		t.Fatalf("expected 2 POSTs with identical CSR after crash/restart, posts=%d len=%d", postCount.Load(), len(seenCSRs))
	}
	if ucentralStarts.Load() != 1 {
		t.Fatalf("expected 1 ucentral start, got %d", ucentralStarts.Load())
	}

	// 3. If persistence fails (device-certs dir read-only), /simpleenroll must NOT be submitted.
	f2 := newLifecycleFixture(t, true, true)
	var postCountBlocked atomic.Int32
	srvBlocked := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/cacerts") {
			der, _ := EncodePKCS7CertsOnly([]*x509.Certificate{f2.intCA.Cert})
			w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
			_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(der)))
			return
		}
		postCountBlocked.Add(1)
		http.Error(w, "should not be called", http.StatusInternalServerError)
	}))
	defer srvBlocked.Close()
	_ = os.WriteFile(f2.cfgPath, []byte(`{"est_url":"`+srvBlocked.URL+`/.well-known/est","environment":"production"}`), 0o444)
	srvBlockedPool := x509.NewCertPool()
	srvBlockedPool.AddCert(srvBlocked.Certificate())

	_ = os.Chmod(f2.deviceDir, 0o555)
	defer func() { _ = os.Chmod(f2.deviceDir, 0o755) }()

	_, _, _, persistErr := RunLifecycleStep(context.Background(), LifecycleOptions{
		BootContextPath:    f2.bootCtxPath,
		LocalStatePath:     f2.localPath,
		CloudStatePath:     f2.cloudPath,
		RebootRequiredPath: f2.rebootPath,
		LifecycleLockPath:  f2.lockPath,
		JournalPath:        filepath.Join(filepath.Dir(f2.lockPath), "credential-generation.json"),
		AuthLockPath:       f2.authLockPath,
		HostEnvironment:    EnvProduction,
		SkipEgressCheck:    true,
		ExtraRootCAs:       srvBlockedPool,
		ReadBootID:         testBootIDReader(),
		Now:                func() time.Time { return f2.now },
		VerifyIsolation:    func(context.Context, string) error { return nil },
	}, 0)
	if persistErr == nil || !strings.Contains(persistErr.Error(), "persist pending key/CSR") {
		t.Fatalf("expected pre-submit persistence error, got %v", persistErr)
	}
	if postCountBlocked.Load() != 0 {
		t.Fatalf("expected 0 /simpleenroll POSTs when pre-submit persistence fails, got %d", postCountBlocked.Load())
	}
}

func TestLifecycleHTTP202PersistenceFailureDoesNotPollEarly(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	var mu sync.Mutex
	var csrs []string
	var pollTimes []time.Time

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/cacerts") {
			der, _ := EncodePKCS7CertsOnly([]*x509.Certificate{f.intCA.Cert})
			w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
			_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(der)))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/simpleenroll") {
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			nowSnap := f.now
			csrs = append(csrs, string(body))
			pollTimes = append(pollTimes, nowSnap)
			n := len(csrs)
			mu.Unlock()
			if n == 1 {
				// Simulate deviceDir becoming read-only before saving the 202 NextPollAt.
				_ = os.Chmod(f.deviceDir, 0o555)
				w.Header().Set("Retry-After", "300")
				w.WriteHeader(http.StatusAccepted)
				return
			}
			csrDER, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(string(body)))
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			opTmpl := &x509.Certificate{
				SerialNumber: big.NewInt(950),
				Subject:      pkix.Name{CommonName: f.serial, Organization: []string{"OpenLAN"}},
				NotBefore:    nowSnap.Add(-time.Hour),
				NotAfter:     nowSnap.AddDate(2, 0, 0),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			}
			opDER, err := x509.CreateCertificate(rand.Reader, opTmpl, f.intCA.Cert, csr.PublicKey, f.intCA.Key)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			issued, _ := x509.ParseCertificate(opDER)
			der, _ := EncodePKCS7CertsOnly([]*x509.Certificate{issued})
			w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
			_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(der)))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	defer func() { _ = os.Chmod(f.deviceDir, 0o755) }()

	_ = os.WriteFile(f.cfgPath, []byte(`{"est_url":"`+srv.URL+`/.well-known/est","environment":"production"}`), 0o444)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	t0 := f.now
	err := RunLifecycle(context.Background(), LifecycleOptions{
		BootContextPath:    f.bootCtxPath,
		LocalStatePath:     f.localPath,
		CloudStatePath:     f.cloudPath,
		RebootRequiredPath: f.rebootPath,
		LifecycleLockPath:  f.lockPath,
		JournalPath:        filepath.Join(filepath.Dir(f.lockPath), "credential-generation.json"),
		AuthLockPath:       f.authLockPath,
		HostEnvironment:    EnvProduction,
		SkipEgressCheck:    true,
		ExtraRootCAs:       pool,
		ReadBootID:         testBootIDReader(),
		InitialBackoff:     10 * time.Second,
		MaxBackoff:         60 * time.Second,
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return f.now
		},
		Sleep: func(_ context.Context, d time.Duration) error {
			mu.Lock()
			f.now = f.now.Add(d)
			elapsed := f.now.Sub(t0)
			mu.Unlock()
			// Restore write permission after 70s (several failed persistence retries at +10s, +30s, +70s).
			if elapsed >= 70*time.Second {
				_ = os.Chmod(f.deviceDir, 0o755)
			}
			return nil
		},
		VerifyIsolation: func(context.Context, string) error { return nil },
		StartUCentral:   func(context.Context, string) error { return nil },
	})
	if err != nil {
		t.Fatalf("RunLifecycle failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(csrs) != 2 {
		t.Fatalf("expected exactly 2 /simpleenroll POSTs (0 premature polls during persistence backoff), got %d", len(csrs))
	}
	if csrs[0] != csrs[1] {
		t.Fatalf("expected identical CSR across persistence recovery and Retry-After wait")
	}
	if pollTimes[1].Sub(pollTimes[0]) < 300*time.Second {
		t.Fatalf("polled early at %v (expected >= 300s after %v)", pollTimes[1], pollTimes[0])
	}
}

func TestLifecycleSecondHTTP202PersistenceFailureAndRestart(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	var mu sync.Mutex
	var csrs []string
	var pollTimes []time.Time

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/cacerts") {
			der, _ := EncodePKCS7CertsOnly([]*x509.Certificate{f.intCA.Cert})
			w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
			_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(der)))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/simpleenroll") {
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			nowSnap := f.now
			csrs = append(csrs, string(body))
			pollTimes = append(pollTimes, nowSnap)
			n := len(csrs)
			mu.Unlock()
			if n == 1 {
				w.Header().Set("Retry-After", "300")
				w.WriteHeader(http.StatusAccepted)
				return
			}
			if n == 2 {
				// Second HTTP 202: make deviceDir read-only so saving the new 10:10 deadline fails,
				// leaving the old 10:05 deadline inside pending-enroll.json.
				_ = os.Chmod(f.deviceDir, 0o555)
				w.Header().Set("Retry-After", "300")
				w.WriteHeader(http.StatusAccepted)
				return
			}
			csrDER, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(string(body)))
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			opTmpl := &x509.Certificate{
				SerialNumber: big.NewInt(951),
				Subject:      pkix.Name{CommonName: f.serial, Organization: []string{"OpenLAN"}},
				NotBefore:    nowSnap.Add(-time.Hour),
				NotAfter:     nowSnap.AddDate(2, 0, 0),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			}
			opDER, err := x509.CreateCertificate(rand.Reader, opTmpl, f.intCA.Cert, csr.PublicKey, f.intCA.Key)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			issued, _ := x509.ParseCertificate(opDER)
			der, _ := EncodePKCS7CertsOnly([]*x509.Certificate{issued})
			w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
			_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(der)))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	defer func() { _ = os.Chmod(f.deviceDir, 0o755) }()

	_ = os.WriteFile(f.cfgPath, []byte(`{"est_url":"`+srv.URL+`/.well-known/est","environment":"production"}`), 0o444)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	opts := LifecycleOptions{
		BootContextPath:    f.bootCtxPath,
		LocalStatePath:     f.localPath,
		CloudStatePath:     f.cloudPath,
		RebootRequiredPath: f.rebootPath,
		LifecycleLockPath:  f.lockPath,
		JournalPath:        filepath.Join(filepath.Dir(f.lockPath), "credential-generation.json"),
		AuthLockPath:       f.authLockPath,
		HostEnvironment:    EnvProduction,
		SkipEgressCheck:    true,
		ExtraRootCAs:       pool,
		ReadBootID:         testBootIDReader(),
		InitialBackoff:     10 * time.Second,
		MaxBackoff:         60 * time.Second,
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return f.now
		},
		Sleep: func(_ context.Context, d time.Duration) error {
			mu.Lock()
			f.now = f.now.Add(d)
			mu.Unlock()
			return nil
		},
		VerifyIsolation: func(context.Context, string) error { return nil },
		StartUCentral:   func(context.Context, string) error { return nil },
	}

	// 10:00 -> First HTTP 202 (Retry-After: 300 -> 10:05) succeeds in persisting.
	done, wait, _, err := RunLifecycleStep(context.Background(), opts, 0)
	if done || err != nil || wait != 300*time.Second {
		t.Fatalf("step 1 expected pending 300s, got done=%v wait=%v err=%v", done, wait, err)
	}

	// 10:05 -> Second HTTP 202 (Retry-After: 300 -> 10:10) fails to persist pending-enroll.json.
	mu.Lock()
	f.now = f.now.Add(300 * time.Second)
	mu.Unlock()
	done, _, _, err = RunLifecycleStep(context.Background(), opts, 0)
	if done || err == nil {
		t.Fatalf("step 2 expected persistence error, got done=%v err=%v", done, err)
	}
	_ = os.Chmod(f.deviceDir, 0o755)

	// 10:06 -> Worker restarts (fresh RunLifecycleStep): must reconcile 10:05 with 10:10 and wait 240s, NOT poll EST!
	mu.Lock()
	f.now = f.now.Add(60 * time.Second)
	mu.Unlock()
	done, wait, _, err = RunLifecycleStep(context.Background(), opts, 0)
	if done || err != nil || wait != 240*time.Second {
		t.Fatalf("restart step expected wait=240s (10:10 - 10:06), got done=%v wait=%v err=%v", done, wait, err)
	}
	mu.Lock()
	if len(csrs) != 2 {
		mu.Unlock()
		t.Fatalf("expected 0 premature EST polls after restart at 10:06, got %d total", len(csrs))
	}
	mu.Unlock()

	// Complete lifecycle: sleeps 240s to 10:10 and submits the 3rd POST with the same CSR.
	if err := RunLifecycle(context.Background(), opts); err != nil {
		t.Fatalf("RunLifecycle failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(csrs) != 3 {
		t.Fatalf("expected 3 /simpleenroll POSTs total, got %d", len(csrs))
	}
	if csrs[0] != csrs[1] || csrs[1] != csrs[2] {
		t.Fatalf("expected identical CSR across both HTTP 202s and restart")
	}
	if pollTimes[2].Sub(pollTimes[1]) < 300*time.Second {
		t.Fatalf("polled early at %v (expected >= 300s after %v)", pollTimes[2], pollTimes[1])
	}
}

func TestLifecyclePostStartInspectFailureRetainsCredentialsReadyAndRetriesWithoutEST(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	var estPosts atomic.Int32

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/cacerts") {
			der, _ := EncodePKCS7CertsOnly([]*x509.Certificate{f.intCA.Cert})
			w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
			_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(der)))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/simpleenroll") {
			estPosts.Add(1)
			body, _ := io.ReadAll(r.Body)
			csrDER, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(string(body)))
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			opTmpl := &x509.Certificate{
				SerialNumber: big.NewInt(960),
				Subject:      pkix.Name{CommonName: f.serial, Organization: []string{"OpenLAN"}},
				NotBefore:    f.now.Add(-time.Hour),
				NotAfter:     f.now.AddDate(2, 0, 0),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			}
			opDER, _ := x509.CreateCertificate(rand.Reader, opTmpl, f.intCA.Cert, csr.PublicKey, f.intCA.Key)
			issued, _ := x509.ParseCertificate(opDER)
			der, _ := EncodePKCS7CertsOnly([]*x509.Certificate{issued})
			w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
			_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(der)))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	_ = os.WriteFile(f.cfgPath, []byte(`{"est_url":"`+srv.URL+`/.well-known/est","environment":"production"}`), 0o444)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	// Simulate 3 post-start inspect failures (1: inspect error, 2: exited/not running, 3: empty container ID),
	// followed by a healthy running container with a valid container ID.
	var startCalls atomic.Int32
	var inspectPhase atomic.Int32
	opts := LifecycleOptions{
		BootContextPath:    f.bootCtxPath,
		LocalStatePath:     f.localPath,
		CloudStatePath:     f.cloudPath,
		RebootRequiredPath: f.rebootPath,
		LifecycleLockPath:  f.lockPath,
		JournalPath:        filepath.Join(filepath.Dir(f.lockPath), "credential-generation.json"),
		AuthLockPath:       f.authLockPath,
		UCentralAuthPath:   filepath.Join(filepath.Dir(f.cloudPath), "ucentral-auth.json"),
		HostEnvironment:    EnvProduction,
		SkipEgressCheck:    true,
		ExtraRootCAs:       pool,
		ReadBootID:         testBootIDReader(),
		InitialBackoff:     10 * time.Second,
		MaxBackoff:         60 * time.Second,
		Now:                func() time.Time { return f.now },
		Sleep:              func(_ context.Context, d time.Duration) error { f.now = f.now.Add(d); return nil },
		VerifyIsolation:    func(context.Context, string) error { return nil },
		EnsureUCentralImg:  func(context.Context, string, string) error { return nil },
		StartUCentral: func(context.Context, string) error {
			startCalls.Add(1)
			return nil
		},
		InspectUCentral: func(context.Context, string) (*UCentralContainerState, error) {
			// Only fail/degrade on post-start inspections (when startCalls > inspectPhase).
			if startCalls.Load() == 0 {
				return &UCentralContainerState{Running: false}, nil
			}
			phase := inspectPhase.Add(1)
			switch phase {
			case 1:
				return nil, errors.New("docker inspect failed")
			case 2, 3:
				// Before retry 2: not running; after start 2: still not running.
				return &UCentralContainerState{Running: false}, nil
			case 4:
				// Before retry 3: not running.
				return &UCentralContainerState{Running: false}, nil
			case 5:
				// After start 3: running, but missing container ID.
				return &UCentralContainerState{Running: true, ContainerID: "", Image: DefaultUCentralImage}, nil
			case 6:
				// Before retry 4: not running.
				return &UCentralContainerState{Running: false}, nil
			default:
				return &UCentralContainerState{Running: true, ContainerID: "cid-healthy", Image: DefaultUCentralImage}, nil
			}
		},
	}

	// Step 1: enrolls once, starts uCentral, post-start inspect fails -> CREDENTIALS_READY, not UCENTRAL_STARTED.
	done, _, nextAttempt, err := RunLifecycleStep(context.Background(), opts, 0)
	if done || err == nil {
		t.Fatalf("expected post-start inspect error, got done=%v err=%v", done, err)
	}
	if rec := f.readCloudState(t); rec.State != CloudStateCredentialsReady || rec.CredentialsState != CloudStateCredentialsReady {
		t.Fatalf("expected CREDENTIALS_READY after post-start inspect error, got %+v", rec)
	}

	// Step 2: container exited immediately after start -> CREDENTIALS_READY, 0 extra EST requests.
	done, _, nextAttempt, err = RunLifecycleStep(context.Background(), opts, nextAttempt)
	if done || err == nil {
		t.Fatalf("expected not-running error, got done=%v err=%v", done, err)
	}
	if rec := f.readCloudState(t); rec.State != CloudStateCredentialsReady || rec.ContainerState != "START_FAILED" {
		t.Fatalf("expected CREDENTIALS_READY/START_FAILED when container not running, got %+v", rec)
	}

	// Step 3: missing container ID -> CREDENTIALS_READY, 0 extra EST requests.
	done, _, nextAttempt, err = RunLifecycleStep(context.Background(), opts, nextAttempt)
	if done || err == nil {
		t.Fatalf("expected missing container ID error, got done=%v err=%v", done, err)
	}
	if rec := f.readCloudState(t); rec.State != CloudStateCredentialsReady {
		t.Fatalf("expected CREDENTIALS_READY when container ID missing, got %+v", rec)
	}

	// Step 4: healthy running container with valid ID -> UCENTRAL_STARTED, still only 1 EST enrollment.
	done, _, _, err = RunLifecycleStep(context.Background(), opts, nextAttempt)
	if !done || err != nil {
		t.Fatalf("expected UCENTRAL_STARTED on recovery, got done=%v err=%v", done, err)
	}
	if rec := f.readCloudState(t); rec.State != CloudStateUCentralStarted || rec.CredentialsState != CloudStateCredentialsReady {
		t.Fatalf("expected UCENTRAL_STARTED on recovery, got %+v", rec)
	}
	if estPosts.Load() != 1 {
		t.Fatalf("expected exactly 1 EST /simpleenroll request across activation retries, got %d", estPosts.Load())
	}
}

func TestInspectDockerUCentralAndImageIDVerification(t *testing.T) {
	// 1. Exercise inspectDockerUCentral directly with a mocked docker binary in PATH.
	binDir := t.TempDir()
	composeFile := filepath.Join(t.TempDir(), "docker-compose.yml")
	_ = os.WriteFile(composeFile, []byte("services:\n  ucentral-client:\n    image: ucentral-client:latest\n"), 0o644)

	modeFile := filepath.Join(t.TempDir(), "docker-mode")
	dockerScript := `#!/bin/sh
mode=$(cat "` + modeFile + `")
if [ "$1" = "compose" ]; then
  echo "cid-real-123"
  exit 0
fi
if [ "$1" = "inspect" ]; then
  case "$mode" in
    fail)
      echo "boom" >&2
      exit 1
      ;;
    timeout)
      sleep 2
      exit 0
      ;;
    blank)
      printf "   \n  \n"
      exit 0
      ;;
    mismatch)
      printf "ucentral-client:latest\nsha256:other-image\n"
      exit 0
      ;;
    ok)
      printf "ucentral-client:latest\nsha256:expected-image\n"
      exit 0
      ;;
  esac
fi
if [ "$1" = "image" ]; then
  echo "sha256:expected-image"
  exit 0
fi
exit 1
`
	_ = os.WriteFile(filepath.Join(binDir, "docker"), []byte(dockerScript), 0o755)
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	for _, tc := range []struct {
		mode    string
		wantSub string
	}{
		{"fail", "cid-real-123"},
		{"timeout", "cid-real-123"},
		{"blank", "cid-real-123"},
	} {
		_ = os.WriteFile(modeFile, []byte(tc.mode), 0o644)
		_, err := inspectDockerUCentral(context.Background(), composeFile, 100*time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
			t.Fatalf("mode %s: expected error mentioning %q, got %v", tc.mode, tc.wantSub, err)
		}
	}

	_ = os.WriteFile(modeFile, []byte("ok"), 0o644)
	st, err := inspectDockerUCentral(context.Background(), composeFile, time.Second)
	if err != nil {
		t.Fatalf("expected valid inspection on ok mode, got %v", err)
	}
	if !st.Running || st.ContainerID != "cid-real-123" || st.Image != DefaultUCentralImage || st.ImageID != "sha256:expected-image" {
		t.Fatalf("unexpected container state: %+v", st)
	}

	// 2. Lifecycle reuse + post-start verification using real inspectDockerUCentral + inspectDockerImageID.
	f := newLifecycleFixture(t, true, true)
	authPath := filepath.Join(filepath.Dir(f.cloudPath), "ucentral-auth.json")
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
	fp, gen := computeOperationalFingerprint(f.deviceDir)
	_ = saveUCentralAuthRecord(authPath, UCentralAuthRecord{
		BootID:                "boot-1",
		ExecutionID:           "exec-1",
		Serial:                f.serial,
		CredentialFingerprint: fp,
		CredentialGeneration:  gen,
		Image:                 DefaultUCentralImage,
		ImageID:               "sha256:expected-image",
		ContainerID:           "cid-real-123",
	})

	var startCalls, isoCalls, estCalls atomic.Int32
	opts := LifecycleOptions{
		BootContextPath:    f.bootCtxPath,
		LocalStatePath:     f.localPath,
		CloudStatePath:     f.cloudPath,
		RebootRequiredPath: f.rebootPath,
		LifecycleLockPath:  f.lockPath,
		JournalPath:        filepath.Join(filepath.Dir(f.lockPath), "credential-generation.json"),
		AuthLockPath:       f.authLockPath,
		UCentralAuthPath:   authPath,
		ComposeFile:        composeFile,
		HostEnvironment:    EnvProduction,
		ReadBootID:         testBootIDReader(),
		DockerCmdTimeout:   150 * time.Millisecond,
		Now:                func() time.Time { return f.now },
		VerifyIsolation:    func(context.Context, string) error { isoCalls.Add(1); return nil },
		EnsureUCentralImg:  func(context.Context, string, string) error { return nil },
		StartUCentral:      func(context.Context, string) error { startCalls.Add(1); return nil },
		InspectUCentral:    func(ctx context.Context, cf string) (*UCentralContainerState, error) { return inspectDockerUCentral(ctx, cf, 150*time.Millisecond) },
		ExpectedImageID:    func(ctx context.Context, img string) (string, error) { return inspectDockerImageID(ctx, img, 150*time.Millisecond) },
		EnrollStep: func(context.Context, ESTClientOptions, *PendingEnrollState) (*ESTEnrollmentResult, *PendingEnrollState, error) {
			estCalls.Add(1)
			return nil, nil, errors.New("EST must not be called")
		},
	}

	// 2a. Reuse rejected when docker inspect fails/times out/blank: must revoke auth AND invoke VerifyIsolation.
	for _, badMode := range []string{"fail", "timeout", "blank"} {
		_ = saveUCentralAuthRecord(authPath, UCentralAuthRecord{
			BootID:                "boot-1",
			ExecutionID:           "exec-1",
			Serial:                f.serial,
			CredentialFingerprint: fp,
			CredentialGeneration:  gen,
			Image:                 DefaultUCentralImage,
			ImageID:               "sha256:expected-image",
			ContainerID:           "cid-real-123",
		})
		beforeIso := isoCalls.Load()
		_ = os.WriteFile(modeFile, []byte(badMode), 0o644)
		done, _, _, stepErr := RunLifecycleStep(context.Background(), opts, 0)
		if done || stepErr == nil {
			t.Fatalf("mode %s: expected reuse rejection, got done=%v err=%v", badMode, done, stepErr)
		}
		if rec := f.readCloudState(t); rec.State == CloudStateUCentralStarted {
			t.Fatalf("mode %s: must not publish UCENTRAL_STARTED", badMode)
		}
		if _, statErr := os.Stat(authPath); !os.IsNotExist(statErr) {
			t.Fatalf("mode %s: expected auth record to be revoked on initial inspect failure, got err=%v", badMode, statErr)
		}
		if isoCalls.Load() != beforeIso+1 {
			t.Fatalf("mode %s: expected VerifyIsolation containment call on initial inspect failure (before=%d, after=%d)", badMode, beforeIso, isoCalls.Load())
		}
	}

	// 2b. Missing Image in auth record -> reuse rejected, triggers isolation+start, and post-start inspect fails on mismatch:
	// must revoke auth AND invoke VerifyIsolation to stop the unverified container.
	_ = saveUCentralAuthRecord(authPath, UCentralAuthRecord{
		BootID:                "boot-1",
		ExecutionID:           "exec-1",
		Serial:                f.serial,
		CredentialFingerprint: fp,
		CredentialGeneration:  gen,
		Image:                 "",
		ImageID:               "sha256:expected-image",
		ContainerID:           "cid-real-123",
	})
	_ = os.WriteFile(modeFile, []byte("mismatch"), 0o644)
	beforePostIso := isoCalls.Load()
	done, _, _, stepErr := RunLifecycleStep(context.Background(), opts, 0)
	if done || stepErr == nil {
		t.Fatalf("expected post-start mismatch rejection, got done=%v err=%v", done, stepErr)
	}
	if _, statErr := os.Stat(authPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected auth record to be withheld on post-start image mismatch, got err=%v", statErr)
	}
	if isoCalls.Load() != beforePostIso+2 {
		t.Fatalf("expected both pre-start and post-start VerifyIsolation containment calls (before=%d, after=%d)", beforePostIso, isoCalls.Load())
	}
	if rec := f.readCloudState(t); rec.State != CloudStateCredentialsReady || rec.ContainerState != "START_FAILED" {
		t.Fatalf("expected CREDENTIALS_READY/START_FAILED on post-start mismatch, got %+v", rec)
	}

	// 2c. Recover to ok mode -> post-start succeeds, writes auth record with ImageID, and next step takes no-op reuse path.
	_ = os.WriteFile(modeFile, []byte("ok"), 0o644)
	done, _, _, stepErr = RunLifecycleStep(context.Background(), opts, 0)
	if !done || stepErr != nil {
		t.Fatalf("expected recovery to UCENTRAL_STARTED, got done=%v err=%v", done, stepErr)
	}
	prevStarts := startCalls.Load()
	prevIso := isoCalls.Load()

	// No-op reuse path: 0 extra starts, 0 extra isolation, 0 EST calls.
	done, _, _, stepErr = RunLifecycleStep(context.Background(), opts, 0)
	if !done || stepErr != nil {
		t.Fatalf("expected no-op reuse to succeed, got done=%v err=%v", done, stepErr)
	}
	if startCalls.Load() != prevStarts || isoCalls.Load() != prevIso || estCalls.Load() != 0 {
		t.Fatalf("expected 0 restarts/isolation/EST on no-op reuse, got starts=%d->%d iso=%d->%d est=%d", prevStarts, startCalls.Load(), prevIso, isoCalls.Load(), estCalls.Load())
	}
}
