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
		rebootPath:  filepath.Join(rootDir, "run/reboot-required"),
		lockPath:    filepath.Join(rootDir, "run/lifecycle.lock"),
		composePath: filepath.Join(rootDir, "docker-compose.yml"),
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
		FactoryVerified:    factoryVerified,
		Serial:             serial,
		IsolationConfirmed: isolationConfirmed,
		ComposeFile:        f.composePath,
		FactoryDir:         f.factoryDir,
		DeviceCertsDir:     f.deviceDir,
		HostConfigPath:     f.cfgPath,
		LocalState:         "READY",
	})
	_ = os.WriteFile(f.bootCtxPath, ctxBytes, 0o644)
	_ = os.WriteFile(f.localPath, []byte(`{"state":"READY","vyos":"reachable","nats":"ready"}`), 0o644)
	return f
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
	if rec := f.readCloudState(t); rec.State != CloudStateReady {
		t.Fatalf("expected CLOUD_READY, got %+v", rec)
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
