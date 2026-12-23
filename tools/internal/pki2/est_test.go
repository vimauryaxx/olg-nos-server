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
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestResolveESTBaseURL(t *testing.T) {
	cfgPath := writeTempFile(t, "config.json", []byte(`{"est_url":"https://cfg.est.example:8443/.well-known/est","environment":"production"}`))

	got, err := ResolveESTBaseURL("https://est.override.example:443/.well-known/est/", cfgPath)
	if err != nil || got != "https://est.override.example:443/.well-known/est" {
		t.Fatalf("override failed: got=%q err=%v", got, err)
	}

	t.Setenv("EST_SERVER", "https://env.est.example/.well-known/est/")
	got, err = ResolveESTBaseURL("", cfgPath)
	if err != nil || got != "https://env.est.example/.well-known/est" {
		t.Fatalf("env override failed: got=%q err=%v", got, err)
	}

	t.Setenv("EST_SERVER", "")
	got, err = ResolveESTBaseURL("", cfgPath)
	if err != nil || got != "https://cfg.est.example:8443/.well-known/est" {
		t.Fatalf("config fallback failed: got=%q err=%v", got, err)
	}

	// Required URL contract test matrix
	validURLs := []struct {
		in   string
		want string
	}{
		{"https://est.example.com/.well-known/est", "https://est.example.com/.well-known/est"},
		{"https://est.example.com/.well-known/est/", "https://est.example.com/.well-known/est"},
	}
	for _, tc := range validURLs {
		got, err := ResolveESTBaseURL(tc.in, cfgPath)
		if err != nil || got != tc.want {
			t.Fatalf("expected %q -> %q, got %q (err=%v)", tc.in, tc.want, got, err)
		}
	}

	invalidURLs := []string{
		"https://est.example.com",
		"https://est.example.com/",
		"https://est.example.com/random/path",
		"https://est.example.com/api",
		"http://est.example.com/.well-known/est",
		"est.example.com:443",
	}
	for _, bad := range invalidURLs {
		if _, err := ResolveESTBaseURL(bad, cfgPath); err == nil {
			t.Fatalf("expected invalid EST URL %q to be rejected", bad)
		}
	}
}

func TestPKCS7RoundTripAndRFC8951(t *testing.T) {
	ca := newTestCA(t, "OpenLAN Test Root CA", true, nil, time.Now().UTC())
	der, err := EncodePKCS7CertsOnly([]*x509.Certificate{ca.Cert})
	if err != nil {
		t.Fatalf("EncodePKCS7CertsOnly: %v", err)
	}
	b64 := base64.StdEncoding.EncodeToString(der)
	wrapped := "  " + b64[:16] + "\r\n" + b64[16:] + "\n"

	decoded, err := DecodeBase64Body([]byte(wrapped))
	if err != nil {
		t.Fatalf("DecodeBase64Body: %v", err)
	}
	certs, err := ParsePKCS7CertsOnly(decoded)
	if err != nil || len(certs) != 1 || !certs[0].Equal(ca.Cert) {
		t.Fatalf("ParsePKCS7CertsOnly mismatch: certs=%d err=%v", len(certs), err)
	}

	if _, err := DecodeBase64Body([]byte("not-valid-base64!!!")); err == nil {
		t.Fatal("expected invalid base64 error")
	}
	if _, err := ParsePKCS7CertsOnly([]byte{0x01, 0x02}); err == nil {
		t.Fatal("expected invalid DER error")
	}
}

func TestVerifyWANEgressBackoffAndSuccess(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var attempts atomic.Int32
	var sleeps []time.Duration
	now := time.Unix(1700000000, 0).UTC()

	opts := ESTClientOptions{
		ExpectedGateway: "192.168.254.1",
		EgressTimeout:   30 * time.Second,
		InitialBackoff:  2 * time.Second,
		MaxBackoff:      8 * time.Second,
		Now:             func() time.Time { return now },
		Sleep: func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			now = now.Add(d)
			return nil
		},
		RouteChecker: func(gw string) error {
			if gw != "192.168.254.1" {
				t.Fatalf("unexpected gateway %q", gw)
			}
			if attempts.Add(1) < 3 {
				return errors.New("no route yet")
			}
			return nil
		},
		DNSResolver: func(_ context.Context, host string) ([]string, error) {
			return []string{"127.0.0.1"}, nil
		},
	}

	if err := VerifyWANEgress(context.Background(), srv.URL+"/.well-known/est", srv.Client(), opts); err != nil {
		t.Fatalf("VerifyWANEgress failed: %v", err)
	}
	if len(sleeps) != 2 || sleeps[0] != 2*time.Second || sleeps[1] != 4*time.Second {
		t.Fatalf("expected exponential backoff [2s, 4s], got %v", sleeps)
	}
}

func TestEnrollAndReenrollWithMockESTServer(t *testing.T) {
	now := time.Now().UTC()
	rootCA := newTestCA(t, "OpenLAN Production Root CA", true, nil, now)
	intCA := newTestCA(t, "OpenLAN Production Issuing CA", true, rootCA, now)

	serial := "089798eeb450"
	birthKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	birthCert, _, birthPEM := newTestLeaf(t, leafSpec{
		CN:        serial,
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.AddDate(15, 0, 0),
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:    x509.ECDSAWithSHA256,
		SignerKey: birthKey,
		Parent:    intCA,
	})

	rootDir := t.TempDir()
	factoryDir := filepath.Join(rootDir, "etc/olg/factory")
	deviceDir := filepath.Join(rootDir, "etc/olg/device-certs")
	cfgPath := filepath.Join(rootDir, "usr/share/olg/pki2/config.json")
	if err := os.MkdirAll(factoryDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err != nil {
		t.Fatal(err)
	}

	birthChainPEM := append(birthPEM, intCA.PEM...)
	birthKeyDER, _ := x509.MarshalPKCS8PrivateKey(birthKey)
	birthKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: birthKeyDER})

	_ = os.WriteFile(filepath.Join(factoryDir, "birth.ca"), rootCA.PEM, 0o444)
	_ = os.WriteFile(filepath.Join(factoryDir, "birth.crt"), birthChainPEM, 0o444)
	_ = os.WriteFile(filepath.Join(factoryDir, "birth.key"), birthKeyPEM, 0o400)
	_ = os.WriteFile(filepath.Join(factoryDir, "serial.txt"), []byte(serial+"\n"), 0o444)

	var enrollPolls atomic.Int32
	var sawBirthMTLS, sawOpMTLS atomic.Bool
	var issuedSerials atomic.Int32

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/est/cacerts", func(w http.ResponseWriter, r *http.Request) {
		der, _ := EncodePKCS7CertsOnly([]*x509.Certificate{intCA.Cert})
		w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(der)))
	})
	handleEnroll := func(w http.ResponseWriter, r *http.Request, isReenroll bool) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "missing client cert", http.StatusUnauthorized)
			return
		}
		peer := r.TLS.PeerCertificates[0]
		if !isReenroll {
			if peer.Equal(birthCert) {
				sawBirthMTLS.Store(true)
			}
			if enrollPolls.Add(1) == 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusAccepted)
				return
			}
		} else {
			if !peer.Equal(birthCert) && strings.EqualFold(peer.Subject.CommonName, serial) {
				sawOpMTLS.Store(true)
			}
		}

		if r.Header.Get("Content-Type") != "application/pkcs10" {
			http.Error(w, "bad content-type", http.StatusUnsupportedMediaType)
			return
		}
		var bodyBuf bytes.Buffer
		_, _ = bodyBuf.ReadFrom(r.Body)
		csrDER, err := DecodeBase64Body(bodyBuf.Bytes())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil || csr.CheckSignature() != nil {
			http.Error(w, "invalid CSR", http.StatusBadRequest)
			return
		}

		// Confirm separate operational keypair (must differ from birthKey).
		if pubEC, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok || pubEC.Equal(&birthKey.PublicKey) {
			http.Error(w, "expected separate operational key", http.StatusBadRequest)
			return
		}

		seq := issuedSerials.Add(1)
		opTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1000 + int64(seq)),
			Subject:      pkix.Name{CommonName: csr.Subject.CommonName, Organization: []string{"OpenLAN"}},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.AddDate(2, 0, 0),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		opDER, err := x509.CreateCertificate(rand.Reader, opTmpl, intCA.Cert, csr.PublicKey, intCA.Key)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		opCert, _ := x509.ParseCertificate(opDER)
		p7, _ := EncodePKCS7CertsOnly([]*x509.Certificate{opCert})

		// Omit Content-Transfer-Encoding header per RFC 8951.
		w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(p7)))
	}
	mux.HandleFunc("/.well-known/est/simpleenroll", func(w http.ResponseWriter, r *http.Request) {
		handleEnroll(w, r, false)
	})
	mux.HandleFunc("/.well-known/est/simplereenroll", func(w http.ResponseWriter, r *http.Request) {
		handleEnroll(w, r, true)
	})

	clientCAPool := x509.NewCertPool()
	clientCAPool.AddCert(rootCA.Cert)

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  clientCAPool,
	}
	srv.StartTLS()
	defer srv.Close()

	_ = os.WriteFile(cfgPath, []byte(`{"est_url":"`+srv.URL+`/.well-known/est","environment":"production"}`), 0o444)

	serverPool := x509.NewCertPool()
	serverPool.AddCert(srv.Certificate())

	opts := ESTClientOptions{
		HostConfigPath:  cfgPath,
		FactoryDir:      factoryDir,
		DeviceCertsDir:  deviceDir,
		HostEnvironment: EnvProduction,
		SkipEgressCheck: true,
		ExtraRootCAs:    serverPool,
		Sleep:           func(context.Context, time.Duration) error { return nil },
	}

	res, err := EnrollOperational(context.Background(), opts)
	if err != nil {
		t.Fatalf("EnrollOperational failed: %v", err)
	}
	if !sawBirthMTLS.Load() {
		t.Fatal("expected /simpleenroll to authenticate with birth.crt")
	}
	if res.Mode != "enroll" || res.Serial != serial {
		t.Fatalf("unexpected enroll result: %+v", res)
	}

	// Verify files and symlinks in /etc/olg/device-certs/.
	keyInfo, err := os.Stat(filepath.Join(deviceDir, "key.pem"))
	if err != nil || keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected key.pem 0600, got err=%v mode=%v", err, keyInfo)
	}
	for _, link := range []string{"current", "operational.pem", "operational.ca", "key.pem", "cert.pem", "ca.pem"} {
		if target, err := os.Readlink(filepath.Join(deviceDir, link)); err != nil || target == "" {
			t.Fatalf("expected symlink %s, got target=%q err=%v", link, target, err)
		}
	}
	if target, err := os.Readlink(filepath.Join(deviceDir, "current")); err != nil || target != filepath.Join("generations", "001") {
		t.Fatalf("expected current -> generations/001 after enroll, got target=%q err=%v", target, err)
	}

	// Now test /simplereenroll authenticating with operational.pem + operational.ca + key.pem.
	res2, err := ReenrollOperational(context.Background(), opts)
	if err != nil {
		t.Fatalf("ReenrollOperational failed: %v", err)
	}
	if !sawOpMTLS.Load() {
		t.Fatal("expected /simplereenroll to authenticate with operational.pem")
	}
	if res2.Mode != "reenroll" || res2.Serial != serial {
		t.Fatalf("unexpected reenroll result: %+v", res2)
	}
	if target, err := os.Readlink(filepath.Join(deviceDir, "current")); err != nil || target != filepath.Join("generations", "002") {
		t.Fatalf("expected current -> generations/002 after reenroll, got target=%q err=%v", target, err)
	}
}

func TestEnrollRejectsUntrustedOperationalCert(t *testing.T) {
	now := time.Now().UTC()
	rootCA := newTestCA(t, "Trusted Birth Root CA", true, nil, now)
	rogueCA := newTestCA(t, "Untrusted Rogue Root CA", true, nil, now)

	serial := "089798eeb450"
	birthKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, _, birthPEM := newTestLeaf(t, leafSpec{
		CN:        serial,
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.AddDate(15, 0, 0),
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:    x509.ECDSAWithSHA256,
		SignerKey: birthKey,
		Parent:    rootCA,
	})

	rootDir := t.TempDir()
	factoryDir := filepath.Join(rootDir, "factory")
	deviceDir := filepath.Join(rootDir, "device-certs")
	cfgPath := filepath.Join(rootDir, "config.json")
	_ = os.MkdirAll(factoryDir, 0o755)

	birthKeyDER, _ := x509.MarshalPKCS8PrivateKey(birthKey)
	_ = os.WriteFile(filepath.Join(factoryDir, "birth.ca"), rootCA.PEM, 0o444)
	_ = os.WriteFile(filepath.Join(factoryDir, "birth.crt"), birthPEM, 0o444)
	_ = os.WriteFile(filepath.Join(factoryDir, "birth.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: birthKeyDER}), 0o400)
	_ = os.WriteFile(filepath.Join(factoryDir, "serial.txt"), []byte(serial), 0o444)

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/est/cacerts", func(w http.ResponseWriter, r *http.Request) {
		p7, _ := EncodePKCS7CertsOnly([]*x509.Certificate{rogueCA.Cert})
		w.Header().Set("Content-Type", "application/pkcs7-mime")
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(p7)))
	})
	mux.HandleFunc("/.well-known/est/simpleenroll", func(w http.ResponseWriter, r *http.Request) {
		var bodyBuf bytes.Buffer
		_, _ = bodyBuf.ReadFrom(r.Body)
		csrDER, _ := DecodeBase64Body(bodyBuf.Bytes())
		csr, _ := x509.ParseCertificateRequest(csrDER)

		// Sign operational cert with rogueCA (must NOT be trusted by /cacerts promotion).
		opTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(999),
			Subject:      pkix.Name{CommonName: serial, Organization: []string{"OpenLAN"}},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.AddDate(2, 0, 0),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		opDER, _ := x509.CreateCertificate(rand.Reader, opTmpl, rogueCA.Cert, csr.PublicKey, rogueCA.Key)
		opCert, _ := x509.ParseCertificate(opDER)
		p7, _ := EncodePKCS7CertsOnly([]*x509.Certificate{opCert})
		w.Header().Set("Content-Type", "application/pkcs7-mime")
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(p7)))
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	_ = os.WriteFile(cfgPath, []byte(`{"est_url":"`+srv.URL+`/.well-known/est","environment":"production"}`), 0o444)

	serverPool := x509.NewCertPool()
	serverPool.AddCert(srv.Certificate())

	_, err := EnrollOperational(context.Background(), ESTClientOptions{
		HostConfigPath:    cfgPath,
		FactoryDir:        factoryDir,
		DeviceCertsDir:    deviceDir,
		OperationalCAPath: filepath.Join(factoryDir, "birth.ca"),
		HostEnvironment:   EnvProduction,
		SkipEgressCheck:   true,
		ExtraRootCAs:      serverPool,
	})
	if err == nil {
		t.Fatal("expected enrollment signed by untrusted CA to be rejected")
	}
	if _, statErr := os.Stat(filepath.Join(deviceDir, "operational.pem")); !os.IsNotExist(statErr) {
		t.Fatal("operational.pem must not be written when validation fails")
	}
}

func TestReenrollRejectsInvalidExistingOperationalCertBeforeEST(t *testing.T) {
	now := time.Now().UTC()
	rootCA := newTestCA(t, "OpenLAN Root CA", false, nil, now)
	intCA := newTestCA(t, "OpenLAN Issuing CA", false, rootCA, now)

	const factorySerial = "089798eeb450"
	const wrongSerial = "001122334455"

	rootDir := t.TempDir()
	factoryDir := filepath.Join(rootDir, "factory")
	deviceDir := filepath.Join(rootDir, "device-certs")
	cfgPath := filepath.Join(rootDir, "config.json")
	_ = os.MkdirAll(factoryDir, 0o755)
	_ = os.MkdirAll(deviceDir, 0o755)

	_ = os.WriteFile(filepath.Join(factoryDir, "birth.ca"), rootCA.PEM, 0o444)
	_ = os.WriteFile(filepath.Join(factoryDir, "serial.txt"), []byte(factorySerial+"\n"), 0o444)

	// Valid keypair & production chain, but CN/serial belongs to a different appliance.
	wrongKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, _, wrongCertPEM := newTestLeaf(t, leafSpec{
		CN:           wrongSerial,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKU:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SignerKey:    wrongKey,
		Parent:       intCA,
	})
	wrongKeyDER, _ := x509.MarshalPKCS8PrivateKey(wrongKey)
	wrongKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: wrongKeyDER})

	_ = os.WriteFile(filepath.Join(deviceDir, "operational.pem"), wrongCertPEM, 0o644)
	_ = os.WriteFile(filepath.Join(deviceDir, "operational.ca"), intCA.PEM, 0o644)
	_ = os.WriteFile(filepath.Join(deviceDir, "key.pem"), wrongKeyPEM, 0o600)

	var estCalled atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		estCalled.Store(true)
		http.Error(w, "should not be reached", http.StatusForbidden)
	}))
	defer srv.Close()

	_ = os.WriteFile(cfgPath, []byte(`{"est_url":"`+srv.URL+`/.well-known/est","environment":"production"}`), 0o444)
	serverPool := x509.NewCertPool()
	serverPool.AddCert(srv.Certificate())

	_, err := ReenrollOperational(context.Background(), ESTClientOptions{
		HostConfigPath:  cfgPath,
		FactoryDir:      factoryDir,
		DeviceCertsDir:  deviceDir,
		HostEnvironment: EnvProduction,
		SkipEgressCheck: true,
		ExtraRootCAs:    serverPool,
		Now:             func() time.Time { return now },
	})
	if err == nil {
		t.Fatal("expected ReenrollOperational to reject operational cert with mismatched serial")
	}
	if !strings.Contains(err.Error(), "active operational credentials failed validation") {
		t.Fatalf("unexpected error: %v", err)
	}
	if estCalled.Load() {
		t.Fatal("EST server must not be contacted when existing operational credentials fail local validation")
	}
}

func TestESTServerTLSRequiresBirthCAEvenWhenOperationalRootPinned(t *testing.T) {
	now := time.Now().UTC()
	birthRoot := newTestCA(t, "Birth Root CA", true, nil, now)
	opRoot := newTestCA(t, "Operational Root CA", false, nil, now)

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
		Parent:    birthRoot,
	})

	rootDir := t.TempDir()
	factoryDir := filepath.Join(rootDir, "factory")
	deviceDir := filepath.Join(rootDir, "device-certs")
	cfgPath := filepath.Join(rootDir, "config.json")
	opRootPath := filepath.Join(rootDir, "operational_roots.ca")
	_ = os.MkdirAll(factoryDir, 0o755)
	_ = os.WriteFile(opRootPath, opRoot.PEM, 0o444)

	birthKeyDER, _ := x509.MarshalPKCS8PrivateKey(birthKey)
	_ = os.WriteFile(filepath.Join(factoryDir, "birth.ca"), birthRoot.PEM, 0o444)
	_ = os.WriteFile(filepath.Join(factoryDir, "birth.crt"), birthPEM, 0o444)
	_ = os.WriteFile(filepath.Join(factoryDir, "birth.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: birthKeyDER}), 0o400)
	_ = os.WriteFile(filepath.Join(factoryDir, "serial.txt"), []byte(serial), 0o444)

	// Start an HTTPS EST server whose TLS cert chains to opRoot (NOT birth.ca).
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(500),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, opRoot.Cert, &srvKey.PublicKey, opRoot.Key)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "should fail TLS before reaching handler", http.StatusForbidden)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{srvDER},
			PrivateKey:  srvKey,
		}},
	}
	srv.StartTLS()
	defer srv.Close()

	_ = os.WriteFile(cfgPath, []byte(`{"est_url":"`+srv.URL+`/.well-known/est","environment":"production"}`), 0o444)

	_, err = EnrollOperational(context.Background(), ESTClientOptions{
		HostConfigPath:    cfgPath,
		FactoryDir:        factoryDir,
		DeviceCertsDir:    deviceDir,
		OperationalCAPath: opRootPath,
		HostEnvironment:   EnvProduction,
		SkipEgressCheck:   true,
	})
	if err == nil {
		t.Fatal("expected EST TLS handshake to reject server cert signed only by operational_roots.ca (not birth.ca)")
	}
}

func TestParseRetryAfterDeadline(t *testing.T) {
	receipt := time.Date(2026, 12, 22, 10, 3, 10, 0, time.UTC)
	maxDelay := 24 * time.Hour

	// Delta seconds: 300 -> receipt + 300s
	dl, d := parseRetryAfterDeadline("300", receipt, maxDelay)
	if d != 300*time.Second || !dl.Equal(receipt.Add(300*time.Second)) {
		t.Fatalf("delta 300: got deadline=%s delay=%s", dl, d)
	}
	// Delta seconds: 0 -> receipt, 0s
	dl, d = parseRetryAfterDeadline("0", receipt, maxDelay)
	if d != 0 || !dl.Equal(receipt) {
		t.Fatalf("delta 0: got deadline=%s delay=%s", dl, d)
	}
	// HTTP-date in future -> exact absolute deadline
	absFuture := receipt.Add(450 * time.Second)
	dl, d = parseRetryAfterDeadline(absFuture.Format(http.TimeFormat), receipt, maxDelay)
	if d != 450*time.Second || !dl.Equal(absFuture) {
		t.Fatalf("http-date future: got deadline=%s delay=%s", dl, d)
	}
	// HTTP-date in past -> 0s at receipt
	dl, d = parseRetryAfterDeadline(receipt.Add(-30*time.Second).Format(http.TimeFormat), receipt, maxDelay)
	if d != 0 || !dl.Equal(receipt) {
		t.Fatalf("http-date past: got deadline=%s delay=%s", dl, d)
	}
	// Overflow -> safely clamped to maxDelay without negative duration
	dl, d = parseRetryAfterDeadline("999999999999999999", receipt, maxDelay)
	if d != maxDelay || !dl.Equal(receipt.Add(maxDelay)) {
		t.Fatalf("overflow: got deadline=%s delay=%s", dl, d)
	}
	// Missing/invalid -> 60s default
	for _, raw := range []string{"", "not-a-date", "-5"} {
		dl, d = parseRetryAfterDeadline(raw, receipt, maxDelay)
		if d != 60*time.Second || !dl.Equal(receipt.Add(60*time.Second)) {
			t.Fatalf("invalid %q: got deadline=%s delay=%s", raw, dl, d)
		}
	}
}

func TestESTServerTLSPoolAcceptsBirthCAAndIntermediateChain(t *testing.T) {
	now := time.Now().UTC()
	birthRoot := newTestCA(t, "Birth Root CA", true, nil, now)
	birthIntermediate := newTestCA(t, "Birth Issuer CA", true, birthRoot, now)

	birthBundle, err := ParseCABundlePEM(birthRoot.PEM, EnvProduction)
	if err != nil {
		t.Fatalf("ParseCABundlePEM: %v", err)
	}
	pool := buildESTServerTrustPool(birthBundle)

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(777),
		Subject:      pkix.Name{CommonName: "est.example.com"},
		DNSNames:     []string{"est.example.com"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, birthIntermediate.Cert, &srvKey.PublicKey, birthIntermediate.Key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	srvCert, _ := x509.ParseCertificate(srvDER)
	interPool := x509.NewCertPool()
	interPool.AddCert(birthIntermediate.Cert)

	if _, err := srvCert.Verify(x509.VerifyOptions{
		DNSName:       "est.example.com",
		Roots:         pool,
		Intermediates: interPool,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("expected EST server cert + intermediate chain to verify against birth.ca pool, got %v", err)
	}
}

func TestSplitLeafAndIntermediatesPreservesV1RootCA(t *testing.T) {
	now := time.Now().UTC()
	v1PEM := newTestV1SelfSignedRootPEM(t, "Legacy V1 Root CA", now)
	v1Root, _, err := ParseCertificatePEM(v1PEM)
	if err != nil {
		t.Fatalf("ParseCertificatePEM v1Root: %v", err)
	}
	if v1Root.Version != 1 || v1Root.IsCA {
		t.Fatalf("expected v1 root Version=1 IsCA=false, got Version=%d IsCA=%v", v1Root.Version, v1Root.IsCA)
	}
	inter := newTestCA(t, "Issuer CA", true, nil, now)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafCert, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.AddDate(1, 0, 0),
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:    x509.ECDSAWithSHA256,
		SignerKey: leafKey,
		Parent:    inter,
	})

	leaf, cas := splitLeafAndIntermediates([]*x509.Certificate{leafCert}, "089798eeb450", []*x509.Certificate{inter.Cert, v1Root})
	if leaf == nil || len(cas) != 2 {
		t.Fatalf("expected leaf and both CA certs (Issuer + V1 Root), got leaf=%v cas=%d", leaf != nil, len(cas))
	}
}
