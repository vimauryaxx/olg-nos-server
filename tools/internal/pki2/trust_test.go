package pki2

import (
	"bytes"
	"crypto/x509"
	"testing"
	"time"
)

func TestParseEnvironment(t *testing.T) {
	tests := []struct {
		in      string
		want    Environment
		wantErr bool
	}{
		{in: "production", want: EnvProduction},
		{in: " Production ", want: EnvProduction},
		{in: "qa", want: EnvQA},
		{in: "demo", want: EnvQA},
		{in: "staging", want: EnvQA},
		{in: "development", want: EnvDevelopment},
		{in: "dev", want: EnvDevelopment},
		{in: "", wantErr: true},
		{in: "unknown", wantErr: true},
	}
	for _, tc := range tests {
		got, err := ParseEnvironment(tc.in)
		if (err != nil) != tc.wantErr {
			t.Fatalf("ParseEnvironment(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
		}
		if got != tc.want {
			t.Fatalf("ParseEnvironment(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestLoadAndParseCABundle(t *testing.T) {
	now := time.Now().UTC()
	ca1 := newTestCA(t, "OpenLAN Prod Root CA", false, nil, now)
	ca2 := newTestCA(t, "OpenLAN Prod Issuing CA", true, ca1, now)

	bundlePEM := bytes.Join([][]byte{ca1.PEM, ca2.PEM}, []byte("\n"))
	path := writeTempFile(t, "birth.ca", bundlePEM)

	bundle, err := LoadCABundle(path, EnvProduction)
	if err != nil {
		t.Fatalf("LoadCABundle failed: %v", err)
	}
	if bundle.Environment != EnvProduction {
		t.Fatalf("bundle.Environment = %q, want %q", bundle.Environment, EnvProduction)
	}
	if len(bundle.Certificates) != 2 || len(bundle.Fingerprints) != 2 {
		t.Fatalf("expected 2 CAs and 2 fingerprints, got %d certs / %d fps", len(bundle.Certificates), len(bundle.Fingerprints))
	}

	if _, err := LoadCABundle("", EnvProduction); err == nil {
		t.Fatal("expected error for empty path")
	}
	if _, err := ParseCABundlePEM([]byte("   \n"), EnvProduction); err == nil {
		t.Fatal("expected error for empty PEM")
	}
	if _, err := ParseCABundlePEM(ca1.PEM, Environment("invalid")); err == nil {
		t.Fatal("expected error for invalid environment")
	}
	if _, err := ParseCABundlePEM(append(ca1.PEM, []byte("garbage")...), EnvProduction); err == nil {
		t.Fatal("expected error for trailing non-PEM data")
	}
	if _, err := ParseCABundlePEM(append([]byte("leading garbage\n"), ca1.PEM...), EnvProduction); err == nil {
		t.Fatal("expected error for leading non-PEM data")
	}
	interGarbage := bytes.Join([][]byte{ca1.PEM, []byte("inter-block garbage"), ca2.PEM}, []byte("\n"))
	if _, err := ParseCABundlePEM(interGarbage, EnvProduction); err == nil {
		t.Fatal("expected error for inter-block non-PEM data")
	}
	malformedThenValidCA := append([]byte("-----BEGIN CERTIFICATE-----\n!!!invalid-base64!!!\n-----END CERTIFICATE-----\n"), ca1.PEM...)
	if _, err := ParseCABundlePEM(malformedThenValidCA, EnvProduction); err == nil {
		t.Fatal("expected error for malformed PEM block followed by valid CA")
	}

	// Non-CA certificate inside birth.ca must be rejected.
	_, _, leafPEM := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:    ca1,
	})
	if _, err := ParseCABundlePEM(leafPEM, EnvProduction); err == nil {
		t.Fatal("expected error when non-CA leaf certificate is placed in CA bundle")
	}

	v1SelfSignedRoot := &x509.Certificate{
		Version:      1,
		RawSubject:   []byte("cn=root"),
		RawIssuer:    []byte("cn=root"),
		IsCA:         false,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
	}
	if !isTrustedCACert(v1SelfSignedRoot) {
		t.Fatal("expected self-signed X.509 v1 root CA without extensions to be accepted")
	}
	v1NonSelfSigned := &x509.Certificate{
		Version:    1,
		RawSubject: []byte("cn=leaf"),
		RawIssuer:  []byte("cn=root"),
		IsCA:       false,
	}
	if isTrustedCACert(v1NonSelfSigned) {
		t.Fatal("expected non-self-signed X.509 v1 cert to be rejected as CA")
	}
	v3NonCA := &x509.Certificate{
		Version:    3,
		RawSubject: []byte("cn=leaf"),
		RawIssuer:  []byte("cn=leaf"),
		IsCA:       false,
	}
	if isTrustedCACert(v3NonCA) {
		t.Fatal("expected X.509 v3 cert with IsCA=false to be rejected even if self-signed")
	}
}

func TestVerifyTrustIsolation(t *testing.T) {
	now := time.Now().UTC()
	prodCA := newTestCA(t, "OpenLAN Production Root CA", false, nil, now)
	qaCA := newTestCA(t, "OpenLAN QA Root CA", false, nil, now)

	prodBundle, err := ParseCABundlePEM(prodCA.PEM, EnvProduction)
	if err != nil {
		t.Fatalf("ParseCABundlePEM prod: %v", err)
	}
	qaBundle, err := ParseCABundlePEM(qaCA.PEM, EnvQA)
	if err != nil {
		t.Fatalf("ParseCABundlePEM qa: %v", err)
	}

	prodLeaf, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:    prodCA,
	})
	qaLeaf, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:    qaCA,
	})

	if err := VerifyTrustIsolation(prodLeaf, nil, prodBundle, qaBundle, now); err != nil {
		t.Fatalf("expected prodLeaf valid in prod and isolated from qa: %v", err)
	}
	if err := VerifyTrustIsolation(qaLeaf, nil, prodBundle, qaBundle, now); err == nil {
		t.Fatal("expected qaLeaf to be rejected when production trust is required")
	}
	// If someone erroneously puts both CAs into expected & isolated, VerifyTrustIsolation flags overlap.
	mixedBundle, err := ParseCABundlePEM(bytes.Join([][]byte{prodCA.PEM, qaCA.PEM}, []byte("\n")), EnvQA)
	if err != nil {
		t.Fatalf("ParseCABundlePEM mixed: %v", err)
	}
	if err := VerifyTrustIsolation(qaLeaf, nil, mixedBundle, qaBundle, now); err == nil {
		t.Fatal("expected isolation violation when leaf chains to disallowed trust bundle")
	}
}
