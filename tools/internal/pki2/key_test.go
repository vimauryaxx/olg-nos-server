package pki2

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

func TestParseAndLoadPrivateKeySupportedAndRejected(t *testing.T) {
	// Supported: RSA 2048 (PKCS1 & PKCS8), RSA 4096, ECDSA P-256 (SEC1 & PKCS8).
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa 2048: %v", err)
	}
	rsa2048PKCS1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsa2048)})
	rsa2048PKCS8DER, err := x509.MarshalPKCS8PrivateKey(rsa2048)
	if err != nil {
		t.Fatalf("marshal pkcs8 rsa: %v", err)
	}
	rsa2048PKCS8 := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsa2048PKCS8DER})

	rsa4096, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		t.Fatalf("rsa 4096: %v", err)
	}
	rsa4096PKCS1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsa4096)})

	ec256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa p256: %v", err)
	}
	ecSEC1DER, err := x509.MarshalECPrivateKey(ec256)
	if err != nil {
		t.Fatalf("marshal ec sec1: %v", err)
	}
	ec256SEC1 := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecSEC1DER})
	ecPKCS8DER, err := x509.MarshalPKCS8PrivateKey(ec256)
	if err != nil {
		t.Fatalf("marshal ec pkcs8: %v", err)
	}
	ec256PKCS8 := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecPKCS8DER})

	validPEMs := [][]byte{rsa2048PKCS1, rsa2048PKCS8, rsa4096PKCS1, ec256SEC1, ec256PKCS8}
	for i, raw := range validPEMs {
		path := writeTempFile(t, "key.pem", raw)
		signer, err := LoadPrivateKeyFile(path)
		if err != nil {
			t.Fatalf("valid key case %d failed: %v", i, err)
		}
		if signer == nil {
			t.Fatalf("valid key case %d returned nil signer", i)
		}
	}

	if err := ValidatePublicKey(&rsa.PublicKey{N: new(big.Int).SetBit(new(big.Int), 4895, 1), E: 65537}); err != nil {
		t.Fatalf("expected 4896-bit RSA public key to be accepted: %v", err)
	}

	// Unsupported keys: RSA 1024, ECDSA P-384, Ed25519, trailing data, empty PEM, encrypted header.
	rsa1024, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("rsa 1024: %v", err)
	}
	rsa1024PEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsa1024)})

	ec384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa p384: %v", err)
	}
	ec384DER, _ := x509.MarshalECPrivateKey(ec384)
	ec384PEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ec384DER})

	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519: %v", err)
	}
	edDER, _ := x509.MarshalPKCS8PrivateKey(edPriv)
	edPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edDER})

	encryptedPEM := pem.EncodeToMemory(&pem.Block{
		Type:    "RSA PRIVATE KEY",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"},
		Bytes:   []byte("dummy"),
	})

	invalidPEMs := [][]byte{
		[]byte(""),
		[]byte("not pem"),
		append(append([]byte{}, rsa2048PKCS1...), []byte("extra")...),
		append([]byte("leading garbage\n"), rsa2048PKCS1...),
		append([]byte("-----BEGIN RSA PRIVATE KEY-----\n!!!invalid-base64!!!\n-----END RSA PRIVATE KEY-----\n"), rsa2048PKCS1...),
		rsa1024PEM,
		ec384PEM,
		edPEM,
		encryptedPEM,
	}
	for i, raw := range invalidPEMs {
		if _, err := ParsePrivateKeyPEM(raw); err == nil {
			t.Fatalf("invalid key case %d unexpectedly succeeded", i)
		}
	}
}

func TestVerifyKeyPairMatch(t *testing.T) {
	now := time.Now().UTC()
	ca := newTestCA(t, "OpenLAN Root CA", false, nil, now)

	rsaKey1, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaKey2, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecKey1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecKey2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	rsaLeaf, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SignerKey: rsaKey1,
		Parent:    ca,
	})
	ecLeaf, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SignerKey: ecKey1,
		Parent:    ca,
	})

	tests := []struct {
		name    string
		cert    *x509.Certificate
		key     crypto.Signer
		wantErr bool
	}{
		{name: "matching RSA", cert: rsaLeaf, key: rsaKey1},
		{name: "matching ECDSA", cert: ecLeaf, key: ecKey1},
		{name: "mismatched RSA", cert: rsaLeaf, key: rsaKey2, wantErr: true},
		{name: "mismatched ECDSA", cert: ecLeaf, key: ecKey2, wantErr: true},
		{name: "cross algorithm", cert: rsaLeaf, key: ecKey1, wantErr: true},
		{name: "nil key", cert: rsaLeaf, key: nil, wantErr: true},
		{name: "nil cert", cert: nil, key: rsaKey1, wantErr: true},
	}
	for _, tc := range tests {
		err := VerifyKeyPairMatch(tc.cert, tc.key)
		if (err != nil) != tc.wantErr {
			t.Fatalf("%s: err=%v, wantErr=%v", tc.name, err, tc.wantErr)
		}
		if tc.name == "mismatched RSA" || tc.name == "mismatched ECDSA" || tc.name == "cross algorithm" {
			if !errors.Is(err, ErrKeyPairMismatch) {
				t.Fatalf("%s: expected errors.Is(err, ErrKeyPairMismatch), got %v", tc.name, err)
			}
		}
	}
}
