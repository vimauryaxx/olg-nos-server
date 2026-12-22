package pki2

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
)

// ErrKeyPairMismatch indicates a certificate's public key does not correspond to the private key.
var ErrKeyPairMismatch = errors.New("pki2: certificate public key does not match private key")

// LoadPrivateKeyFile reads and parses a PEM-encoded RSA or ECDSA private key from disk.
func LoadPrivateKeyFile(path string) (crypto.Signer, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("pki2: private key path is required")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("pki2: read private key %q: %w", path, err)
	}
	return ParsePrivateKeyPEM(data)
}

// ParsePrivateKeyPEM parses PKCS#8, PKCS#1 (RSA), or SEC 1 (EC) private keys and enforces supported parameters.
func ParsePrivateKeyPEM(pemData []byte) (crypto.Signer, error) {
	if len(strings.TrimSpace(string(pemData))) == 0 {
		return nil, errors.New("pki2: private key PEM is empty")
	}

	block, rest, err := decodeNextPEMBlock(pemData)
	if err != nil {
		return nil, err
	}
	if block == nil {
		return nil, errors.New("pki2: failed to decode private key PEM")
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("pki2: private key PEM contains unexpected trailing data")
	}
	if x509.IsEncryptedPEMBlock(block) { //nolint:staticcheck // reject legacy encrypted PEM explicitly
		return nil, errors.New("pki2: encrypted private key PEM is not supported")
	}

	var parsed any
	switch block.Type {
	case "PRIVATE KEY":
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		parsed, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		parsed, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("pki2: unsupported private key PEM block type %q", block.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("pki2: parse private key: %w", err)
	}

	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("pki2: parsed key (%T) does not implement crypto.Signer", parsed)
	}
	if err := ValidatePublicKey(signer.Public()); err != nil {
		return nil, err
	}
	return signer, nil
}

// ValidatePublicKey enforces the REQ-OLG-PKI-01.2 supported key algorithms and sizes:
// RSA >= 2048 bits (up to 8192 bits), or ECDSA NIST P-256.
func ValidatePublicKey(pub crypto.PublicKey) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		if bits < 2048 || bits > 8192 {
			return fmt.Errorf("pki2: unsupported RSA key size %d bits (allowed: 2048..8192)", bits)
		}
		return nil
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return fmt.Errorf("pki2: unsupported ECDSA curve %q (allowed: P-256)", k.Curve.Params().Name)
		}
		return nil
	default:
		return fmt.Errorf("pki2: unsupported public key type %T (allowed: RSA 2048/4096, ECDSA P-256)", pub)
	}
}

// VerifyKeyPairMatch performs algorithm-neutral public-key correspondence verification
// between an X.509 certificate and a crypto.Signer private key.
func VerifyKeyPairMatch(cert *x509.Certificate, key crypto.Signer) error {
	if cert == nil {
		return errors.New("pki2: certificate is nil")
	}
	if key == nil {
		return errors.New("pki2: private key is nil")
	}
	if err := ValidatePublicKey(cert.PublicKey); err != nil {
		return fmt.Errorf("pki2: certificate public key invalid: %w", err)
	}
	if err := ValidatePublicKey(key.Public()); err != nil {
		return fmt.Errorf("pki2: private key invalid: %w", err)
	}

	certSPKI, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return fmt.Errorf("pki2: marshal certificate public key: %w", err)
	}
	keySPKI, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return fmt.Errorf("pki2: marshal private key public key: %w", err)
	}
	if !bytes.Equal(certSPKI, keySPKI) {
		return ErrKeyPairMismatch
	}
	return nil
}
