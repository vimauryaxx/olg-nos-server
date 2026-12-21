package pki2

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// Environment identifies an isolated PKI trust domain.
type Environment string

const (
	EnvProduction  Environment = "production"
	EnvQA          Environment = "qa"
	EnvDevelopment Environment = "development"
)

// ParseEnvironment validates and normalizes a trust environment name.
func ParseEnvironment(raw string) (Environment, error) {
	switch Environment(strings.ToLower(strings.TrimSpace(raw))) {
	case EnvProduction:
		return EnvProduction, nil
	case EnvQA, "demo", "staging":
		return EnvQA, nil
	case EnvDevelopment, "dev":
		return EnvDevelopment, nil
	default:
		return "", fmt.Errorf("pki2: unsupported trust environment %q", raw)
	}
}

// TrustBundle holds parsed CA certificates, a verification CertPool, and SHA-256 fingerprints.
type TrustBundle struct {
	Environment  Environment
	Certificates []*x509.Certificate
	Pool         *x509.CertPool
	Fingerprints []string
}

// LoadCABundle reads and parses a PEM-encoded CA trust bundle from disk (e.g. /etc/olg/factory/birth.ca).
//
// Contract: birth.ca must contain authorized root trust anchors only. Intermediate CAs must be
// carried separately in the leaf certificate chain (e.g. appended in birth.crt), because every
// certificate in the loaded bundle is added to TrustBundle.Pool as an x509.CertPool trust anchor.
func LoadCABundle(path string, env Environment) (*TrustBundle, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("pki2: CA bundle path is required")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("pki2: read CA bundle %q: %w", path, err)
	}
	return ParseCABundlePEM(data, env)
}

// ParseCABundlePEM parses one or more PEM-encoded root CA trust anchors into a TrustBundle.
// Every certificate in pemData must be a valid CERTIFICATE block with BasicConstraints IsCA=true
// and is added directly to TrustBundle.Pool as a trust anchor; intermediate CAs must not be
// placed here and should instead be supplied separately via VerifyCertificateChain intermediates.
func ParseCABundlePEM(pemData []byte, env Environment) (*TrustBundle, error) {
	if env != "" {
		parsedEnv, err := ParseEnvironment(string(env))
		if err != nil {
			return nil, err
		}
		env = parsedEnv
	}

	if len(strings.TrimSpace(string(pemData))) == 0 {
		return nil, errors.New("pki2: CA bundle PEM is empty")
	}

	pool := x509.NewCertPool()
	var certs []*x509.Certificate
	var fps []string

	rest := pemData
	for {
		block, next, err := decodeNextPEMBlock(rest)
		if err != nil {
			return nil, err
		}
		if block == nil {
			break
		}
		rest = next
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("pki2: unexpected PEM block type %q in CA bundle", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("pki2: parse CA certificate: %w", err)
		}
		if !isTrustedCACert(cert) {
			return nil, fmt.Errorf("pki2: certificate %q in CA bundle is not a CA (IsCA=false)", cert.Subject.CommonName)
		}
		pool.AddCert(cert)
		certs = append(certs, cert)
		sum := sha256.Sum256(cert.Raw)
		fps = append(fps, hex.EncodeToString(sum[:]))
	}

	if len(certs) == 0 {
		return nil, errors.New("pki2: no CA certificates found in PEM bundle")
	}

	return &TrustBundle{
		Environment:  env,
		Certificates: certs,
		Pool:         pool,
		Fingerprints: fps,
	}, nil
}

func isTrustedCACert(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	if cert.IsCA {
		return true
	}
	// Legacy X.509 v1 root CAs have no BasicConstraints extension; Go's x509.Verify
	// accepts them as trust anchors when explicitly placed in Roots.
	return cert.Version == 1 &&
		!cert.BasicConstraintsValid &&
		len(cert.Extensions) == 0 &&
		len(cert.RawIssuer) > 0 &&
		bytes.Equal(cert.RawIssuer, cert.RawSubject) &&
		cert.CheckSignatureFrom(cert) == nil
}

// VerifyTrustIsolation verifies that leaf chains to expectedTrust and does NOT chain to isolatedTrust.
// This enforces strict Production vs. QA trust boundary isolation.
func VerifyTrustIsolation(leaf *x509.Certificate, intermediates []*x509.Certificate, expectedTrust, isolatedTrust *TrustBundle, now time.Time) error {
	if expectedTrust == nil || expectedTrust.Pool == nil {
		return errors.New("pki2: expected trust bundle is required")
	}
	if _, err := VerifyCertificateChain(leaf, intermediates, expectedTrust.Pool, now); err != nil {
		return fmt.Errorf("pki2: leaf does not chain to expected %q trust: %w", expectedTrust.Environment, err)
	}
	if isolatedTrust != nil && isolatedTrust.Pool != nil {
		if _, err := VerifyCertificateChain(leaf, intermediates, isolatedTrust.Pool, now); err == nil {
			return fmt.Errorf("pki2: trust isolation violation: leaf chains to disallowed %q trust bundle", isolatedTrust.Environment)
		}
	}
	return nil
}
