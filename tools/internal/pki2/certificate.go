package pki2

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// decodeNextPEMBlock strictly requires only whitespace before the next "-----BEGIN <TYPE>-----"
// marker and decodes only that single block, rejecting leading garbage, inter-block garbage,
// unclosed blocks, and malformed PEM blocks followed by valid ones.
func decodeNextPEMBlock(data []byte) (*pem.Block, []byte, error) {
	trimmed := bytes.TrimLeft(data, " \t\r\n")
	if len(trimmed) == 0 {
		return nil, nil, nil
	}
	const beginPrefix = "-----BEGIN "
	const dashSuffix = "-----"
	if !bytes.HasPrefix(trimmed, []byte(beginPrefix)) {
		return nil, nil, errors.New("pki2: unexpected non-PEM data")
	}

	lineEnd := bytes.IndexByte(trimmed, '\n')
	if lineEnd < 0 {
		return nil, nil, errors.New("pki2: malformed PEM block")
	}
	headerLine := bytes.TrimSuffix(trimmed[:lineEnd], []byte("\r"))
	if !bytes.HasSuffix(headerLine, []byte(dashSuffix)) || len(headerLine) <= len(beginPrefix)+len(dashSuffix) {
		return nil, nil, errors.New("pki2: malformed PEM header")
	}
	blockType := headerLine[len(beginPrefix) : len(headerLine)-len(dashSuffix)]
	endMarker := append(append([]byte("\n-----END "), blockType...), []byte(dashSuffix)...)

	body := trimmed[lineEnd:]
	endIdx := bytes.Index(body, endMarker)
	if endIdx < 0 {
		return nil, nil, errors.New("pki2: malformed PEM block (missing END marker)")
	}
	// Reject an unclosed BEGIN before the matching END marker.
	if nested := bytes.Index(body[:endIdx], []byte("\n"+beginPrefix)); nested >= 0 {
		return nil, nil, errors.New("pki2: malformed PEM block (nested BEGIN before END)")
	}

	endLineStart := lineEnd + endIdx + 1 // skip '\n'
	afterEnd := endLineStart + len(endMarker) - 1
	if afterEnd < len(trimmed) {
		switch trimmed[afterEnd] {
		case '\n':
			afterEnd++
		case '\r':
			afterEnd++
			if afterEnd < len(trimmed) && trimmed[afterEnd] == '\n' {
				afterEnd++
			}
		default:
			return nil, nil, errors.New("pki2: malformed PEM footer")
		}
	}

	block, rem := pem.Decode(trimmed[:afterEnd])
	if block == nil || len(bytes.TrimSpace(rem)) > 0 {
		return nil, nil, errors.New("pki2: malformed PEM block")
	}
	return block, trimmed[afterEnd:], nil
}

// LoadCertificateFile reads and parses a PEM-encoded X.509 certificate (and optional chain) from disk.
func LoadCertificateFile(path string) (*x509.Certificate, []*x509.Certificate, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil, errors.New("pki2: certificate path is required")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("pki2: read certificate %q: %w", path, err)
	}
	return ParseCertificatePEM(data)
}

// ParseCertificatePEM parses the leaf certificate (first CERTIFICATE block) and any intermediate chain certificates.
func ParseCertificatePEM(pemData []byte) (*x509.Certificate, []*x509.Certificate, error) {
	if len(strings.TrimSpace(string(pemData))) == 0 {
		return nil, nil, errors.New("pki2: certificate PEM is empty")
	}

	var parsed []*x509.Certificate
	rest := pemData
	for {
		block, next, err := decodeNextPEMBlock(rest)
		if err != nil {
			return nil, nil, err
		}
		if block == nil {
			break
		}
		rest = next
		if block.Type != "CERTIFICATE" {
			return nil, nil, fmt.Errorf("pki2: unexpected PEM block type %q in certificate file", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("pki2: parse X.509 certificate: %w", err)
		}
		parsed = append(parsed, cert)
	}

	if len(parsed) == 0 {
		return nil, nil, errors.New("pki2: no certificates found in PEM input")
	}

	return parsed[0], parsed[1:], nil
}

// VerifyCertificateExpiry checks that NotBefore <= now < NotAfter.
func VerifyCertificateExpiry(cert *x509.Certificate, now time.Time) error {
	if cert == nil {
		return errors.New("pki2: certificate is nil")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if now.Before(cert.NotBefore) {
		return fmt.Errorf("pki2: certificate not valid until %s (now=%s)", cert.NotBefore.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	if !now.Before(cert.NotAfter) {
		return fmt.Errorf("pki2: certificate expired at %s (now=%s)", cert.NotAfter.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	return nil
}

// VerifyCertificateChain validates the leaf certificate chain against roots using optional intermediates at time now.
//
// This performs X.509 path validation for client authentication (which per Go's x509.Verify
// permits leaves with no EKU extension or anyExtendedKeyUsage) rather than complete OLG
// device certificate profile validation. Callers validating OLG Birth or Operational
// device certificates must use ValidateCertificate() or, for complete local credentials,
// ValidateCredentials(), which additionally enforce explicit clientAuth EKU, KeyUsage,
// Organization, lifetime bounds, and serial identity binding.
func VerifyCertificateChain(leaf *x509.Certificate, intermediates []*x509.Certificate, roots *x509.CertPool, now time.Time) ([][]*x509.Certificate, error) {
	if leaf == nil {
		return nil, errors.New("pki2: leaf certificate is nil")
	}
	if roots == nil {
		return nil, errors.New("pki2: root CA pool is nil")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if err := VerifyCertificateExpiry(leaf, now); err != nil {
		return nil, err
	}

	var interPool *x509.CertPool
	if len(intermediates) > 0 {
		interPool = x509.NewCertPool()
		for _, ic := range intermediates {
			if ic != nil {
				interPool.AddCert(ic)
			}
		}
	}

	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: interPool,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return nil, fmt.Errorf("pki2: certificate chain verification failed: %w", err)
	}
	return chains, nil
}

// OperationalVerificationOptions configures VerifyOperationalCredentials.
type OperationalVerificationOptions struct {
	FactoryDir        string
	DeviceCertsDir    string
	OperationalCAPath string
	HostEnvironment   Environment
	Now               time.Time
}

// OperationalVerificationResult describes validated operational device credentials.
type OperationalVerificationResult struct {
	Serial         string `json:"serial"`
	Environment    string `json:"environment"`
	OperationalPEM string `json:"operational_pem"`
	OperationalCA  string `json:"operational_ca"`
	PrivateKeyPath string `json:"private_key_path"`
	NotBefore      string `json:"not_before"`
	NotAfter       string `json:"not_after"`
}

// VerifyOperationalCredentials performs full cryptographic and policy validation of
// existing operational credentials on disk against the authenticated factory identity
// (birth.ca trust anchor and serial.txt) and host environment.
func VerifyOperationalCredentials(opts OperationalVerificationOptions) (*OperationalVerificationResult, error) {
	factoryDir := strings.TrimSpace(opts.FactoryDir)
	if factoryDir == "" {
		factoryDir = DefaultFactoryDir
	}
	deviceDir := strings.TrimSpace(opts.DeviceCertsDir)
	if deviceDir == "" {
		deviceDir = DefaultDeviceCertsDir
	}
	env, err := ParseEnvironment(string(opts.HostEnvironment))
	if err != nil {
		return nil, fmt.Errorf("pki2: invalid host environment: %w", err)
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	pinnedOpTrust, err := loadPinnedOperationalTrust(opts.OperationalCAPath, env)
	if err != nil {
		return nil, fmt.Errorf("pki2: %w", err)
	}
	var birthCA *TrustBundle
	if pinnedOpTrust == nil {
		birthCA, err = LoadCABundle(filepath.Join(factoryDir, "birth.ca"), env)
		if err != nil {
			return nil, fmt.Errorf("pki2: load factory birth.ca: %w", err)
		}
	}
	serialBytes, err := os.ReadFile(filepath.Join(factoryDir, "serial.txt"))
	if err != nil {
		return nil, fmt.Errorf("pki2: read factory serial.txt: %w", err)
	}
	serial, err := NormalizeSerial(string(serialBytes))
	if err != nil {
		return nil, fmt.Errorf("pki2: invalid factory serial: %w", err)
	}

	opPEMPath := filepath.Join(deviceDir, "operational.pem")
	opCAPath := filepath.Join(deviceDir, "operational.ca")
	keyPEMPath := filepath.Join(deviceDir, "key.pem")

	leaf, opIntermediates, err := LoadCertificateFile(opPEMPath)
	if err != nil {
		return nil, fmt.Errorf("pki2: load operational.pem: %w", err)
	}
	opKey, err := LoadPrivateKeyFile(keyPEMPath)
	if err != nil {
		return nil, fmt.Errorf("pki2: load operational key.pem: %w", err)
	}
	opCABundle, err := LoadCABundle(opCAPath, env)
	if err != nil {
		return nil, fmt.Errorf("pki2: load operational.ca: %w", err)
	}

	opTrust := pinnedOpTrust
	if opTrust == nil {
		opTrust, err = buildTrustBundleFromCerts(env, opCABundle.Certificates, birthCA.Certificates)
		if err != nil {
			return nil, fmt.Errorf("pki2: build operational trust: %w", err)
		}
	}

	intermediates := make([]*x509.Certificate, 0, len(opIntermediates)+len(opCABundle.Certificates))
	intermediates = append(intermediates, opIntermediates...)
	intermediates = append(intermediates, opCABundle.Certificates...)

	if err := ValidateCredentials(CredentialValidationOptions{
		ValidationOptions: ValidationOptions{
			Profile:        ProfileOperational,
			Leaf:           leaf,
			Intermediates:  intermediates,
			Trust:          opTrust,
			ExpectedSerial: serial,
			Now:            now,
		},
		PrivateKey: opKey,
	}); err != nil {
		return nil, fmt.Errorf("pki2: operational credential validation failed: %w", err)
	}

	return &OperationalVerificationResult{
		Serial:         serial,
		Environment:    string(env),
		OperationalPEM: opPEMPath,
		OperationalCA:  opCAPath,
		PrivateKeyPath: keyPEMPath,
		NotBefore:      leaf.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:       leaf.NotAfter.UTC().Format(time.RFC3339),
	}, nil
}
