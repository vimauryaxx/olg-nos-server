package pki2

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// CertificateProfile distinguishes Birth vs. Operational device certificate validation rules.
type CertificateProfile string

const (
	ProfileBirth       CertificateProfile = "birth"
	ProfileOperational CertificateProfile = "operational"
)

// DefaultAllowedOrganizations lists the Subject Organization (O) values permitted by REQ-OLG-PKI-01.4.
var DefaultAllowedOrganizations = []string{
	"OpenLAN",
	"Telecom Infra Project",
}

// ValidationOptions configures certificate-only REQ-OLG-PKI-01 profile validation.
type ValidationOptions struct {
	Profile              CertificateProfile
	Leaf                 *x509.Certificate
	Intermediates        []*x509.Certificate
	Trust                *TrustBundle
	ExpectedSerial       string    // Required; verified against Subject CN
	AllowedOrganizations []string  // Optional override; defaults to DefaultAllowedOrganizations
	Now                  time.Time // Optional; defaults to time.Now().UTC()
}

// CredentialValidationOptions configures complete local credential validation,
// requiring both certificate profile validation and private-key correspondence.
type CredentialValidationOptions struct {
	ValidationOptions
	PrivateKey crypto.Signer // Required; verified against Leaf.PublicKey
}

// ValidateSignatureAlgorithm verifies that cert uses SHA-256 or SHA-384 with RSA or ECDSA.
func ValidateSignatureAlgorithm(cert *x509.Certificate) error {
	if cert == nil {
		return errors.New("pki2: certificate is nil")
	}
	switch cert.SignatureAlgorithm {
	case x509.SHA256WithRSA, x509.SHA384WithRSA,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS,
		x509.ECDSAWithSHA256, x509.ECDSAWithSHA384:
		return nil
	default:
		return fmt.Errorf("pki2: unsupported certificate signature algorithm %q (allowed: SHA-256, SHA-384 with RSA/ECDSA)", cert.SignatureAlgorithm)
	}
}

// ValidateKeyUsage enforces algorithm-specific X.509 KeyUsage for device certificates:
// digitalSignature is always required; RSA also requires keyEncipherment.
func ValidateKeyUsage(cert *x509.Certificate) error {
	if cert == nil {
		return errors.New("pki2: certificate is nil")
	}
	if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("pki2: certificate missing required KeyUsage digitalSignature")
	}
	switch cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if cert.KeyUsage&x509.KeyUsageKeyEncipherment == 0 {
			return errors.New("pki2: RSA device certificate missing required KeyUsage keyEncipherment")
		}
	case *ecdsa.PublicKey:
		// ECDSA device certificates require digitalSignature; keyEncipherment is not required for ECDHE/ECDSA.
	default:
		return fmt.Errorf("pki2: unsupported certificate public key type %T", cert.PublicKey)
	}
	return nil
}

// ValidateExtendedKeyUsage requires clientAuth EKU on Birth and Operational device certificates.
func ValidateExtendedKeyUsage(cert *x509.Certificate) error {
	if cert == nil {
		return errors.New("pki2: certificate is nil")
	}
	if !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return errors.New("pki2: certificate missing required ExtendedKeyUsage clientAuth")
	}
	return nil
}

// ValidateOrganization verifies that cert.Subject.Organization contains at least one allowed organization.
func ValidateOrganization(cert *x509.Certificate, allowed ...string) error {
	if cert == nil {
		return errors.New("pki2: certificate is nil")
	}
	if len(allowed) == 0 {
		allowed = DefaultAllowedOrganizations
	}
	for _, org := range cert.Subject.Organization {
		trimmed := strings.TrimSpace(org)
		for _, want := range allowed {
			if strings.EqualFold(trimmed, strings.TrimSpace(want)) && trimmed != "" {
				return nil
			}
		}
	}
	return fmt.Errorf("pki2: certificate Subject Organization %v is not in allowed list %v", cert.Subject.Organization, allowed)
}

// ValidateCertificateLifetime enforces REQ-OLG-PKI-01.3 issued validity ranges:
//   - Birth: 10 to 20 years
//   - Operational (production): 1 to 5 years
//   - Operational (qa): 30 to 90 days
func ValidateCertificateLifetime(cert *x509.Certificate, profile CertificateProfile, env Environment) error {
	if cert == nil {
		return errors.New("pki2: certificate is nil")
	}
	if !cert.NotAfter.After(cert.NotBefore) {
		return errors.New("pki2: certificate NotAfter must be after NotBefore")
	}

	nb := cert.NotBefore.UTC()
	na := cert.NotAfter.UTC()

	switch profile {
	case ProfileBirth:
		// Accept 3650 days (standard `-days 3650` 10-year issuance) through 20 calendar years.
		minEnd := nb.Add(10 * 365 * 24 * time.Hour)
		maxEnd := nb.AddDate(20, 0, 0)
		if na.Before(minEnd) || na.After(maxEnd) {
			return fmt.Errorf("pki2: birth certificate lifetime (%s to %s) outside required 10 to 20 year range", nb.Format(time.RFC3339), na.Format(time.RFC3339))
		}
		return nil
	case ProfileOperational:
		parsedEnv, err := ParseEnvironment(string(env))
		if err != nil {
			return fmt.Errorf("pki2: trust environment is required for operational lifetime validation: %w", err)
		}
		switch parsedEnv {
		case EnvProduction:
			minEnd := nb.AddDate(1, 0, 0)
			maxEnd := nb.AddDate(5, 0, 0)
			if na.Before(minEnd) || na.After(maxEnd) {
				return fmt.Errorf("pki2: production operational certificate lifetime (%s to %s) outside required 1 to 5 year range", nb.Format(time.RFC3339), na.Format(time.RFC3339))
			}
		case EnvQA, EnvDevelopment:
			minEnd := nb.AddDate(0, 0, 30)
			maxEnd := nb.AddDate(0, 0, 90)
			if na.Before(minEnd) || na.After(maxEnd) {
				return fmt.Errorf("pki2: %s operational certificate lifetime (%s to %s) outside required 30 to 90 day range", parsedEnv, nb.Format(time.RFC3339), na.Format(time.RFC3339))
			}
		}
		return nil
	default:
		return fmt.Errorf("pki2: unsupported certificate profile %q", profile)
	}
}

// ValidateCertificate performs certificate-only REQ-OLG-PKI-01 validation
// (trust chain, validity, profile, identity, key usage) without checking private-key correspondence.
// Callers verifying local credentials must use ValidateCredentials.
func ValidateCertificate(opts ValidationOptions) error {
	if opts.Profile != ProfileBirth && opts.Profile != ProfileOperational {
		return fmt.Errorf("pki2: unsupported certificate profile %q", opts.Profile)
	}
	if opts.Leaf == nil {
		return errors.New("pki2: leaf certificate is required")
	}
	if opts.Leaf.IsCA {
		return fmt.Errorf("pki2: %s device certificate cannot be a CA certificate", opts.Profile)
	}
	if opts.Trust == nil || opts.Trust.Pool == nil {
		return errors.New("pki2: trust bundle is required for chain validation")
	}
	if strings.TrimSpace(opts.ExpectedSerial) == "" {
		return errors.New("pki2: expected serial is required for profile validation")
	}
	if err := ValidatePublicKey(opts.Leaf.PublicKey); err != nil {
		return err
	}
	if err := ValidateSignatureAlgorithm(opts.Leaf); err != nil {
		return err
	}
	if err := ValidateKeyUsage(opts.Leaf); err != nil {
		return err
	}
	if err := ValidateExtendedKeyUsage(opts.Leaf); err != nil {
		return err
	}
	if err := ValidateOrganization(opts.Leaf, opts.AllowedOrganizations...); err != nil {
		return err
	}
	if err := ValidateCertificateLifetime(opts.Leaf, opts.Profile, opts.Trust.Environment); err != nil {
		return err
	}
	if err := VerifyCertificateSerial(opts.Leaf, opts.ExpectedSerial); err != nil {
		return err
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if _, err := VerifyCertificateChain(opts.Leaf, opts.Intermediates, opts.Trust.Pool, now); err != nil {
		return err
	}
	return nil
}

// ValidateCredentials performs complete credential validation: it requires a non-nil
// PrivateKey, validates the certificate via ValidateCertificate, and verifies keypair correspondence.
func ValidateCredentials(opts CredentialValidationOptions) error {
	if opts.PrivateKey == nil {
		return errors.New("pki2: private key is required for credential validation")
	}
	if err := ValidateCertificate(opts.ValidationOptions); err != nil {
		return err
	}
	return VerifyKeyPairMatch(opts.Leaf, opts.PrivateKey)
}
