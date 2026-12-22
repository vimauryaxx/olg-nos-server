package pki2

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"testing"
	"time"
)

func TestValidateCertificateProfilesRSAAndECDSA(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	caRSA := newTestCA(t, "OpenLAN Prod Root CA", false, nil, now)
	caEC := newTestCA(t, "OpenLAN Prod EC Issuing CA", true, caRSA, now)
	caRSA.Cert.NotAfter = now.AddDate(25, 0, 0)

	bundle, err := ParseCABundlePEM(caRSA.PEM, EnvProduction)
	if err != nil {
		t.Fatalf("ParseCABundlePEM: %v", err)
	}
	qaBundle, err := ParseCABundlePEM(caRSA.PEM, EnvQA)
	if err != nil {
		t.Fatalf("ParseCABundlePEM qa: %v", err)
	}

	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	birthRSA, _, _ := newTestLeaf(t, leafSpec{
		CN:           "089798eeb450",
		Organization: []string{"OpenLAN"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(-time.Hour).AddDate(15, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:       x509.SHA256WithRSA,
		SignerKey:    rsaKey,
		Parent:       caRSA,
	})

	if err := ValidateCertificate(ValidationOptions{
		Profile:        ProfileBirth,
		Leaf:           birthRSA,
		Trust:          bundle,
		ExpectedSerial: "08:97:98:EE:B4:50",
		Now:            now,
	}); err != nil {
		t.Fatalf("certificate-only RSA Birth validation rejected: %v", err)
	}
	if err := ValidateCredentials(CredentialValidationOptions{
		ValidationOptions: ValidationOptions{
			Profile:        ProfileBirth,
			Leaf:           birthRSA,
			Trust:          bundle,
			ExpectedSerial: "08:97:98:EE:B4:50",
			Now:            now,
		},
		PrivateKey: rsaKey,
	}); err != nil {
		t.Fatalf("valid RSA Birth credentials rejected: %v", err)
	}

	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	opEC, _, _ := newTestLeaf(t, leafSpec{
		CN:           "089798eeb450",
		Organization: []string{"Telecom Infra Project"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(-time.Hour).AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature, // no keyEncipherment required for ECDSA
		ExtKU:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:       x509.ECDSAWithSHA256,
		SignerKey:    ecKey,
		Parent:       caEC,
	})

	if err := ValidateCertificate(ValidationOptions{
		Profile:        ProfileOperational,
		Leaf:           opEC,
		Intermediates:  []*x509.Certificate{caEC.Cert},
		Trust:          bundle,
		ExpectedSerial: "089798eeb450",
		Now:            now,
	}); err != nil {
		t.Fatalf("certificate-only ECDSA Operational validation rejected: %v", err)
	}
	if err := ValidateCredentials(CredentialValidationOptions{
		ValidationOptions: ValidationOptions{
			Profile:        ProfileOperational,
			Leaf:           opEC,
			Intermediates:  []*x509.Certificate{caEC.Cert},
			Trust:          bundle,
			ExpectedSerial: "089798eeb450",
			Now:            now,
		},
		PrivateKey: ecKey,
	}); err != nil {
		t.Fatalf("valid ECDSA Operational credentials rejected: %v", err)
	}

	opECQA, _, _ := newTestLeaf(t, leafSpec{
		CN:           "9602497672",
		Organization: []string{"OpenLAN"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(-time.Hour).AddDate(0, 0, 60),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKU:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:       x509.ECDSAWithSHA256,
		SignerKey:    ecKey,
		Parent:       caEC,
	})
	if err := ValidateCertificate(ValidationOptions{
		Profile:        ProfileOperational,
		Leaf:           opECQA,
		Intermediates:  []*x509.Certificate{caEC.Cert},
		Trust:          qaBundle,
		ExpectedSerial: "9602497672",
		Now:            now,
	}); err != nil {
		t.Fatalf("valid ECDSA QA Operational certificate rejected: %v", err)
	}
}

func TestValidateCertificateLifetimeBoundaries(t *testing.T) {
	nb := time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)
	now := nb.Add(time.Hour)
	ca := newTestCA(t, "OpenLAN Root CA", false, nil, nb)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	makeCert := func(na time.Time) *x509.Certificate {
		c, _, _ := newTestLeaf(t, leafSpec{
			CN:        "089798eeb450",
			NotBefore: nb,
			NotAfter:  na,
			KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			SigAlg:    x509.SHA256WithRSA,
			SignerKey: rsaKey,
			Parent:    ca,
		})
		return c
	}

	prodBundle, _ := ParseCABundlePEM(ca.PEM, EnvProduction)
	qaBundle, _ := ParseCABundlePEM(ca.PEM, EnvQA)
	noEnvBundle, _ := ParseCABundlePEM(ca.PEM, "")

	tests := []struct {
		name    string
		profile CertificateProfile
		bundle  *TrustBundle
		na      time.Time
		wantErr bool
	}{
		{name: "birth 10y-1s", profile: ProfileBirth, bundle: prodBundle, na: nb.Add(10 * 365 * 24 * time.Hour).Add(-time.Second), wantErr: true},
		{name: "birth exact 10y", profile: ProfileBirth, bundle: prodBundle, na: nb.Add(10 * 365 * 24 * time.Hour)},
		{name: "birth exact 20y", profile: ProfileBirth, bundle: prodBundle, na: nb.AddDate(20, 0, 0)},
		{name: "birth 20y+1s", profile: ProfileBirth, bundle: prodBundle, na: nb.AddDate(20, 0, 0).Add(time.Second), wantErr: true},
		{name: "op prod 1y-1s", profile: ProfileOperational, bundle: prodBundle, na: nb.AddDate(1, 0, 0).Add(-time.Second), wantErr: true},
		{name: "op prod exact 1y", profile: ProfileOperational, bundle: prodBundle, na: nb.AddDate(1, 0, 0)},
		{name: "op prod exact 5y", profile: ProfileOperational, bundle: prodBundle, na: nb.AddDate(5, 0, 0)},
		{name: "op prod 5y+1s", profile: ProfileOperational, bundle: prodBundle, na: nb.AddDate(5, 0, 0).Add(time.Second), wantErr: true},
		{name: "op qa 30d-1s", profile: ProfileOperational, bundle: qaBundle, na: nb.AddDate(0, 0, 30).Add(-time.Second), wantErr: true},
		{name: "op qa exact 30d", profile: ProfileOperational, bundle: qaBundle, na: nb.AddDate(0, 0, 30)},
		{name: "op qa exact 90d", profile: ProfileOperational, bundle: qaBundle, na: nb.AddDate(0, 0, 90)},
		{name: "op qa 90d+1s", profile: ProfileOperational, bundle: qaBundle, na: nb.AddDate(0, 0, 90).Add(time.Second), wantErr: true},
		{name: "op missing env", profile: ProfileOperational, bundle: noEnvBundle, na: nb.AddDate(1, 0, 0), wantErr: true},
	}

	for _, tc := range tests {
		cert := makeCert(tc.na)
		err := ValidateCertificate(ValidationOptions{
			Profile:        tc.profile,
			Leaf:           cert,
			Trust:          tc.bundle,
			ExpectedSerial: "089798eeb450",
			Now:            now,
		})
		if (err != nil) != tc.wantErr {
			t.Fatalf("%s: err=%v, wantErr=%v", tc.name, err, tc.wantErr)
		}
	}
}

func TestValidateCertificateRejectsPolicyViolations(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	ca := newTestCA(t, "OpenLAN Prod Root CA", false, nil, now)
	caEC := newTestCA(t, "OpenLAN Prod EC CA", true, ca, now)
	bundle, err := ParseCABundlePEM(ca.PEM, EnvProduction)
	if err != nil {
		t.Fatalf("ParseCABundlePEM: %v", err)
	}

	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	birthNB := now.Add(-time.Hour)
	birthNA := birthNB.AddDate(15, 0, 0)
	opNB := now.Add(-time.Hour)
	opNA := opNB.AddDate(2, 0, 0)

	rsaNoKeyEnc, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: birthNB,
		NotAfter:  birthNA,
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:    x509.SHA256WithRSA,
		SignerKey: rsaKey,
		Parent:    ca,
	})
	ecNoDigSigKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecNoDigSig, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: opNB,
		NotAfter:  opNA,
		KeyUsage:  x509.KeyUsageKeyAgreement,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:    x509.ECDSAWithSHA256,
		SignerKey: ecNoDigSigKey,
		Parent:    caEC,
	})
	noClientAuth, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: birthNB,
		NotAfter:  birthNA,
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SigAlg:    x509.SHA256WithRSA,
		SignerKey: rsaKey,
		Parent:    ca,
	})
	sha512Cert, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: birthNB,
		NotAfter:  birthNA,
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:    x509.SHA512WithRSA,
		SignerKey: rsaKey,
		Parent:    ca,
	})
	badOrgCert, _, _ := newTestLeaf(t, leafSpec{
		CN:           "089798eeb450",
		Organization: []string{"Rogue Org"},
		NotBefore:    birthNB,
		NotAfter:     birthNA,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:       x509.SHA256WithRSA,
		SignerKey:    rsaKey,
		Parent:       ca,
	})
	emptyOrgCert, _, _ := newTestLeaf(t, leafSpec{
		CN:           "089798eeb450",
		Organization: []string{},
		NotBefore:    birthNB,
		NotAfter:     birthNA,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:       x509.SHA256WithRSA,
		SignerKey:    rsaKey,
		Parent:       ca,
	})
	validCert, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: birthNB,
		NotAfter:  birthNA,
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:    x509.SHA384WithRSA,
		SignerKey: rsaKey,
		Parent:    ca,
	})

	cases := []struct {
		name string
		opts ValidationOptions
	}{
		{
			name: "invalid profile",
			opts: ValidationOptions{Profile: CertificateProfile("unknown"), Leaf: validCert, Trust: bundle, ExpectedSerial: "089798eeb450", Now: now},
		},
		{
			name: "CA cert used as leaf",
			opts: ValidationOptions{Profile: ProfileBirth, Leaf: ca.Cert, Trust: bundle, ExpectedSerial: "089798eeb450", Now: now},
		},
		{
			name: "missing expected serial",
			opts: ValidationOptions{Profile: ProfileBirth, Leaf: validCert, Trust: bundle, Now: now},
		},
		{
			name: "RSA missing keyEncipherment",
			opts: ValidationOptions{Profile: ProfileBirth, Leaf: rsaNoKeyEnc, Trust: bundle, ExpectedSerial: "089798eeb450", Now: now},
		},
		{
			name: "ECDSA missing digitalSignature",
			opts: ValidationOptions{Profile: ProfileOperational, Leaf: ecNoDigSig, Intermediates: []*x509.Certificate{caEC.Cert}, Trust: bundle, ExpectedSerial: "089798eeb450", Now: now},
		},
		{
			name: "missing clientAuth EKU",
			opts: ValidationOptions{Profile: ProfileBirth, Leaf: noClientAuth, Trust: bundle, ExpectedSerial: "089798eeb450", Now: now},
		},
		{
			name: "disallowed SHA512 signature",
			opts: ValidationOptions{Profile: ProfileBirth, Leaf: sha512Cert, Trust: bundle, ExpectedSerial: "089798eeb450", Now: now},
		},
		{
			name: "disallowed organization",
			opts: ValidationOptions{Profile: ProfileBirth, Leaf: badOrgCert, Trust: bundle, ExpectedSerial: "089798eeb450", Now: now},
		},
		{
			name: "empty organization",
			opts: ValidationOptions{Profile: ProfileBirth, Leaf: emptyOrgCert, Trust: bundle, ExpectedSerial: "089798eeb450", Now: now},
		},
		{
			name: "CN mismatch",
			opts: ValidationOptions{Profile: ProfileBirth, Leaf: validCert, Trust: bundle, ExpectedSerial: "aabbccddeeff", Now: now},
		},
		{
			name: "expired cert",
			opts: ValidationOptions{Profile: ProfileBirth, Leaf: validCert, Trust: bundle, ExpectedSerial: "089798eeb450", Now: birthNA.Add(time.Hour)},
		},
		{
			name: "missing trust bundle",
			opts: ValidationOptions{Profile: ProfileBirth, Leaf: validCert, ExpectedSerial: "089798eeb450", Now: now},
		},
	}

	for _, tc := range cases {
		if err := ValidateCertificate(tc.opts); err == nil {
			t.Fatalf("case %q unexpectedly succeeded", tc.name)
		}
	}
}

func TestValidateCredentialsRejections(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	ca := newTestCA(t, "OpenLAN Prod Root CA", false, nil, now)
	bundle, err := ParseCABundlePEM(ca.PEM, EnvProduction)
	if err != nil {
		t.Fatalf("ParseCABundlePEM: %v", err)
	}

	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	nb := now.Add(-time.Hour)
	na := nb.AddDate(15, 0, 0)
	validCert, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: nb,
		NotAfter:  na,
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:    x509.SHA256WithRSA,
		SignerKey: rsaKey,
		Parent:    ca,
	})
	badOrgCert, _, _ := newTestLeaf(t, leafSpec{
		CN:           "089798eeb450",
		Organization: []string{"Rogue Org"},
		NotBefore:    nb,
		NotAfter:     na,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:       x509.SHA256WithRSA,
		SignerKey:    rsaKey,
		Parent:       ca,
	})

	cases := []struct {
		name string
		opts CredentialValidationOptions
	}{
		{
			name: "missing private key",
			opts: CredentialValidationOptions{
				ValidationOptions: ValidationOptions{
					Profile:        ProfileBirth,
					Leaf:           validCert,
					Trust:          bundle,
					ExpectedSerial: "089798eeb450",
					Now:            now,
				},
			},
		},
		{
			name: "mismatched private key",
			opts: CredentialValidationOptions{
				ValidationOptions: ValidationOptions{
					Profile:        ProfileBirth,
					Leaf:           validCert,
					Trust:          bundle,
					ExpectedSerial: "089798eeb450",
					Now:            now,
				},
				PrivateKey: otherKey,
			},
		},
		{
			name: "invalid certificate with matching key",
			opts: CredentialValidationOptions{
				ValidationOptions: ValidationOptions{
					Profile:        ProfileBirth,
					Leaf:           badOrgCert,
					Trust:          bundle,
					ExpectedSerial: "089798eeb450",
					Now:            now,
				},
				PrivateKey: rsaKey,
			},
		},
	}

	for _, tc := range cases {
		if err := ValidateCredentials(tc.opts); err == nil {
			t.Fatalf("case %q unexpectedly succeeded", tc.name)
		}
	}
}
