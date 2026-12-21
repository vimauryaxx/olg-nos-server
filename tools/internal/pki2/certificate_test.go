package pki2

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadAndParseCertificatePEM(t *testing.T) {
	now := time.Now().UTC()
	root := newTestCA(t, "OpenLAN Root CA", false, nil, now)
	inter := newTestCA(t, "OpenLAN Issuing CA", false, root, now)
	leaf, _, leafPEM := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:    inter,
	})

	chainPEM := bytes.Join([][]byte{leafPEM, inter.PEM}, []byte("\n"))
	path := writeTempFile(t, "device.crt", chainPEM)

	gotLeaf, gotInter, err := LoadCertificateFile(path)
	if err != nil {
		t.Fatalf("LoadCertificateFile: %v", err)
	}
	if !bytes.Equal(gotLeaf.Raw, leaf.Raw) {
		t.Fatal("parsed leaf does not match expected leaf")
	}
	if len(gotInter) != 1 || !bytes.Equal(gotInter[0].Raw, inter.Cert.Raw) {
		t.Fatalf("expected 1 matching intermediate, got %d", len(gotInter))
	}

	if _, _, err := LoadCertificateFile(""); err == nil {
		t.Fatal("expected error for empty path")
	}
	if _, _, err := ParseCertificatePEM([]byte("")); err == nil {
		t.Fatal("expected error for empty PEM")
	}
	if _, _, err := ParseCertificatePEM(append(leafPEM, []byte("trailing")...)); err == nil {
		t.Fatal("expected error for trailing non-PEM bytes")
	}
	if _, _, err := ParseCertificatePEM(append([]byte("leading garbage\n"), leafPEM...)); err == nil {
		t.Fatal("expected error for leading non-PEM bytes")
	}
	interBlockGarbage := bytes.Join([][]byte{leafPEM, []byte("inter-block garbage"), inter.PEM}, []byte("\n"))
	if _, _, err := ParseCertificatePEM(interBlockGarbage); err == nil {
		t.Fatal("expected error for inter-block non-PEM bytes")
	}
	malformedThenValid := append([]byte("-----BEGIN CERTIFICATE-----\n!!!invalid-base64!!!\n-----END CERTIFICATE-----\n"), leafPEM...)
	if _, _, err := ParseCertificatePEM(malformedThenValid); err == nil {
		t.Fatal("expected error for malformed PEM block followed by valid certificate")
	}
	unclosedThenValid := append([]byte("-----BEGIN CERTIFICATE-----\n"), leafPEM...)
	if _, _, err := ParseCertificatePEM(unclosedThenValid); err == nil {
		t.Fatal("expected error for unclosed BEGIN header followed by valid certificate")
	}
}

func TestVerifyCertificateExpiry(t *testing.T) {
	now := time.Now().UTC()
	root := newTestCA(t, "OpenLAN Root CA", false, nil, now)

	validLeaf, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:    root,
	})
	if err := VerifyCertificateExpiry(validLeaf, now); err != nil {
		t.Fatalf("expected valid cert: %v", err)
	}
	if err := VerifyCertificateExpiry(validLeaf, validLeaf.NotBefore.Add(-time.Second)); err == nil {
		t.Fatal("expected not-yet-valid cert to fail")
	}
	if err := VerifyCertificateExpiry(validLeaf, validLeaf.NotAfter); err == nil {
		t.Fatal("expected cert at exact NotAfter boundary to fail")
	}
	if err := VerifyCertificateExpiry(validLeaf, validLeaf.NotAfter.Add(time.Minute)); err == nil {
		t.Fatal("expected expired cert to fail")
	}
}

func TestVerifyCertificateChain(t *testing.T) {
	now := time.Now().UTC()
	root := newTestCA(t, "OpenLAN Root CA", false, nil, now)
	inter := newTestCA(t, "OpenLAN Issuing CA", false, root, now)
	otherRoot := newTestCA(t, "Rogue CA", false, nil, now)

	leaf, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:    inter,
	})

	rootBundle, err := ParseCABundlePEM(root.PEM, EnvProduction)
	if err != nil {
		t.Fatalf("ParseCABundlePEM: %v", err)
	}
	rogueBundle, err := ParseCABundlePEM(otherRoot.PEM, EnvProduction)
	if err != nil {
		t.Fatalf("ParseCABundlePEM rogue: %v", err)
	}

	chains, err := VerifyCertificateChain(leaf, []*x509.Certificate{inter.Cert}, rootBundle.Pool, now)
	if err != nil {
		t.Fatalf("expected valid chain with intermediate: %v", err)
	}
	if len(chains) == 0 {
		t.Fatal("expected at least one verified chain")
	}

	// Missing intermediate must fail.
	if _, err := VerifyCertificateChain(leaf, nil, rootBundle.Pool, now); err == nil {
		t.Fatal("expected error when required intermediate is missing")
	}
	// Untrusted root CA must fail.
	if _, err := VerifyCertificateChain(leaf, []*x509.Certificate{inter.Cert}, rogueBundle.Pool, now); err == nil {
		t.Fatal("expected error for untrusted root CA")
	}
	// Wrong EKU (serverAuth only) must fail clientAuth verification.
	serverOnlyLeaf, _, _ := newTestLeaf(t, leafSpec{
		CN:        "089798eeb450",
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		Parent:    root,
	})
	if _, err := VerifyCertificateChain(serverOnlyLeaf, nil, rootBundle.Pool, now); err == nil {
		t.Fatal("expected error when leaf lacks clientAuth EKU")
	}
}

func TestVerifyOperationalCredentials(t *testing.T) {
	now := time.Now().UTC()
	root := newTestCA(t, "OpenLAN Root CA", false, nil, now)
	inter := newTestCA(t, "OpenLAN Issuing CA", false, root, now)
	rogueRoot := newTestCA(t, "Rogue Root CA", false, nil, now)

	writeValidFactory := func(t *testing.T, dir, serial string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir factory: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "birth.ca"), root.PEM, 0o644); err != nil {
			t.Fatalf("write birth.ca: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "serial.txt"), []byte(serial+"\n"), 0o644); err != nil {
			t.Fatalf("write serial.txt: %v", err)
		}
	}

	writeOpFiles := func(t *testing.T, dir string, certPEM []byte, signer crypto.Signer, keyPEMOverride, caPEM []byte) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir device-certs: %v", err)
		}
		if certPEM != nil {
			_ = os.WriteFile(filepath.Join(dir, "operational.pem"), certPEM, 0o644)
		}
		if keyPEMOverride != nil {
			_ = os.WriteFile(filepath.Join(dir, "key.pem"), keyPEMOverride, 0o600)
		} else if signer != nil {
			der, err := x509.MarshalPKCS8PrivateKey(signer)
			if err != nil {
				t.Fatalf("marshal private key: %v", err)
			}
			_ = os.WriteFile(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
		}
		if caPEM != nil {
			_ = os.WriteFile(filepath.Join(dir, "operational.ca"), caPEM, 0o644)
		}
	}

	const serial = "089798eeb450"
	factoryDir := filepath.Join(t.TempDir(), "factory")
	writeValidFactory(t, factoryDir, serial)

	// Valid production operational credentials (2-year lifetime, intermediate in operational.ca).
	_, opKeyPEM, opLeafPEM := newTestLeaf(t, leafSpec{
		CN:        serial,
		Organization: []string{"OpenLAN"},
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.AddDate(2, 0, 0),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:    inter,
	})
	_, otherKeyPEM, _ := newTestLeaf(t, leafSpec{
		CN:        serial,
		Organization: []string{"OpenLAN"},
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.AddDate(2, 0, 0),
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:    inter,
	})

	validDir := filepath.Join(t.TempDir(), "valid-op")
	writeOpFiles(t, validDir, opLeafPEM, opKeyPEM, nil, inter.PEM)
	res, err := VerifyOperationalCredentials(OperationalVerificationOptions{
		FactoryDir:      factoryDir,
		DeviceCertsDir:  validDir,
		HostEnvironment: EnvProduction,
		Now:             now,
	})
	if err != nil {
		t.Fatalf("expected valid operational credentials to pass: %v", err)
	}
	if res.Serial != serial || res.Environment != string(EnvProduction) {
		t.Fatalf("unexpected verification result: %+v", res)
	}

	// Dummy non-PEM files (the exact bug scenario) must be rejected.
	dummyDir := filepath.Join(t.TempDir(), "dummy")
	writeOpFiles(t, dummyDir, []byte("cert"), nil, []byte("key"), []byte("ca"))
	if _, err := VerifyOperationalCredentials(OperationalVerificationOptions{
		FactoryDir:      factoryDir,
		DeviceCertsDir:  dummyDir,
		HostEnvironment: EnvProduction,
		Now:             now,
	}); err == nil {
		t.Fatal("expected dummy non-PEM operational files to fail validation")
	}

	// Keypair mismatch must be rejected.
	mismatchKeyDir := filepath.Join(t.TempDir(), "mismatch-key")
	writeOpFiles(t, mismatchKeyDir, opLeafPEM, otherKeyPEM, nil, inter.PEM)
	if _, err := VerifyOperationalCredentials(OperationalVerificationOptions{
		FactoryDir:      factoryDir,
		DeviceCertsDir:  mismatchKeyDir,
		HostEnvironment: EnvProduction,
		Now:             now,
	}); err == nil {
		t.Fatal("expected mismatched key.pem to fail validation")
	}

	// Serial / CN mismatch must be rejected.
	_, wrongSerialKeyPEM, wrongSerialCertPEM := newTestLeaf(t, leafSpec{
		CN:           "001122334455",
		Organization: []string{"OpenLAN"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:       inter,
	})
	wrongSerialDir := filepath.Join(t.TempDir(), "wrong-serial")
	writeOpFiles(t, wrongSerialDir, wrongSerialCertPEM, wrongSerialKeyPEM, nil, inter.PEM)
	if _, err := VerifyOperationalCredentials(OperationalVerificationOptions{
		FactoryDir:      factoryDir,
		DeviceCertsDir:  wrongSerialDir,
		HostEnvironment: EnvProduction,
		Now:             now,
	}); err == nil {
		t.Fatal("expected serial mismatch to fail validation")
	}

	// Rogue CA chain (self-consistent operational.pem + operational.ca not chaining to birth.ca)
	// must be rejected when OperationalCAPath pins the trusted root.
	_, rogueKeyPEM, rogueCertPEM := newTestLeaf(t, leafSpec{
		CN:           serial,
		Organization: []string{"OpenLAN"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:       rogueRoot,
	})
	rogueDir := filepath.Join(t.TempDir(), "rogue-ca")
	writeOpFiles(t, rogueDir, rogueCertPEM, rogueKeyPEM, nil, rogueRoot.PEM)
	if _, err := VerifyOperationalCredentials(OperationalVerificationOptions{
		FactoryDir:        factoryDir,
		DeviceCertsDir:    rogueDir,
		OperationalCAPath: filepath.Join(factoryDir, "birth.ca"),
		HostEnvironment:   EnvProduction,
		Now:               now,
	}); err == nil {
		t.Fatal("expected rogue CA operational credentials to fail validation against pinned root")
	}

	// Missing clientAuth EKU must be rejected.
	_, noEKUKeyPEM, noEKUCertPEM := newTestLeaf(t, leafSpec{
		CN:           serial,
		Organization: []string{"OpenLAN"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		Parent:       inter,
	})
	noEKUDir := filepath.Join(t.TempDir(), "no-eku")
	writeOpFiles(t, noEKUDir, noEKUCertPEM, noEKUKeyPEM, nil, inter.PEM)
	if _, err := VerifyOperationalCredentials(OperationalVerificationOptions{
		FactoryDir:      factoryDir,
		DeviceCertsDir:  noEKUDir,
		HostEnvironment: EnvProduction,
		Now:             now,
	}); err == nil {
		t.Fatal("expected certificate without clientAuth EKU to fail validation")
	}

	// Expired operational certificate must be rejected.
	_, expiredKeyPEM, expiredCertPEM := newTestLeaf(t, leafSpec{
		CN:           serial,
		Organization: []string{"OpenLAN"},
		NotBefore:    now.AddDate(-3, 0, 0),
		NotAfter:     now.Add(-time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:       inter,
	})
	expiredDir := filepath.Join(t.TempDir(), "expired")
	writeOpFiles(t, expiredDir, expiredCertPEM, expiredKeyPEM, nil, inter.PEM)
	if _, err := VerifyOperationalCredentials(OperationalVerificationOptions{
		FactoryDir:      factoryDir,
		DeviceCertsDir:  expiredDir,
		HostEnvironment: EnvProduction,
		Now:             now,
	}); err == nil {
		t.Fatal("expected expired operational certificate to fail validation")
	}

	// Birth-profile lifetime (15 years) in operational slot must be rejected by ProfileOperational.
	_, birthLifeKeyPEM, birthLifeCertPEM := newTestLeaf(t, leafSpec{
		CN:           serial,
		Organization: []string{"OpenLAN"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(15, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:       inter,
	})
	birthLifeDir := filepath.Join(t.TempDir(), "birth-lifetime")
	writeOpFiles(t, birthLifeDir, birthLifeCertPEM, birthLifeKeyPEM, nil, inter.PEM)
	if _, err := VerifyOperationalCredentials(OperationalVerificationOptions{
		FactoryDir:      factoryDir,
		DeviceCertsDir:  birthLifeDir,
		HostEnvironment: EnvProduction,
		Now:             now,
	}); err == nil {
		t.Fatal("expected operational cert with 15-year birth lifetime to fail ProfileOperational validation")
	}

	// Separate pinned Operational Root CA must be honored when OperationalCAPath is provided.
	opRoot := newTestCA(t, "Cloud Operational Root CA", false, nil, now)
	opInter := newTestCA(t, "Cloud Operational Issuing CA", false, opRoot, now)
	opRootPath := filepath.Join(t.TempDir(), "operational_roots.ca")
	if err := os.WriteFile(opRootPath, opRoot.PEM, 0o444); err != nil {
		t.Fatalf("write operational_roots.ca: %v", err)
	}
	_, sepKey, sepCertPEM := newTestLeaf(t, leafSpec{
		CN:           serial,
		Organization: []string{"OpenLAN"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKU:        []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		Parent:       opInter,
	})
	sepDir := filepath.Join(t.TempDir(), "separate-op-root")
	writeOpFiles(t, sepDir, sepCertPEM, sepKey, nil, opInter.PEM)
	if _, err := VerifyOperationalCredentials(OperationalVerificationOptions{
		FactoryDir:        factoryDir,
		DeviceCertsDir:    sepDir,
		OperationalCAPath: opRootPath,
		HostEnvironment:   EnvProduction,
		Now:               now,
	}); err != nil {
		t.Fatalf("expected operational cert chaining to pinned OperationalCAPath to pass: %v", err)
	}
	if _, err := VerifyOperationalCredentials(OperationalVerificationOptions{
		FactoryDir:        factoryDir,
		DeviceCertsDir:    validDir,
		OperationalCAPath: opRootPath,
		HostEnvironment:   EnvProduction,
		Now:               now,
	}); err == nil {
		t.Fatal("expected operational cert chaining only to birth.ca to fail when OperationalCAPath pins a different root")
	}
}
