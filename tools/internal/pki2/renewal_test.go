package pki2

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestOpCertAndKey(t *testing.T, f *lifecycleFixture, notBefore, notAfter time.Time) (*x509.Certificate, []byte) {
	t.Helper()
	opKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	opCert, _, _ := newTestLeaf(t, leafSpec{
		CN:        f.serial,
		NotBefore: notBefore,
		NotAfter:  notAfter,
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtKU:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SigAlg:    x509.ECDSAWithSHA256,
		SignerKey: opKey,
		Parent:    f.intCA,
	})
	opKeyDER, _ := x509.MarshalPKCS8PrivateKey(opKey)
	return opCert, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: opKeyDER})
}

func installGenCert(t *testing.T, f *lifecycleFixture, notBefore, notAfter time.Time) string {
	t.Helper()
	opCert, opKeyPEM := newTestOpCertAndKey(t, f, notBefore, notAfter)
	if _, _, _, err := installOperationalCredentials(f.deviceDir, opCert, []*x509.Certificate{f.intCA.Cert}, opKeyPEM); err != nil {
		t.Fatalf("installOperationalCredentials: %v", err)
	}
	return currentGenerationName(f.deviceDir)
}

func TestCheckOperationalExpiryThresholds(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	// 1-year certificate
	installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))

	// 25 days remaining -> renewal needed in production (threshold ~73d = 20% of 365d), NOT in QA (3d)
	checkAt := f.now.Add((365 - 25) * 24 * time.Hour)
	prodRes, err := CheckOperationalExpiry(f.deviceDir, EnvProduction, checkAt)
	if err != nil {
		t.Fatalf("CheckOperationalExpiry prod: %v", err)
	}
	if !prodRes.NeedsRenewal {
		t.Fatalf("expected production renewal needed at 25d remaining, got %+v", prodRes)
	}
	qaRes, err := CheckOperationalExpiry(f.deviceDir, EnvQA, checkAt)
	if err != nil {
		t.Fatalf("CheckOperationalExpiry qa: %v", err)
	}
	if qaRes.NeedsRenewal {
		t.Fatalf("expected QA renewal NOT needed at 25d remaining (3d threshold), got %+v", qaRes)
	}
}

func TestRotateOperationalCredentialsCommitRollbackAndTransientOutage(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	gen1 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
	journalPath := filepath.Join(t.TempDir(), "credential-generation.json")

	// 1. Both Probe 1 and Probe 2 succeed -> COMMITTED on gen2.
	var gen2 string
	j1, err := RotateOperationalCredentials(context.Background(), RenewalOptions{
		FactoryDir:     f.factoryDir,
		DeviceCertsDir: f.deviceDir,
		JournalPath:    journalPath,
		Now:            func() time.Time { return f.now },
		ReenrollFn: func(context.Context, ESTClientOptions) (*ESTEnrollmentResult, error) {
			gen2 = installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
			return &ESTEnrollmentResult{Mode: "reenroll", Serial: f.serial}, nil
		},
		ProbeUCentral:       func(context.Context, string) error { return nil },
		ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
	})
	if err != nil || j1.State != JournalStateCommitted || currentGenerationName(f.deviceDir) != gen2 {
		t.Fatalf("expected COMMITTED on %s, got state=%v cur=%s err=%v", gen2, j1, currentGenerationName(f.deviceDir), err)
	}

	// 2. Transient WAN outage during Probe 1 -> keeps FILES_INSTALLED on gen3, does NOT roll back.
	var gen3 string
	j2, err := RotateOperationalCredentials(context.Background(), RenewalOptions{
		FactoryDir:     f.factoryDir,
		DeviceCertsDir: f.deviceDir,
		JournalPath:    journalPath,
		Now:            func() time.Time { return f.now },
		ReenrollFn: func(context.Context, ESTClientOptions) (*ESTEnrollmentResult, error) {
			gen3 = installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
			return &ESTEnrollmentResult{Mode: "reenroll", Serial: f.serial}, nil
		},
		ProbeUCentral: func(context.Context, string) error {
			return ErrTransientProbeOutage
		},
		ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
	})
	if !errors.Is(err, ErrTransientProbeOutage) || j2.State != JournalStateFilesInstalled || currentGenerationName(f.deviceDir) != gen3 {
		t.Fatalf("expected FILES_INSTALLED preserved on transient outage, got state=%v cur=%s err=%v", j2, currentGenerationName(f.deviceDir), err)
	}

	// 3. Handshake rejection during Probe 1 -> rolls back to previous generation (gen3) and marks ROLLBACK_COMPLETED.
	j3, err := RotateOperationalCredentials(context.Background(), RenewalOptions{
		FactoryDir:     f.factoryDir,
		DeviceCertsDir: f.deviceDir,
		JournalPath:    journalPath,
		Now:            func() time.Time { return f.now },
		ReenrollFn: func(context.Context, ESTClientOptions) (*ESTEnrollmentResult, error) {
			_ = installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
			return &ESTEnrollmentResult{Mode: "reenroll", Serial: f.serial}, nil
		},
		ProbeUCentral: func(context.Context, string) error {
			return errors.New("mTLS handshake rejected: certificate revoked")
		},
		ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
	})
	if err == nil || j3.State != JournalStateRollbackCompleted || currentGenerationName(f.deviceDir) != gen3 {
		t.Fatalf("expected ROLLBACK_COMPLETED back to %s, got state=%v cur=%s err=%v", gen3, j3, currentGenerationName(f.deviceDir), err)
	}

	// 4. Cold-boot crash recovery: interrupted FILES_INSTALLED rolls back to gen1.
	_ = saveRotationJournal(journalPath, RotationJournal{
		State:              JournalStateFilesInstalled,
		Generation:         gen3,
		PreviousGeneration: gen1,
		Participants:       []string{"operational.pem", "operational.ca", "key.pem"},
		UpdatedAt:          f.now.Format(time.RFC3339),
	})
	recov, err := RecoverPendingRotation(journalPath, f.deviceDir, f.now)
	if err != nil || recov.State != JournalStateRollbackCompleted || currentGenerationName(f.deviceDir) != gen1 {
		t.Fatalf("expected crash recovery rollback to %s, got state=%v cur=%s err=%v", gen1, recov, currentGenerationName(f.deviceDir), err)
	}
}

func TestInstallOperationalCredentialsPersistsPreparedBeforeActivation(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	gen1 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
	journalPath := filepath.Join(t.TempDir(), "credential-generation.json")

	// Prepare a second valid operational cert to stage.
	opCert, opKeyPEM := newTestOpCertAndKey(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))

	// 1. Hook failure must abort activation so `current` stays on gen1.
	if _, _, _, err := installOperationalCredentialsWithHook(f.deviceDir, opCert, []*x509.Certificate{f.intCA.Cert}, opKeyPEM, func(newGen string) error {
		if currentGenerationName(f.deviceDir) != gen1 {
			t.Fatalf("expected current to remain %s inside beforeActivate hook, got %s", gen1, currentGenerationName(f.deviceDir))
		}
		if newGen == "" || newGen == gen1 {
			t.Fatalf("expected distinct staged generation name, got %q", newGen)
		}
		return errors.New("simulated journal fsync failure")
	}); err == nil {
		t.Fatal("expected error when beforeActivate hook fails")
	}
	if got := currentGenerationName(f.deviceDir); got != gen1 {
		t.Fatalf("expected current to stay on %s after hook failure, got %s", gen1, got)
	}

	// 2. When hook persists PREPARED journal and succeeds, journal exists before activation
	// and `current` switches to the new generation.
	var stagedGen string
	if _, _, _, err := installOperationalCredentialsWithHook(f.deviceDir, opCert, []*x509.Certificate{f.intCA.Cert}, opKeyPEM, func(newGen string) error {
		stagedGen = newGen
		if currentGenerationName(f.deviceDir) != gen1 {
			t.Fatalf("expected current to still be %s before activation, got %s", gen1, currentGenerationName(f.deviceDir))
		}
		return saveRotationJournal(journalPath, RotationJournal{
			State:              JournalStatePrepared,
			Generation:         newGen,
			PreviousGeneration: gen1,
			Participants:       []string{"operational.pem", "operational.ca", "key.pem"},
			UpdatedAt:          f.now.Format(time.RFC3339),
		})
	}); err != nil {
		t.Fatalf("installOperationalCredentialsWithHook failed: %v", err)
	}
	if got := currentGenerationName(f.deviceDir); got != stagedGen {
		t.Fatalf("expected current to switch to %s after PREPARED persisted, got %s", stagedGen, got)
	}
	// Simulated crash after activation while journal is still PREPARED -> rolls back to gen1.
	recov, err := RecoverPendingRotation(journalPath, f.deviceDir, f.now)
	if err != nil || recov.State != JournalStateRollbackCompleted || currentGenerationName(f.deviceDir) != gen1 {
		t.Fatalf("expected rollback to %s from PREPARED journal, got state=%v cur=%s err=%v", gen1, recov, currentGenerationName(f.deviceDir), err)
	}
}

func TestRotateOperationalCredentialsRollbackFailurePreservesRecoverableState(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	gen1 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
	journalPath := filepath.Join(t.TempDir(), "credential-generation.json")

	// Remove previous generation directory inside ReenrollFn so rollback MUST fail.
	j, err := RotateOperationalCredentials(context.Background(), RenewalOptions{
		FactoryDir:     f.factoryDir,
		DeviceCertsDir: f.deviceDir,
		JournalPath:    journalPath,
		Now:            func() time.Time { return f.now },
		ReenrollFn: func(context.Context, ESTClientOptions) (*ESTEnrollmentResult, error) {
			_ = installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
			_ = os.RemoveAll(filepath.Join(f.deviceDir, "generations", gen1))
			return &ESTEnrollmentResult{Mode: "reenroll", Serial: f.serial}, nil
		},
		ProbeUCentral: func(context.Context, string) error {
			return errors.New("mTLS handshake rejected")
		},
		ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
	})
	if err == nil {
		t.Fatal("expected error when both probe and rollback fail")
	}
	if !strings.Contains(err.Error(), "mTLS handshake rejected") {
		t.Fatalf("expected probe error to be preserved, got %v", err)
	}
	if j.State != JournalStateFilesInstalled {
		t.Fatalf("expected recoverable FILES_INSTALLED state when rollback fails, got %q", j.State)
	}
	raw, readErr := os.ReadFile(journalPath)
	if readErr != nil {
		t.Fatalf("read persisted journal: %v", readErr)
	}
	var diskJournal RotationJournal
	if uErr := json.Unmarshal(raw, &diskJournal); uErr != nil {
		t.Fatalf("unmarshal persisted journal: %v", uErr)
	}
	if diskJournal.State != JournalStateFilesInstalled || !strings.Contains(diskJournal.LastError, "rollback failed") {
		t.Fatalf("expected persisted journal to stay FILES_INSTALLED with rollback error, got %+v", diskJournal)
	}
}

func TestRotateOperationalCredentialsMissingProbesStayFilesInstalled(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	_ = installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
	journalPath := filepath.Join(t.TempDir(), "credential-generation.json")

	j, err := RotateOperationalCredentials(context.Background(), RenewalOptions{
		FactoryDir:     f.factoryDir,
		DeviceCertsDir: f.deviceDir,
		JournalPath:    journalPath,
		Now:            func() time.Time { return f.now },
		ReenrollFn: func(context.Context, ESTClientOptions) (*ESTEnrollmentResult, error) {
			_ = installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
			return &ESTEnrollmentResult{Mode: "reenroll", Serial: f.serial}, nil
		},
	})
	if err == nil {
		t.Fatal("expected error when mandatory consumer probes are missing")
	}
	if j.State != JournalStateFilesInstalled {
		t.Fatalf("expected FILES_INSTALLED when probes are missing (never COMMITTED), got %q", j.State)
	}
	raw, readErr := os.ReadFile(journalPath)
	if readErr != nil {
		t.Fatalf("read persisted journal: %v", readErr)
	}
	var diskJournal RotationJournal
	if uErr := json.Unmarshal(raw, &diskJournal); uErr != nil {
		t.Fatalf("unmarshal persisted journal: %v", uErr)
	}
	if diskJournal.State != JournalStateFilesInstalled || !strings.Contains(diskJournal.LastError, "ProbeUCentral") || !strings.Contains(diskJournal.LastError, "ProbeGuestReadiness") {
		t.Fatalf("expected persisted FILES_INSTALLED journal listing missing probes, got %+v", diskJournal)
	}
}
