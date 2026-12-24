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
		DeviceCertsDir:     f.deviceDir,
		JournalPath:        journalPath,
		LifecycleLockPath:  f.lockPath,
		RebootRequiredPath: filepath.Join(filepath.Dir(f.lockPath), "reboot-required"),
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
		DeviceCertsDir:     f.deviceDir,
		JournalPath:        journalPath,
		LifecycleLockPath:  f.lockPath,
		RebootRequiredPath: filepath.Join(filepath.Dir(f.lockPath), "reboot-required"),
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
		DeviceCertsDir:     f.deviceDir,
		JournalPath:        journalPath,
		LifecycleLockPath:  f.lockPath,
		RebootRequiredPath: filepath.Join(filepath.Dir(f.lockPath), "reboot-required"),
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
		DeviceCertsDir:     f.deviceDir,
		JournalPath:        journalPath,
		LifecycleLockPath:  f.lockPath,
		RebootRequiredPath: filepath.Join(filepath.Dir(f.lockPath), "reboot-required"),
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

func TestRotateOperationalCredentialsMissingProbesRejectsBeforeActivation(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	gen1 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
	journalPath := filepath.Join(t.TempDir(), "credential-generation.json")

	reenrollCalls := 0
	j, err := RotateOperationalCredentials(context.Background(), RenewalOptions{
		FactoryDir:     f.factoryDir,
		DeviceCertsDir:     f.deviceDir,
		JournalPath:        journalPath,
		LifecycleLockPath:  f.lockPath,
		RebootRequiredPath: filepath.Join(filepath.Dir(f.lockPath), "reboot-required"),
		Now:            func() time.Time { return f.now },
		ReenrollFn: func(context.Context, ESTClientOptions) (*ESTEnrollmentResult, error) {
			reenrollCalls++
			_ = installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
			return &ESTEnrollmentResult{Mode: "reenroll", Serial: f.serial}, nil
		},
	})
	if err == nil {
		t.Fatal("expected error when mandatory consumer probes are missing")
	}
	if !strings.Contains(err.Error(), "ProbeUCentral") || !strings.Contains(err.Error(), "ProbeGuestReadiness") {
		t.Fatalf("expected missing probe names in error, got %v", err)
	}
	if j != nil || reenrollCalls != 0 {
		t.Fatalf("expected rotation aborted before ReenrollFn; journal=%v reenrollCalls=%d", j, reenrollCalls)
	}
	if got := currentGenerationName(f.deviceDir); got != gen1 {
		t.Fatalf("expected current symlink unchanged on %s, got %s", gen1, got)
	}
	if _, statErr := os.Stat(journalPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected no rotation journal written when probes are missing, statErr=%v", statErr)
	}
}

func TestRecoverPendingRotationStrictAndIdempotent(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	gen1 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
	gen2 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
	journalPath := filepath.Join(t.TempDir(), "credential-generation.json")

	// 1. Empty PreviousGeneration must fail and must NOT mark ROLLBACK_COMPLETED.
	_ = saveRotationJournal(journalPath, RotationJournal{
		State:        JournalStatePrepared,
		Generation:   gen2,
		Participants: []string{"operational.pem", "operational.ca", "key.pem"},
		UpdatedAt:    f.now.Format(time.RFC3339),
	})
	if j, err := RecoverPendingRotation(journalPath, f.deviceDir, f.now); err == nil || j.State == JournalStateRollbackCompleted {
		t.Fatalf("expected error and non-ROLLBACK_COMPLETED for empty previous_generation, got j=%+v err=%v", j, err)
	}

	// 2. Valid interrupted PREPARED rolls back to gen1 and second boot is idempotent.
	_ = saveRotationJournal(journalPath, RotationJournal{
		State:              JournalStatePrepared,
		Generation:         gen2,
		PreviousGeneration: gen1,
		Participants:       []string{"operational.pem", "operational.ca", "key.pem"},
		UpdatedAt:          f.now.Format(time.RFC3339),
	})
	rec1, err := RecoverPendingRotation(journalPath, f.deviceDir, f.now)
	if err != nil || rec1.State != JournalStateRollbackCompleted || currentGenerationName(f.deviceDir) != gen1 {
		t.Fatalf("first recovery failed: rec=%+v cur=%s err=%v", rec1, currentGenerationName(f.deviceDir), err)
	}
	rec2, err := RecoverPendingRotation(journalPath, f.deviceDir, f.now.Add(time.Minute))
	if err != nil || rec2.State != JournalStateRollbackCompleted || currentGenerationName(f.deviceDir) != gen1 {
		t.Fatalf("second recovery not idempotent: rec=%+v cur=%s err=%v", rec2, currentGenerationName(f.deviceDir), err)
	}

	// 3. Already COMMITTED transaction is left untouched.
	_ = saveRotationJournal(journalPath, RotationJournal{
		State:              JournalStateCommitted,
		Generation:         gen2,
		PreviousGeneration: gen1,
		Participants:       []string{"operational.pem", "operational.ca", "key.pem"},
		UpdatedAt:          f.now.Format(time.RFC3339),
	})
	committed, err := RecoverPendingRotation(journalPath, f.deviceDir, f.now)
	if err != nil || committed.State != JournalStateCommitted {
		t.Fatalf("expected COMMITTED journal untouched, got %+v err=%v", committed, err)
	}

	// 4. Missing required file in PreviousGeneration fails rollback.
	_ = os.Remove(filepath.Join(f.deviceDir, "generations", gen1, "key.pem"))
	_ = saveRotationJournal(journalPath, RotationJournal{
		State:              JournalStateFilesInstalled,
		Generation:         gen2,
		PreviousGeneration: gen1,
		Participants:       []string{"operational.pem", "operational.ca", "key.pem"},
		UpdatedAt:          f.now.Format(time.RFC3339),
	})
	if j, err := RecoverPendingRotation(journalPath, f.deviceDir, f.now); err == nil || j.State == JournalStateRollbackCompleted {
		t.Fatalf("expected rollback failure when previous generation missing key.pem, got j=%+v err=%v", j, err)
	}
}

func TestRotateOperationalCredentialsAbortsOnResetOrNewerGeneration(t *testing.T) {
	f := newLifecycleFixture(t, true, true)
	gen1 := installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
	journalPath := filepath.Join(t.TempDir(), "credential-generation.json")
	rebootMarker := filepath.Join(t.TempDir(), "reboot-required")

	// 1. Reset marker appearing before activation aborts BeforeActivate.
	_ = os.WriteFile(rebootMarker, []byte("reset\n"), 0o600)
	_, err := RotateOperationalCredentials(context.Background(), RenewalOptions{
		FactoryDir:         f.factoryDir,
		DeviceCertsDir:     f.deviceDir,
		JournalPath:        journalPath,
		LifecycleLockPath:  f.lockPath,
		RebootRequiredPath: rebootMarker,
		Now:                func() time.Time { return f.now },
		ReenrollFn: func(_ context.Context, estOpts ESTClientOptions) (*ESTEnrollmentResult, error) {
			if estOpts.BeforeActivate != nil {
				if err := estOpts.BeforeActivate(f.serial, "002"); err != nil {
					return nil, err
				}
			}
			return &ESTEnrollmentResult{Mode: "reenroll", Serial: f.serial}, nil
		},
		ProbeUCentral:       func(context.Context, string) error { return nil },
		ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
	})
	if err == nil || !strings.Contains(err.Error(), "reset/reboot marker") {
		t.Fatalf("expected abort when reboot-required marker present, got %v", err)
	}
	_ = os.Remove(rebootMarker)

	// 2. Concurrent generation change before activation aborts BeforeActivate.
	var gen2 string
	_, err = RotateOperationalCredentials(context.Background(), RenewalOptions{
		FactoryDir:         f.factoryDir,
		DeviceCertsDir:     f.deviceDir,
		JournalPath:        journalPath,
		LifecycleLockPath:  f.lockPath,
		RebootRequiredPath: rebootMarker,
		Now:                func() time.Time { return f.now },
		ReenrollFn: func(_ context.Context, estOpts ESTClientOptions) (*ESTEnrollmentResult, error) {
			gen2 = installGenCert(t, f, f.now.Add(-time.Hour), f.now.Add(365*24*time.Hour))
			if estOpts.BeforeActivate != nil {
				if err := estOpts.BeforeActivate(f.serial, "003"); err != nil {
					return nil, err
				}
			}
			return &ESTEnrollmentResult{Mode: "reenroll", Serial: f.serial}, nil
		},
		ProbeUCentral:       func(context.Context, string) error { return nil },
		ProbeGuestReadiness: func(context.Context, string, string) error { return nil },
	})
	if err == nil || !strings.Contains(err.Error(), "active generation changed") {
		t.Fatalf("expected abort when active generation changed concurrently, got %v", err)
	}

	// 3. Rollback must refuse to overwrite a newer generation.
	opts := RenewalOptions{
		FactoryDir:         f.factoryDir,
		DeviceCertsDir:     f.deviceDir,
		JournalPath:        journalPath,
		LifecycleLockPath:  f.lockPath,
		RebootRequiredPath: rebootMarker,
		Now:                func() time.Time { return f.now },
	}
	j := RotationJournal{State: JournalStateFilesInstalled, Generation: gen1, PreviousGeneration: "000"}
	rbErr := rollbackAndPersist(opts, &j, "000", "probe 1", errors.New("revoked"))
	if rbErr == nil || !strings.Contains(rbErr.Error(), "refusing rollback") || currentGenerationName(f.deviceDir) != gen2 {
		t.Fatalf("expected rollback refused leaving newer generation %s intact, got cur=%s err=%v", gen2, currentGenerationName(f.deviceDir), rbErr)
	}
}

func TestRecoverPendingRotationAcceptsNumericJournalFromStartupNode(t *testing.T) {
	journalPath := filepath.Join(t.TempDir(), "credential-generation.json")
	deviceDir := t.TempDir()
	numeric := `{"generation":1,"previous_generation":0,"state":"COMMITTED","participants":[],"updated_at":"2026-12-24T06:47:01Z"}`
	if err := os.WriteFile(journalPath, []byte(numeric), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	rec, err := RecoverPendingRotation(journalPath, deviceDir, time.Now().UTC())
	if err != nil {
		t.Fatalf("expected numeric COMMITTED journal accepted, got %v", err)
	}
	if rec.State != JournalStateCommitted || rec.Generation != "001" || rec.PreviousGeneration != "" {
		t.Fatalf("unexpected parsed journal: %+v", rec)
	}
}
