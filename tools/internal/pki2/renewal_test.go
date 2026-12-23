package pki2

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func installGenCert(t *testing.T, f *lifecycleFixture, notBefore, notAfter time.Time) string {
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
	if _, _, _, err := installOperationalCredentials(f.deviceDir, opCert, []*x509.Certificate{f.intCA.Cert}, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: opKeyDER})); err != nil {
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
