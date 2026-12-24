package pki2

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// RotationJournalState represents the transactional state in /etc/olg/credential-generation.json.
type RotationJournalState string

const (
	JournalStatePrepared          RotationJournalState = "PREPARED"
	JournalStateFilesInstalled    RotationJournalState = "FILES_INSTALLED"
	JournalStateCommitted         RotationJournalState = "COMMITTED"
	JournalStateRollbackCompleted RotationJournalState = "ROLLBACK_COMPLETED"
)

const (
	DefaultJournalPath       = "/etc/olg/credential-generation.json"
	DefaultProdRenewWindow   = 30 * 24 * time.Hour
	DefaultDemoQARenewWindow = 3 * 24 * time.Hour
)

// RotationJournal captures the transactional 4-phase certificate rotation state (REQ-OLG-REN-07.2).
type RotationJournal struct {
	State              RotationJournalState `json:"state"`
	Generation         string               `json:"generation"`
	PreviousGeneration string               `json:"previous_generation,omitempty"`
	Participants       []string             `json:"participants"`
	Serial             string               `json:"serial,omitempty"`
	LastError          string               `json:"last_error,omitempty"`
	UpdatedAt          string               `json:"updated_at"`
}

// ExpiryCheckResult summarizes operational certificate expiry status.
type ExpiryCheckResult struct {
	NeedsRenewal bool          `json:"needs_renewal"`
	Remaining    time.Duration `json:"remaining"`
	Threshold    time.Duration `json:"threshold"`
	NotAfter     string        `json:"not_after"`
	Serial       string        `json:"serial"`
}

// ErrTransientProbeOutage indicates Probe 1 failed due to transient WAN/controller unreachability
// rather than an operational mTLS handshake rejection; validly installed credentials must NOT be rolled back.
var ErrTransientProbeOutage = errors.New("transient controller/WAN outage during activation probe")

// RenewalOptions configures Phase 7 expiry checking, 4-phase rotation, and crash recovery.
type RenewalOptions struct {
	ESTURL             string
	HostConfigPath     string
	FactoryDir         string
	DeviceCertsDir     string
	OperationalCAPath  string
	JournalPath        string
	HostEnvironment    Environment
	SkipEgressCheck    bool
	ExtraRootCAs       *x509.CertPool
	Now                func() time.Time
	Sleep              func(context.Context, time.Duration) error
	ReenrollFn         func(ctx context.Context, opts ESTClientOptions) (*ESTEnrollmentResult, error)
	ProbeUCentral      func(ctx context.Context, generation string) error
	ProbeGuestReadiness func(ctx context.Context, generation, certPath string) error
}

func (o RenewalOptions) withDefaults() RenewalOptions {
	if strings.TrimSpace(o.DeviceCertsDir) == "" {
		o.DeviceCertsDir = DefaultDeviceCertsDir
	}
	if strings.TrimSpace(o.FactoryDir) == "" {
		o.FactoryDir = DefaultFactoryDir
	}
	if strings.TrimSpace(o.JournalPath) == "" {
		o.JournalPath = DefaultJournalPath
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.ReenrollFn == nil {
		o.ReenrollFn = ReenrollOperational
	}
	return o
}

// CheckOperationalExpiry evaluates whether /etc/olg/device-certs/operational.pem is within
// the renewal window (30 days or 20% remaining validity in production; 3 days in QA/demo).
func CheckOperationalExpiry(deviceCertsDir string, env Environment, now time.Time) (*ExpiryCheckResult, error) {
	if strings.TrimSpace(deviceCertsDir) == "" {
		deviceCertsDir = DefaultDeviceCertsDir
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	opPEMPath := filepath.Join(deviceCertsDir, "operational.pem")
	leaf, _, err := LoadCertificateFile(opPEMPath)
	if err != nil {
		return nil, fmt.Errorf("load operational.pem: %w", err)
	}
	totalValidity := leaf.NotAfter.Sub(leaf.NotBefore)
	threshold := DefaultProdRenewWindow
	if env == EnvQA || env == EnvDevelopment {
		threshold = DefaultDemoQARenewWindow
	} else if pct20 := totalValidity / 5; pct20 > threshold {
		threshold = pct20
	}
	remaining := leaf.NotAfter.Sub(now)
	return &ExpiryCheckResult{
		NeedsRenewal: remaining <= threshold,
		Remaining:    remaining,
		Threshold:    threshold,
		NotAfter:     leaf.NotAfter.UTC().Format(time.RFC3339),
		Serial:       leaf.Subject.CommonName,
	}, nil
}

// RotateOperationalCredentials executes the 4-phase transactional rotation with dual-consumer probes
// and automatic rollback on handshake/guest failure (preserving FILES_INSTALLED on transient WAN outage).
func RotateOperationalCredentials(ctx context.Context, opts RenewalOptions) (*RotationJournal, error) {
	opts = opts.withDefaults()
	now := opts.Now().UTC()

	prevGen := currentGenerationName(opts.DeviceCertsDir)

	// Phase 1: Re-enroll & validate candidate credentials before modifying active state or journal.
	estOpts := ESTClientOptions{
		ESTURL:            opts.ESTURL,
		HostConfigPath:    opts.HostConfigPath,
		FactoryDir:        opts.FactoryDir,
		DeviceCertsDir:    opts.DeviceCertsDir,
		OperationalCAPath: opts.OperationalCAPath,
		HostEnvironment:   opts.HostEnvironment,
		SkipEgressCheck:   opts.SkipEgressCheck,
		ExtraRootCAs:      opts.ExtraRootCAs,
		Now:               opts.Now,
		Sleep:             opts.Sleep,
	}

	// Phase 2: Stage new generation and durably persist PREPARED in the transaction journal
	// strictly BEFORE switching the active `current` symlink.
	var preparedSaved bool
	var journal RotationJournal
	estOpts.BeforeActivate = func(serial, candidateGen string) error {
		journal = RotationJournal{
			State:              JournalStatePrepared,
			Generation:         candidateGen,
			PreviousGeneration: prevGen,
			Participants:       []string{"operational.pem", "operational.ca", "key.pem"},
			Serial:             serial,
			UpdatedAt:          opts.Now().UTC().Format(time.RFC3339),
		}
		if err := saveRotationJournal(opts.JournalPath, journal); err != nil {
			return err
		}
		preparedSaved = true
		return nil
	}

	res, err := opts.ReenrollFn(ctx, estOpts)
	if err != nil {
		return nil, fmt.Errorf("phase 1/3 reenroll: %w", err)
	}
	newGen := currentGenerationName(opts.DeviceCertsDir)
	if !preparedSaved {
		journal = RotationJournal{
			State:              JournalStatePrepared,
			Generation:         newGen,
			PreviousGeneration: prevGen,
			Participants:       []string{"operational.pem", "operational.ca", "key.pem"},
			Serial:             res.Serial,
			UpdatedAt:          now.Format(time.RFC3339),
		}
		if err := saveRotationJournal(opts.JournalPath, journal); err != nil {
			return nil, err
		}
	}

	// Phase 3: Files installed (current symlink switched atomically by ReenrollOperational).
	journal.State = JournalStateFilesInstalled
	journal.UpdatedAt = opts.Now().UTC().Format(time.RFC3339)
	if err := saveRotationJournal(opts.JournalPath, journal); err != nil {
		return &journal, err
	}

	// Phase 4: Dual-consumer probes (Probe 1: uCentral activation, Probe 2: VyOS guest readiness).
	// Missing mandatory probe callbacks must never be treated as successful validation (do not COMMIT).
	var missingProbes []string
	if opts.ProbeUCentral == nil {
		missingProbes = append(missingProbes, "ProbeUCentral")
	}
	if opts.ProbeGuestReadiness == nil {
		missingProbes = append(missingProbes, "ProbeGuestReadiness")
	}
	if len(missingProbes) > 0 {
		mErr := fmt.Errorf("missing mandatory consumer probes (%s); keeping %s instead of committing", strings.Join(missingProbes, ", "), JournalStateFilesInstalled)
		journal.LastError = mErr.Error()
		journal.UpdatedAt = opts.Now().UTC().Format(time.RFC3339)
		fmt.Fprintf(os.Stderr, "pki2 renewal: %v\n", mErr)
		var jErr error
		if err := saveRotationJournal(opts.JournalPath, journal); err != nil {
			jErr = fmt.Errorf("persist rotation journal %q: %w", opts.JournalPath, err)
			fmt.Fprintf(os.Stderr, "pki2 renewal: ERROR %v\n", jErr)
		}
		return &journal, errors.Join(mErr, jErr)
	}

	if pErr := opts.ProbeUCentral(ctx, newGen); pErr != nil {
		if errors.Is(pErr, ErrTransientProbeOutage) {
			// Transient outage invariant: keep FILES_INSTALLED and do NOT roll back valid certs.
			journal.LastError = pErr.Error()
			journal.UpdatedAt = opts.Now().UTC().Format(time.RFC3339)
			if jErr := saveRotationJournal(opts.JournalPath, journal); jErr != nil {
				fmt.Fprintf(os.Stderr, "pki2 renewal: failed to persist transient probe journal %q: %v\n", opts.JournalPath, jErr)
				return &journal, errors.Join(pErr, jErr)
			}
			return &journal, pErr
		}
		// Handshake rejection / revocation: immediate rollback to previous generation.
		return &journal, rollbackAndPersist(opts, &journal, prevGen, "probe 1", pErr)
	}

	certPath := filepath.Join(opts.DeviceCertsDir, "operational.pem")
	if gErr := opts.ProbeGuestReadiness(ctx, newGen, certPath); gErr != nil {
		return &journal, rollbackAndPersist(opts, &journal, prevGen, "probe 2 guest readiness", gErr)
	}

	// Commit transition.
	journal.State = JournalStateCommitted
	journal.LastError = ""
	journal.UpdatedAt = opts.Now().UTC().Format(time.RFC3339)
	if err := saveRotationJournal(opts.JournalPath, journal); err != nil {
		fmt.Fprintf(os.Stderr, "pki2 renewal: failed to persist COMMITTED journal %q: %v\n", opts.JournalPath, err)
		return &journal, err
	}
	return &journal, nil
}

func rollbackAndPersist(opts RenewalOptions, journal *RotationJournal, prevGen, label string, probeErr error) error {
	rbErr := rollbackToGeneration(opts.DeviceCertsDir, prevGen)
	if rbErr != nil {
		// Keep FILES_INSTALLED (recoverable state); never report ROLLBACK_COMPLETED if rollback failed.
		journal.State = JournalStateFilesInstalled
		journal.LastError = fmt.Sprintf("%s rollback failed (%v): %v", label, rbErr, probeErr)
		fmt.Fprintf(os.Stderr, "pki2 renewal: ERROR %s rollback to %q failed: %v (probe error: %v)\n", label, prevGen, rbErr, probeErr)
	} else {
		journal.State = JournalStateRollbackCompleted
		journal.LastError = fmt.Sprintf("%s rollback: %v", label, probeErr)
		fmt.Fprintf(os.Stderr, "pki2 renewal: %s failed (%v); rolled back to %q\n", label, probeErr, prevGen)
	}
	journal.UpdatedAt = opts.Now().UTC().Format(time.RFC3339)
	var jErr error
	if err := saveRotationJournal(opts.JournalPath, *journal); err != nil {
		jErr = fmt.Errorf("persist rotation journal %q: %w", opts.JournalPath, err)
		fmt.Fprintf(os.Stderr, "pki2 renewal: ERROR %v\n", jErr)
	}
	return errors.Join(probeErr, rbErr, jErr)
}

// RecoverPendingRotation implements REQ-OLG-REN-07.3 cold-boot crash recovery:
// if a previous rotation was interrupted in PREPARED or FILES_INSTALLED, roll back to previous_generation.
func RecoverPendingRotation(journalPath, deviceCertsDir string, now time.Time) (*RotationJournal, error) {
	if strings.TrimSpace(journalPath) == "" {
		journalPath = DefaultJournalPath
	}
	if strings.TrimSpace(deviceCertsDir) == "" {
		deviceCertsDir = DefaultDeviceCertsDir
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	raw, err := os.ReadFile(journalPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var journal RotationJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		return nil, fmt.Errorf("parse rotation journal %q: %w", journalPath, err)
	}
	if journal.State == JournalStatePrepared || journal.State == JournalStateFilesInstalled {
		if journal.PreviousGeneration != "" {
			if rbErr := rollbackToGeneration(deviceCertsDir, journal.PreviousGeneration); rbErr != nil {
				return &journal, rbErr
			}
		}
		journal.State = JournalStateRollbackCompleted
		journal.LastError = "recovered interrupted rotation on startup"
		journal.UpdatedAt = now.UTC().Format(time.RFC3339)
		if err := saveRotationJournal(journalPath, journal); err != nil {
			return &journal, err
		}
	}
	return &journal, nil
}

func currentGenerationName(deviceCertsDir string) string {
	target, err := os.Readlink(filepath.Join(deviceCertsDir, "current"))
	if err != nil {
		return ""
	}
	return filepath.Base(target)
}

func rollbackToGeneration(deviceCertsDir, prevGen string) error {
	if strings.TrimSpace(prevGen) == "" {
		return errors.New("no previous generation recorded for rollback")
	}
	genDir := filepath.Join(deviceCertsDir, "generations", prevGen)
	if _, err := os.Stat(genDir); err != nil {
		return fmt.Errorf("previous generation %q missing: %w", genDir, err)
	}
	currentLink := filepath.Join(deviceCertsDir, "current")
	tmpCurrent := currentLink + ".rollback.tmp"
	_ = os.Remove(tmpCurrent)
	if err := os.Symlink(filepath.Join("generations", prevGen), tmpCurrent); err != nil {
		return err
	}
	if err := os.Rename(tmpCurrent, currentLink); err != nil {
		_ = os.Remove(tmpCurrent)
		return err
	}
	return nil
}

func saveRotationJournal(path string, j RotationJournal) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicFile(path, append(raw, '\n'), 0o644)
}
