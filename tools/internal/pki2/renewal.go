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

// UnmarshalJSON accepts both string generation names ("001") and numeric generation IDs
// written by startup_node.sh (1, 0 -> "" for "no previous generation").
func (j *RotationJournal) UnmarshalJSON(data []byte) error {
	var raw struct {
		State              RotationJournalState `json:"state"`
		Generation         json.RawMessage      `json:"generation"`
		PreviousGeneration json.RawMessage      `json:"previous_generation"`
		Participants       []string             `json:"participants"`
		Serial             string               `json:"serial"`
		LastError          string               `json:"last_error"`
		UpdatedAt          string               `json:"updated_at"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	gen, err := parseFlexGeneration(raw.Generation)
	if err != nil {
		return fmt.Errorf("invalid generation: %w", err)
	}
	prevGen, err := parseFlexGeneration(raw.PreviousGeneration)
	if err != nil {
		return fmt.Errorf("invalid previous_generation: %w", err)
	}
	j.State = raw.State
	j.Generation = gen
	j.PreviousGeneration = prevGen
	j.Participants = raw.Participants
	j.Serial = raw.Serial
	j.LastError = raw.LastError
	j.UpdatedAt = raw.UpdatedAt
	return nil
}

func parseFlexGeneration(raw json.RawMessage) (string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s, nil
	}
	var n int
	if err := json.Unmarshal(raw, &n); err == nil {
		if n <= 0 {
			return "", nil
		}
		return fmt.Sprintf("%03d", n), nil
	}
	return "", fmt.Errorf("expected string or integer, got %s", trimmed)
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
	LifecycleLockPath  string
	RebootRequiredPath string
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
	if strings.TrimSpace(o.LifecycleLockPath) == "" {
		o.LifecycleLockPath = DefaultLifecycleLockPath
	}
	if strings.TrimSpace(o.RebootRequiredPath) == "" {
		o.RebootRequiredPath = DefaultRebootRequiredPath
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

	// Fail closed BEFORE invoking ReenrollFn, staging, or switching `current` if mandatory probes are absent.
	var missingProbes []string
	if opts.ProbeUCentral == nil {
		missingProbes = append(missingProbes, "ProbeUCentral")
	}
	if opts.ProbeGuestReadiness == nil {
		missingProbes = append(missingProbes, "ProbeGuestReadiness")
	}
	if len(missingProbes) > 0 {
		mErr := fmt.Errorf("missing mandatory consumer probes (%s); refusing to start rotation before activation", strings.Join(missingProbes, ", "))
		fmt.Fprintf(os.Stderr, "pki2 renewal: %v\n", mErr)
		return nil, mErr
	}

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

	// Phase 2: Stage new generation outside the lock, then acquire the shared lifecycle lock
	// to re-verify no reset is in progress and `current` still matches `prevGen` before persisting
	// PREPARED and switching the active `current` symlink.
	var preparedSaved bool
	var journal RotationJournal
	estOpts.BeforeActivate = func(serial, candidateGen string) error {
		return withAuthLock(opts.LifecycleLockPath, 10*time.Second, func() error {
			if strings.TrimSpace(opts.RebootRequiredPath) != "" {
				if _, statErr := os.Stat(opts.RebootRequiredPath); statErr == nil {
					return fmt.Errorf("rotation aborted: reset/reboot marker %q is present", opts.RebootRequiredPath)
				} else if !os.IsNotExist(statErr) {
					return fmt.Errorf("rotation aborted: stat reboot marker %q: %w", opts.RebootRequiredPath, statErr)
				}
			}
			if cur := currentGenerationName(opts.DeviceCertsDir); cur != prevGen {
				return fmt.Errorf("rotation aborted: active generation changed from %q to %q", prevGen, cur)
			}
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
		})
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
	var rbErr, jErr error
	lockErr := withAuthLock(opts.LifecycleLockPath, 10*time.Second, func() error {
		if cur := currentGenerationName(opts.DeviceCertsDir); journal.Generation != "" && cur != journal.Generation {
			rbErr = fmt.Errorf("refusing rollback of %q: active generation is now %q", journal.Generation, cur)
			fmt.Fprintf(os.Stderr, "pki2 renewal: ERROR %s %v\n", label, rbErr)
			return rbErr
		}
		rbErr = rollbackToGeneration(opts.DeviceCertsDir, prevGen)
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
		if err := saveRotationJournal(opts.JournalPath, *journal); err != nil {
			jErr = fmt.Errorf("persist rotation journal %q: %w", opts.JournalPath, err)
			fmt.Fprintf(os.Stderr, "pki2 renewal: ERROR %v\n", jErr)
		}
		return nil
	})
	return errors.Join(probeErr, lockErr, rbErr, jErr)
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
		if strings.TrimSpace(journal.PreviousGeneration) == "" {
			return &journal, fmt.Errorf("cannot recover interrupted rotation in state %q: previous_generation is empty", journal.State)
		}
		if rbErr := rollbackToGeneration(deviceCertsDir, journal.PreviousGeneration); rbErr != nil {
			return &journal, rbErr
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
	for _, name := range []string{"operational.pem", "operational.ca", "key.pem"} {
		if info, err := os.Stat(filepath.Join(genDir, name)); err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("previous generation %q missing required file %q", genDir, name)
		}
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
	return syncDir(deviceCertsDir)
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
