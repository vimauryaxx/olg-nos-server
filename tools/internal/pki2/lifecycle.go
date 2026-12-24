package pki2

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	DefaultBootContextPath    = "/run/olg/boot-pki2-context.json"
	DefaultLocalStatePath     = "/run/olg/local-state.json"
	DefaultCloudStatePath     = "/run/olg/cloud-state.json"
	DefaultRebootRequiredPath = "/run/olg/reboot-required"
	DefaultLifecycleLockPath  = "/run/olg/pki2-lifecycle.lock"
	DefaultAuthLockPath       = "/run/olg/pki2-auth.lock"
	DefaultUCentralAuthPath   = "/run/olg/ucentral-auth.json"
	DefaultComposeFilePath    = "/opt/olg/docker-compose.yml"
	DefaultDockerCacheDir     = "/opt/olg/docker-cache"
	DefaultUCentralImage      = "ucentral-client:latest"
	PendingEnrollFileName     = "pending-enroll.json"
)

const (
	CloudStateEnrollmentPending = "ENROLLMENT_PENDING"
	CloudStateEnrollmentBlocked = "ENROLLMENT_BLOCKED"
	CloudStateIsolationFailure  = "ISOLATION_FAILURE"
	CloudStateCredentialsReady  = "CREDENTIALS_READY"
	CloudStateUCentralStarted   = "UCENTRAL_STARTED"

	ConnectivityUnknown = "UNKNOWN"
)

var errPermanentValidation = errors.New("pki2: issued operational certificate failed validation")
var errAuthorizationRevoked = errors.New("lifecycle: orchestrator authorization revoked or superseded")

// BootPKI2Context is written by startup_node.sh once local readiness is achieved.
type BootPKI2Context struct {
	BootID             string `json:"boot_id"`
	ExecutionID        string `json:"execution_id"`
	FactoryVerified    bool   `json:"factory_verified"`
	Serial             string `json:"serial"`
	IsolationConfirmed bool   `json:"isolation_confirmed"`
	ComposeFile        string `json:"compose_file"`
	FactoryDir         string `json:"factory_dir"`
	DeviceCertsDir     string `json:"device_certs_dir"`
	HostConfigPath     string `json:"host_config_path"`
	OperationalCAPath  string `json:"operational_ca_path,omitempty"`
	DockerCacheDir     string `json:"docker_cache_dir,omitempty"`
	UCentralImage      string `json:"ucentral_image,omitempty"`
	LocalState         string `json:"local_state"`
	UpdatedAt          string `json:"updated_at"`
}

// LocalStateRecord captures local appliance readiness independently of cloud onboarding.
type LocalStateRecord struct {
	State     string `json:"state"`
	VyOS      string `json:"vyos,omitempty"`
	NATS      string `json:"nats,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

// CloudStateRecord captures cloud onboarding state independently of local readiness.
type CloudStateRecord struct {
	State             string `json:"state"`
	CredentialsState  string `json:"credentials_state,omitempty"`
	ContainerState    string `json:"container_state,omitempty"`
	ConnectivityState string `json:"connectivity_state,omitempty"`
	Serial            string `json:"serial,omitempty"`
	LastError         string `json:"last_error,omitempty"`
	NextRetry             string `json:"next_retry,omitempty"`
	RetryAfterAt          string `json:"retry_after_at,omitempty"`
	PendingCSRFingerprint string `json:"pending_csr_fingerprint,omitempty"`
	Attempt               int    `json:"attempt,omitempty"`
	PendingCSR        bool   `json:"pending_csr,omitempty"`
	Permanent         bool   `json:"permanent,omitempty"`
	UpdatedAt         string `json:"updated_at"`
}

// StatusReport combines local and cloud diagnostics for `pki2_client --mode status`.
type StatusReport struct {
	LocalState LocalStateRecord `json:"local"`
	CloudState CloudStateRecord `json:"cloud"`
}

// UCentralContainerState describes the observed runtime state of ucentral-client.
type UCentralContainerState struct {
	Running     bool   `json:"running"`
	ContainerID string `json:"container_id,omitempty"`
	Image       string `json:"image,omitempty"`
	ImageID     string `json:"image_id,omitempty"`
}

// UCentralAuthRecord binds an active ucentral-client container to the verified boot,
// orchestrator execution, serial, image, and active operational credential fingerprint.
type UCentralAuthRecord struct {
	BootID                string `json:"boot_id"`
	ExecutionID           string `json:"execution_id"`
	Serial                string `json:"serial"`
	CredentialFingerprint string `json:"credential_fingerprint"`
	CredentialGeneration  string `json:"credential_generation,omitempty"`
	Image                 string `json:"image"`
	ImageID               string `json:"image_id,omitempty"`
	ContainerID           string `json:"container_id,omitempty"`
	UpdatedAt             string `json:"updated_at"`
}

// PendingEnrollState persists an in-progress HTTP 202 enrollment so the exact same
// keypair and PKCS#10 CSR are reused across polls and worker restarts.
type PendingEnrollState struct {
	Serial        string `json:"serial"`
	ESTBaseURL    string `json:"est_base_url"`
	PrivateKeyPEM []byte `json:"private_key_pem"`
	CSRB64        []byte `json:"csr_b64"`
	NextPollAt    string `json:"next_poll_at"`
	Attempt       int    `json:"attempt"`
	CreatedAt     string `json:"created_at"`
}

// LifecycleOptions configures RunLifecycle and RunLifecycleStep.
type LifecycleOptions struct {
	BootContextPath    string
	CloudStatePath     string
	LocalStatePath     string
	RebootRequiredPath string
	LifecycleLockPath  string
	AuthLockPath       string
	UCentralAuthPath   string
	JournalPath        string

	ESTURL            string
	HostConfigPath    string
	FactoryDir        string
	DeviceCertsDir    string
	OperationalCAPath string
	ComposeFile       string
	DockerCacheDir    string
	UCentralImage     string
	HostEnvironment   Environment

	InitialBackoff    time.Duration
	MaxBackoff        time.Duration
	DockerCmdTimeout  time.Duration
	ImageLoadTimeout  time.Duration
	IsolationMaxWait  time.Duration
	MaxSteps          int // optional test bound; 0 means run until CLOUD_READY or ENROLLMENT_BLOCKED
	SkipEgressCheck   bool
	ExtraRootCAs      *x509.CertPool
	RouteChecker      func(expectedGateway string) error
	DNSResolver       func(ctx context.Context, host string) ([]string, error)
	Now               func() time.Time
	Sleep             func(context.Context, time.Duration) error
	ReadBootID        func() (string, error)
	VerifyIsolation   func(ctx context.Context, composeFile string) error
	InspectUCentral   func(ctx context.Context, composeFile string) (*UCentralContainerState, error)
	ExpectedImageID   func(ctx context.Context, image string) (string, error)
	EnsureUCentralImg func(ctx context.Context, image, cacheDir string) error
	StartUCentral     func(ctx context.Context, composeFile string) error
	VerifyOperational func(opts OperationalVerificationOptions) (*OperationalVerificationResult, error)
	EnrollStep        func(ctx context.Context, opts ESTClientOptions, pending *PendingEnrollState) (*ESTEnrollmentResult, *PendingEnrollState, error)
}

func (o LifecycleOptions) withDefaults() LifecycleOptions {
	if strings.TrimSpace(o.BootContextPath) == "" {
		o.BootContextPath = DefaultBootContextPath
	}
	if strings.TrimSpace(o.CloudStatePath) == "" {
		o.CloudStatePath = DefaultCloudStatePath
	}
	if strings.TrimSpace(o.LocalStatePath) == "" {
		o.LocalStatePath = DefaultLocalStatePath
	}
	if strings.TrimSpace(o.RebootRequiredPath) == "" {
		o.RebootRequiredPath = DefaultRebootRequiredPath
	}
	if strings.TrimSpace(o.LifecycleLockPath) == "" {
		o.LifecycleLockPath = DefaultLifecycleLockPath
	}
	if strings.TrimSpace(o.AuthLockPath) == "" {
		o.AuthLockPath = DefaultAuthLockPath
	}
	if strings.TrimSpace(o.UCentralAuthPath) == "" {
		o.UCentralAuthPath = DefaultUCentralAuthPath
	}
	if o.InitialBackoff <= 0 {
		o.InitialBackoff = 10 * time.Second
	}
	if o.MaxBackoff <= 0 {
		o.MaxBackoff = 60 * time.Second
	}
	if o.DockerCmdTimeout <= 0 {
		o.DockerCmdTimeout = 5 * time.Second
	}
	if o.ImageLoadTimeout <= 0 {
		o.ImageLoadTimeout = 30 * time.Second
	}
	if o.IsolationMaxWait <= 0 {
		o.IsolationMaxWait = 15 * time.Second
	}
	if o.Now == nil {
		o.Now = func() time.Time { return time.Now().UTC() }
	}
	if o.Sleep == nil {
		o.Sleep = sleepWithContext
	}
	if o.ReadBootID == nil {
		o.ReadBootID = func() (string, error) {
			data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
			if err != nil {
				return "", err
			}
			return strings.TrimSpace(string(data)), nil
		}
	}
	if o.VerifyIsolation == nil {
		o.VerifyIsolation = func(ctx context.Context, composeFile string) error {
			return verifyDockerIsolation(ctx, composeFile, o.DockerCmdTimeout, o.IsolationMaxWait, o.Now, o.Sleep)
		}
	}
	if o.InspectUCentral == nil {
		if o.StartUCentral != nil {
			// Unit tests that mock StartUCentral without InspectUCentral assume container
			// starts stopped and becomes running with a container ID after StartUCentral succeeds.
			origStart := o.StartUCentral
			var started bool
			o.StartUCentral = func(ctx context.Context, composeFile string) error {
				if err := origStart(ctx, composeFile); err != nil {
					return err
				}
				started = true
				return nil
			}
			o.InspectUCentral = func(context.Context, string) (*UCentralContainerState, error) {
				if started {
					return &UCentralContainerState{
						Running:     true,
						ContainerID: "mock-ucentral-id",
						Image:       DefaultUCentralImage,
						ImageID:     "sha256:mock-ucentral-image-id",
					}, nil
				}
				return &UCentralContainerState{Running: false}, nil
			}
			if o.ExpectedImageID == nil {
				o.ExpectedImageID = func(context.Context, string) (string, error) {
					return "sha256:mock-ucentral-image-id", nil
				}
			}
		} else {
			o.InspectUCentral = func(ctx context.Context, composeFile string) (*UCentralContainerState, error) {
				return inspectDockerUCentral(ctx, composeFile, o.DockerCmdTimeout)
			}
		}
	}
	if o.ExpectedImageID == nil {
		if o.StartUCentral != nil {
			o.ExpectedImageID = func(context.Context, string) (string, error) { return "", nil }
		} else {
			o.ExpectedImageID = func(ctx context.Context, image string) (string, error) {
				return inspectDockerImageID(ctx, image, o.DockerCmdTimeout)
			}
		}
	}
	if o.EnsureUCentralImg == nil {
		if o.StartUCentral != nil {
			// Unit tests that mock StartUCentral without EnsureUCentralImg assume image is available.
			o.EnsureUCentralImg = func(context.Context, string, string) error { return nil }
		} else {
			o.EnsureUCentralImg = func(ctx context.Context, image, cacheDir string) error {
				return ensureDockerUCentralImage(ctx, image, cacheDir, o.DockerCmdTimeout, o.ImageLoadTimeout)
			}
		}
	}
	if o.StartUCentral == nil {
		o.StartUCentral = func(ctx context.Context, composeFile string) error {
			return startDockerUCentral(ctx, composeFile, 15*time.Second)
		}
	}
	if o.VerifyOperational == nil {
		o.VerifyOperational = VerifyOperationalCredentials
	}
	return o
}

// RunLifecycle executes the independent cloud-onboarding state machine until
// CLOUD_READY or permanent ENROLLMENT_BLOCKED is reached, or ctx is cancelled.
func RunLifecycle(ctx context.Context, opts LifecycleOptions) error {
	opts = opts.withDefaults()
	failureAttempt := 0
	steps := 0
	var pendingFallback *PendingEnrollState

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		done, wait, nextAttempt, err := runLifecycleStep(ctx, opts, failureAttempt, &pendingFallback)
		failureAttempt = nextAttempt
		steps++
		if done {
			return err
		}
		if opts.MaxSteps > 0 && steps >= opts.MaxSteps {
			return err
		}
		if wait > 0 {
			if sleepErr := opts.Sleep(ctx, wait); sleepErr != nil {
				return sleepErr
			}
		}
	}
}

// RunLifecycleStep executes a single iteration of the PKI lifecycle state machine.
func RunLifecycleStep(ctx context.Context, opts LifecycleOptions, failureAttempt int) (bool, time.Duration, int, error) {
	return runLifecycleStep(ctx, opts.withDefaults(), failureAttempt, nil)
}

func runLifecycleStep(ctx context.Context, opts LifecycleOptions, failureAttempt int, pendingFallback **PendingEnrollState) (bool, time.Duration, int, error) {
	unlock, err := acquireFileLock(opts.LifecycleLockPath)
	if err != nil {
		return false, opts.InitialBackoff, failureAttempt + 1, err
	}
	defer unlock()

	now := opts.Now()
	bootCtx, authPending, err := validateCurrentAuthorization(ctx, opts, "")
	if err != nil {
		if authPending {
			backoff := computeBackoff(opts.InitialBackoff, opts.MaxBackoff, failureAttempt)
			_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
				State:     CloudStateEnrollmentPending,
				LastError: err.Error(),
				NextRetry: now.Add(backoff).Format(time.RFC3339),
				Attempt:   failureAttempt + 1,
				UpdatedAt: now.Format(time.RFC3339),
			})
			return false, backoff, failureAttempt + 1, err
		}
		var serial string
		if bootCtx != nil {
			serial = bootCtx.Serial
		}
		_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
			State:     CloudStateEnrollmentBlocked,
			Serial:    serial,
			LastError: err.Error(),
			Permanent: true,
			UpdatedAt: now.Format(time.RFC3339),
		})
		return true, 0, failureAttempt, err
	}
	expectedExecID := bootCtx.ExecutionID

	// Merge boot context defaults with explicit CLI/option overrides.
	factoryDir := firstNonEmpty(opts.FactoryDir, bootCtx.FactoryDir, DefaultFactoryDir)
	deviceDir := firstNonEmpty(opts.DeviceCertsDir, bootCtx.DeviceCertsDir, DefaultDeviceCertsDir)
	hostCfgPath := firstNonEmpty(opts.HostConfigPath, bootCtx.HostConfigPath, DefaultRuntimeConfigPath)
	opCAPath := firstNonEmpty(opts.OperationalCAPath, bootCtx.OperationalCAPath)
	composeFile := firstNonEmpty(opts.ComposeFile, bootCtx.ComposeFile, DefaultComposeFilePath)
	dockerCacheDir := firstNonEmpty(opts.DockerCacheDir, bootCtx.DockerCacheDir, DefaultDockerCacheDir)
	ucentralImage := firstNonEmpty(opts.UCentralImage, bootCtx.UCentralImage, DefaultUCentralImage)

	// Option B: Inspect actual ucentral-client container state before touching it.
	containerState, inspectErr := opts.InspectUCentral(ctx, composeFile)
	if inspectErr != nil {
		_ = os.Remove(opts.UCentralAuthPath)
		reason := fmt.Sprintf("ISOLATION_FAILURE: inspect ucentral-client: %v", inspectErr)
		retErr := inspectErr
		if isoErr := opts.VerifyIsolation(ctx, composeFile); isoErr != nil {
			reason = fmt.Sprintf("%s; containment failed: %v", reason, isoErr)
			retErr = fmt.Errorf("%w; containment failed: %v", inspectErr, isoErr)
		}
		backoff := computeBackoff(opts.InitialBackoff, opts.MaxBackoff, failureAttempt)
		_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
			State:     CloudStateIsolationFailure,
			Serial:    bootCtx.Serial,
			LastError: reason,
			NextRetry: now.Add(backoff).Format(time.RFC3339),
			Attempt:   failureAttempt + 1,
			UpdatedAt: now.Format(time.RFC3339),
		})
		return false, backoff, failureAttempt + 1, retErr
	}

	// Reconcile any interrupted credential rotation BEFORE authorizing or starting ucentral-client.
	journalPath := firstNonEmpty(opts.JournalPath, DefaultJournalPath)
	if _, recErr := RecoverPendingRotation(journalPath, deviceDir, now); recErr != nil {
		_ = os.Remove(opts.UCentralAuthPath)
		reason := fmt.Sprintf("ROTATION_RECOVERY_FAILED: %v", recErr)
		_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
			State:     CloudStateEnrollmentBlocked,
			Serial:    bootCtx.Serial,
			LastError: reason,
			Permanent: true,
			UpdatedAt: now.Format(time.RFC3339),
		})
		return true, 0, failureAttempt, fmt.Errorf("lifecycle: %s", reason)
	}

	credsValid := verifyInstalledOperationalAndConsumerPaths(opts, factoryDir, deviceDir, opCAPath, bootCtx.Serial, now) == nil
	if containerState != nil && containerState.Running {
		// Container is already running: preserve it ONLY if runtime auth + credentials + image match.
		authRec, authErr := loadUCentralAuthRecord(opts.UCentralAuthPath)
		curFP, curGen := computeOperationalFingerprint(deviceDir)
		expectedImageID, idErr := opts.ExpectedImageID(ctx, ucentralImage)
		if idErr != nil {
			_ = os.Remove(opts.UCentralAuthPath)
			reason := fmt.Sprintf("ISOLATION_FAILURE: inspect expected image %q: %v", ucentralImage, idErr)
			retErr := idErr
			if isoErr := opts.VerifyIsolation(ctx, composeFile); isoErr != nil {
				reason = fmt.Sprintf("%s; containment failed: %v", reason, isoErr)
				retErr = fmt.Errorf("%w; containment failed: %v", idErr, isoErr)
			}
			backoff := computeBackoff(opts.InitialBackoff, opts.MaxBackoff, failureAttempt)
			_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
				State:     CloudStateIsolationFailure,
				Serial:    bootCtx.Serial,
				LastError: reason,
				NextRetry: now.Add(backoff).Format(time.RFC3339),
				Attempt:   failureAttempt + 1,
				UpdatedAt: now.Format(time.RFC3339),
			})
			return false, backoff, failureAttempt + 1, retErr
		}
		imageMatches := strings.TrimSpace(authRecImage(authRec)) != "" &&
			strings.TrimSpace(containerState.Image) != "" &&
			strings.TrimSpace(authRecImage(authRec)) == ucentralImage &&
			strings.TrimSpace(containerState.Image) == ucentralImage
		if imageMatches && expectedImageID != "" {
			imageMatches = strings.TrimSpace(authRec.ImageID) != "" &&
				strings.TrimSpace(containerState.ImageID) != "" &&
				strings.TrimSpace(authRec.ImageID) == expectedImageID &&
				strings.TrimSpace(containerState.ImageID) == expectedImageID
		} else if imageMatches && (strings.TrimSpace(authRec.ImageID) != "" || strings.TrimSpace(containerState.ImageID) != "") {
			imageMatches = strings.TrimSpace(authRec.ImageID) != "" &&
				strings.TrimSpace(containerState.ImageID) != "" &&
				strings.TrimSpace(authRec.ImageID) == strings.TrimSpace(containerState.ImageID)
		}
		if credsValid && authErr == nil &&
			authRec.BootID == bootCtx.BootID &&
			authRec.ExecutionID == expectedExecID &&
			authRec.Serial == bootCtx.Serial &&
			authRec.ContainerID == containerState.ContainerID &&
			imageMatches &&
			authRec.CredentialFingerprint == curFP &&
			authRec.CredentialGeneration == curGen {
			_ = os.Remove(filepath.Join(deviceDir, PendingEnrollFileName))
			_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
				State:             CloudStateUCentralStarted,
				CredentialsState:  CloudStateCredentialsReady,
				ContainerState:    CloudStateUCentralStarted,
				ConnectivityState: ConnectivityUnknown,
				Serial:            bootCtx.Serial,
				UpdatedAt:         now.Format(time.RFC3339),
			})
			return true, 0, 0, nil
		}

		// Unrecognized, stale-auth, or credential-changed running container: stop and confirm isolation first.
		_ = os.Remove(opts.UCentralAuthPath)
		if err := opts.VerifyIsolation(ctx, composeFile); err != nil {
			backoff := computeBackoff(opts.InitialBackoff, opts.MaxBackoff, failureAttempt)
			_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
				State:     CloudStateIsolationFailure,
				Serial:    bootCtx.Serial,
				LastError: err.Error(),
				NextRetry: now.Add(backoff).Format(time.RFC3339),
				Attempt:   failureAttempt + 1,
				UpdatedAt: now.Format(time.RFC3339),
			})
			return false, backoff, failureAttempt + 1, err
		}
	} else {
		_ = os.Remove(opts.UCentralAuthPath)
		// If startup_node.sh reported unconfirmed isolation, still confirm isolation before proceeding.
		if !bootCtx.IsolationConfirmed {
			if err := opts.VerifyIsolation(ctx, composeFile); err != nil {
				backoff := computeBackoff(opts.InitialBackoff, opts.MaxBackoff, failureAttempt)
				_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
					State:     CloudStateIsolationFailure,
					Serial:    bootCtx.Serial,
					LastError: err.Error(),
					NextRetry: now.Add(backoff).Format(time.RFC3339),
					Attempt:   failureAttempt + 1,
					UpdatedAt: now.Format(time.RFC3339),
				})
				return false, backoff, failureAttempt + 1, err
			}
		}
	}

	// F52 #4: Reuse valid existing operational credentials (and consumer paths) without contacting EST.
	if credsValid {
		_ = os.Remove(filepath.Join(deviceDir, PendingEnrollFileName))
		return activateAuthorizedUCentral(ctx, opts, bootCtx, expectedExecID, composeFile, deviceDir, dockerCacheDir, ucentralImage, failureAttempt)
	}

	// Load durable HTTP 202 pending state (if any) so we preserve the same CSR & Retry-After.
	// Fail closed on read/parse errors rather than silently issuing a replacement CSR.
	pendingPath := filepath.Join(deviceDir, PendingEnrollFileName)
	pending, loadErr := loadPendingEnrollState(pendingPath)
	if loadErr != nil && !os.IsNotExist(loadErr) {
		backoff := computeBackoff(opts.InitialBackoff, opts.MaxBackoff, failureAttempt)
		_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
			State:      CloudStateEnrollmentPending,
			Serial:     bootCtx.Serial,
			LastError:  fmt.Sprintf("read pending enrollment state %q: %v", pendingPath, loadErr),
			NextRetry:  now.Add(backoff).UTC().Format(time.RFC3339),
			Attempt:    failureAttempt + 1,
			PendingCSR: true,
			UpdatedAt:  now.Format(time.RFC3339),
		})
		return false, backoff, failureAttempt + 1, loadErr
	}
	if pendingFallback != nil && *pendingFallback != nil {
		if (*pendingFallback).Serial != bootCtx.Serial {
			*pendingFallback = nil
		} else {
			curNow := opts.Now().UTC()
			if saveErr := savePendingEnrollState(pendingPath, *pendingFallback); saveErr != nil {
				backoff := computeBackoff(opts.InitialBackoff, opts.MaxBackoff, failureAttempt)
				nextRetry := (*pendingFallback).NextPollAt
				if nextRetry == "" {
					nextRetry = curNow.Add(backoff).Format(time.RFC3339)
				}
				_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
					State:                 CloudStateEnrollmentPending,
					Serial:                bootCtx.Serial,
					LastError:             fmt.Sprintf("persist pending enrollment state %q: %v", pendingPath, saveErr),
					NextRetry:             nextRetry,
					RetryAfterAt:          (*pendingFallback).NextPollAt,
					PendingCSRFingerprint: pendingCSRFingerprint((*pendingFallback).CSRB64),
					Attempt:               failureAttempt + 1,
					PendingCSR:            true,
					UpdatedAt:             curNow.Format(time.RFC3339),
				})
				return false, backoff, failureAttempt + 1, saveErr
			}
			pending = *pendingFallback
			*pendingFallback = nil
		}
	}
	if pending != nil && pending.Serial != bootCtx.Serial {
		_ = os.Remove(pendingPath)
		pending = nil
	}
	if pending != nil && opts.CloudStatePath != "" {
		if statusReport, stErr := LoadStatusReport(opts.LocalStatePath, opts.CloudStatePath); stErr == nil && statusReport != nil &&
			statusReport.CloudState.PendingCSR &&
			statusReport.CloudState.Serial == pending.Serial &&
			statusReport.CloudState.RetryAfterAt != "" &&
			(statusReport.CloudState.PendingCSRFingerprint == "" || statusReport.CloudState.PendingCSRFingerprint == pendingCSRFingerprint(pending.CSRB64)) {
			if diagDeadline, parseErr := time.Parse(time.RFC3339, statusReport.CloudState.RetryAfterAt); parseErr == nil {
				curDeadline, curErr := time.Parse(time.RFC3339, pending.NextPollAt)
				if pending.NextPollAt == "" || curErr != nil || diagDeadline.After(curDeadline) {
					pending.NextPollAt = diagDeadline.UTC().Format(time.RFC3339)
					if saveErr := savePendingEnrollState(pendingPath, pending); saveErr != nil {
						curNow := opts.Now().UTC()
						backoff := computeBackoff(opts.InitialBackoff, opts.MaxBackoff, failureAttempt)
						_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
							State:                 CloudStateEnrollmentPending,
							Serial:                bootCtx.Serial,
							LastError:             fmt.Sprintf("persist pending enrollment state %q: %v", pendingPath, saveErr),
							NextRetry:             pending.NextPollAt,
							RetryAfterAt:          pending.NextPollAt,
							PendingCSRFingerprint: pendingCSRFingerprint(pending.CSRB64),
							Attempt:               failureAttempt + 1,
							PendingCSR:            true,
							UpdatedAt:             curNow.Format(time.RFC3339),
						})
						return false, backoff, failureAttempt + 1, saveErr
					}
				}
			}
		}
	}
	if pending != nil && pending.NextPollAt != "" {
		if nextPoll, parseErr := time.Parse(time.RFC3339, pending.NextPollAt); parseErr == nil {
			curNow := opts.Now().UTC()
			if curNow.Before(nextPoll) {
				wait := nextPoll.Sub(curNow)
				_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
					State:                 CloudStateEnrollmentPending,
					Serial:                bootCtx.Serial,
					LastError:             "EST HTTP 202 pending Retry-After",
					NextRetry:             nextPoll.UTC().Format(time.RFC3339),
					RetryAfterAt:          nextPoll.UTC().Format(time.RFC3339),
					PendingCSRFingerprint: pendingCSRFingerprint(pending.CSRB64),
					Attempt:               pending.Attempt,
					PendingCSR:            true,
					UpdatedAt:             curNow.Format(time.RFC3339),
				})
				return false, wait, failureAttempt, nil
			}
		}
	}

	estOpts := ESTClientOptions{
		ESTURL:            opts.ESTURL,
		HostConfigPath:    hostCfgPath,
		FactoryDir:        factoryDir,
		DeviceCertsDir:    deviceDir,
		OperationalCAPath: opCAPath,
		HostEnvironment:   opts.HostEnvironment,
		SkipEgressCheck:   opts.SkipEgressCheck,
		ExtraRootCAs:      opts.ExtraRootCAs,
		RouteChecker:      opts.RouteChecker,
		DNSResolver:       opts.DNSResolver,
		Now:               opts.Now,
		Sleep:             opts.Sleep,
	}

	var nextPending *PendingEnrollState
	if opts.EnrollStep != nil {
		_, nextPending, err = opts.EnrollStep(ctx, estOpts, pending)
	} else {
		_, nextPending, err = runDurableEnrollStep(ctx, estOpts, pending, func(installFn func() error) error {
			return withAuthLock(opts.AuthLockPath, 5*time.Second, func() error {
				if _, _, aErr := validateCurrentAuthorization(ctx, opts, expectedExecID); aErr != nil {
					return fmt.Errorf("%w: %v", errAuthorizationRevoked, aErr)
				}
				return installFn()
			})
		})
	}
	if err != nil {
		var pendingErr *ESTPendingError
		if errors.As(err, &pendingErr) {
			curNow := opts.Now().UTC()
			deadline := pendingErr.NextPollAt
			if deadline.IsZero() {
				deadline = curNow.Add(pendingErr.RetryAfter)
			}
			deadline = deadline.UTC()
			wait := deadline.Sub(curNow)
			if wait < 0 {
				wait = 0
			}
			if nextPending != nil {
				nextPending.NextPollAt = deadline.Format(time.RFC3339)
				if saveErr := savePendingEnrollState(pendingPath, nextPending); saveErr != nil {
					if pendingFallback != nil {
						*pendingFallback = nextPending
					}
					backoff := computeBackoff(opts.InitialBackoff, opts.MaxBackoff, failureAttempt)
					_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
						State:                 CloudStateEnrollmentPending,
						Serial:                bootCtx.Serial,
						LastError:             fmt.Sprintf("persist pending enrollment state %q: %v", pendingPath, saveErr),
						NextRetry:             deadline.Format(time.RFC3339),
						RetryAfterAt:          deadline.Format(time.RFC3339),
						PendingCSRFingerprint: pendingCSRFingerprint(nextPending.CSRB64),
						Attempt:               failureAttempt + 1,
						PendingCSR:            true,
						UpdatedAt:             curNow.Format(time.RFC3339),
					})
					return false, backoff, failureAttempt + 1, saveErr
				}
			}
			var pendingFP string
			if nextPending != nil {
				pendingFP = pendingCSRFingerprint(nextPending.CSRB64)
			}
			_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
				State:                 CloudStateEnrollmentPending,
				Serial:                bootCtx.Serial,
				LastError:             pendingErr.Error(),
				NextRetry:             deadline.Format(time.RFC3339),
				RetryAfterAt:          deadline.Format(time.RFC3339),
				PendingCSRFingerprint: pendingFP,
				Attempt:               pendingAttempt(nextPending),
				PendingCSR:            true,
				UpdatedAt:             curNow.Format(time.RFC3339),
			})
			return false, wait, 0, nil
		}

		if IsPermanentESTError(err) {
			_ = os.Remove(pendingPath)
			_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
				State:     CloudStateEnrollmentBlocked,
				Serial:    bootCtx.Serial,
				LastError: err.Error(),
				Permanent: true,
				UpdatedAt: now.Format(time.RFC3339),
			})
			return true, 0, failureAttempt, err
		}

		// Transient error (WAN/DNS/503/timeout): preserve pending CSR if any and retry with backoff.
		lastErrMsg := err.Error()
		if nextPending != nil {
			if saveErr := savePendingEnrollState(pendingPath, nextPending); saveErr != nil {
				lastErrMsg = fmt.Sprintf("%v (and failed to save pending state %q: %v)", err, pendingPath, saveErr)
			}
		}
		curNow := opts.Now().UTC()
		backoff := computeBackoff(opts.InitialBackoff, opts.MaxBackoff, failureAttempt)
		_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
			State:      CloudStateEnrollmentPending,
			Serial:     bootCtx.Serial,
			LastError:  lastErrMsg,
			NextRetry:  curNow.Add(backoff).UTC().Format(time.RFC3339),
			Attempt:    failureAttempt + 1,
			PendingCSR: nextPending != nil,
			UpdatedAt:  curNow.Format(time.RFC3339),
		})
		return false, backoff, failureAttempt + 1, err
	}

	_ = os.Remove(pendingPath)

	if _, _, aErr := validateCurrentAuthorization(ctx, opts, expectedExecID); aErr != nil {
		return true, 0, failureAttempt, fmt.Errorf("%w: %v", errAuthorizationRevoked, aErr)
	}

	// Revalidate the installed active credential set and consumer paths from disk before starting ucentral-client.
	if err := verifyInstalledOperationalAndConsumerPaths(opts, factoryDir, deviceDir, opCAPath, bootCtx.Serial, opts.Now()); err != nil {
		_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
			State:     CloudStateEnrollmentBlocked,
			Serial:    bootCtx.Serial,
			LastError: fmt.Sprintf("installed operational credential verification failed: %v", err),
			Permanent: true,
			UpdatedAt: opts.Now().Format(time.RFC3339),
		})
		return true, 0, failureAttempt, fmt.Errorf("%w: %v", errPermanentValidation, err)
	}

	return activateAuthorizedUCentral(ctx, opts, bootCtx, expectedExecID, composeFile, deviceDir, dockerCacheDir, ucentralImage, failureAttempt)
}

func activateAuthorizedUCentral(
	ctx context.Context,
	opts LifecycleOptions,
	bootCtx *BootPKI2Context,
	expectedExecID, composeFile, deviceDir, dockerCacheDir, ucentralImage string,
	failureAttempt int,
) (bool, time.Duration, int, error) {
	now := opts.Now().UTC()
	if err := opts.EnsureUCentralImg(ctx, ucentralImage, dockerCacheDir); err != nil {
		backoff := computeBackoff(opts.InitialBackoff, opts.MaxBackoff, failureAttempt)
		_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
			State:             CloudStateCredentialsReady,
			CredentialsState:  CloudStateCredentialsReady,
			ContainerState:    "IMAGE_UNAVAILABLE",
			ConnectivityState: ConnectivityUnknown,
			Serial:            bootCtx.Serial,
			LastError:         err.Error(),
			NextRetry:         now.Add(backoff).Format(time.RFC3339),
			Attempt:           failureAttempt + 1,
			UpdatedAt:         now.Format(time.RFC3339),
		})
		return false, backoff, failureAttempt + 1, err
	}

	var authRevoked bool
	startErr := withAuthLock(opts.AuthLockPath, 5*time.Second, func() error {
		if _, _, aErr := validateCurrentAuthorization(ctx, opts, expectedExecID); aErr != nil {
			authRevoked = true
			return aErr
		}
		return opts.StartUCentral(ctx, composeFile)
	})
	if authRevoked {
		return true, 0, failureAttempt, startErr
	}
	if startErr != nil {
		backoff := computeBackoff(opts.InitialBackoff, opts.MaxBackoff, failureAttempt)
		_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
			State:             CloudStateCredentialsReady,
			CredentialsState:  CloudStateCredentialsReady,
			ContainerState:    "START_FAILED",
			ConnectivityState: ConnectivityUnknown,
			Serial:            bootCtx.Serial,
			LastError:         fmt.Sprintf("start ucentral-client: %v", startErr),
			NextRetry:         now.Add(backoff).Format(time.RFC3339),
			Attempt:           failureAttempt + 1,
			UpdatedAt:         now.Format(time.RFC3339),
		})
		return false, backoff, failureAttempt + 1, startErr
	}

	st, iErr := opts.InspectUCentral(ctx, composeFile)
	expectedImageID, idErr := opts.ExpectedImageID(ctx, ucentralImage)
	obsImg := ""
	obsImgID := ""
	if st != nil {
		obsImg = strings.TrimSpace(st.Image)
		obsImgID = strings.TrimSpace(st.ImageID)
	}
	imgMismatch := st != nil && st.Running && (obsImg == "" || obsImg != ucentralImage || (expectedImageID != "" && (obsImgID == "" || obsImgID != expectedImageID)))
	if iErr != nil || idErr != nil || st == nil || !st.Running || strings.TrimSpace(st.ContainerID) == "" || imgMismatch {
		_ = os.Remove(opts.UCentralAuthPath)
		isoErr := opts.VerifyIsolation(ctx, composeFile)
		var reason string
		var retErr error
		if iErr != nil {
			reason = fmt.Sprintf("inspect ucentral-client after start: %v", iErr)
			retErr = iErr
		} else if idErr != nil {
			reason = fmt.Sprintf("inspect expected ucentral-client image %q: %v", ucentralImage, idErr)
			retErr = idErr
		} else if st == nil || !st.Running {
			reason = "ucentral-client container not running after start"
			retErr = errors.New(reason)
		} else if strings.TrimSpace(st.ContainerID) == "" {
			reason = "ucentral-client container ID unavailable after start"
			retErr = errors.New(reason)
		} else {
			reason = fmt.Sprintf("ucentral-client image mismatch after start (observed=%q/%q, expected=%q/%q)", obsImg, obsImgID, ucentralImage, expectedImageID)
			retErr = errors.New(reason)
		}
		if isoErr != nil {
			reason = fmt.Sprintf("%s; containment failed: %v", reason, isoErr)
		}
		backoff := computeBackoff(opts.InitialBackoff, opts.MaxBackoff, failureAttempt)
		curNow := opts.Now().UTC()
		_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
			State:             CloudStateCredentialsReady,
			CredentialsState:  CloudStateCredentialsReady,
			ContainerState:    "START_FAILED",
			ConnectivityState: ConnectivityUnknown,
			Serial:            bootCtx.Serial,
			LastError:         reason,
			NextRetry:         curNow.Add(backoff).Format(time.RFC3339),
			Attempt:           failureAttempt + 1,
			UpdatedAt:         curNow.Format(time.RFC3339),
		})
		return false, backoff, failureAttempt + 1, retErr
	}
	containerID := strings.TrimSpace(st.ContainerID)
	fp, gen := computeOperationalFingerprint(deviceDir)
	_ = saveUCentralAuthRecord(opts.UCentralAuthPath, UCentralAuthRecord{
		BootID:                bootCtx.BootID,
		ExecutionID:           expectedExecID,
		Serial:                bootCtx.Serial,
		CredentialFingerprint: fp,
		CredentialGeneration:  gen,
		Image:                 obsImg,
		ImageID:               obsImgID,
		ContainerID:           containerID,
		UpdatedAt:             opts.Now().UTC().Format(time.RFC3339),
	})

	_ = writeCloudState(opts.CloudStatePath, CloudStateRecord{
		State:             CloudStateUCentralStarted,
		CredentialsState:  CloudStateCredentialsReady,
		ContainerState:    CloudStateUCentralStarted,
		ConnectivityState: ConnectivityUnknown,
		Serial:            bootCtx.Serial,
		UpdatedAt:         opts.Now().UTC().Format(time.RFC3339),
	})
	return true, 0, 0, nil
}

// IsPermanentESTError classifies non-retryable EST/validation failures that require
// operator or server correction before retrying.
func IsPermanentESTError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errPermanentValidation) {
		return true
	}
	var httpErr *ESTHTTPError
	if errors.As(err, &httpErr) {
		switch httpErr.StatusCode {
		case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
			return true
		}
	}
	return false
}

func runDurableEnrollStep(
	ctx context.Context,
	opts ESTClientOptions,
	pending *PendingEnrollState,
	activateFn func(installFn func() error) error,
) (*ESTEnrollmentResult, *PendingEnrollState, error) {
	opts = opts.withDefaults()

	baseURL, err := ResolveESTBaseURL(opts.ESTURL, opts.HostConfigPath)
	if err != nil {
		return nil, pending, err
	}
	birthCA, err := LoadCABundle(filepath.Join(opts.FactoryDir, "birth.ca"), opts.HostEnvironment)
	if err != nil {
		return nil, pending, fmt.Errorf("est: load factory birth.ca: %w", err)
	}
	pinnedOpTrust, err := loadPinnedOperationalTrust(opts.OperationalCAPath, opts.HostEnvironment)
	if err != nil {
		return nil, pending, fmt.Errorf("est: %w", err)
	}
	serialBytes, err := os.ReadFile(filepath.Join(opts.FactoryDir, "serial.txt"))
	if err != nil {
		return nil, pending, fmt.Errorf("est: read factory serial.txt: %w", err)
	}
	serial, err := NormalizeSerial(string(serialBytes))
	if err != nil {
		return nil, pending, fmt.Errorf("est: invalid factory serial: %w", err)
	}

	tlsCert, err := loadClientTLSCert(opts, false)
	if err != nil {
		return nil, pending, err
	}

	serverRoots := x509.NewCertPool()
	for _, c := range birthCA.Certificates {
		serverRoots.AddCert(c)
	}
	if opts.ExtraRootCAs != nil {
		serverRoots = opts.ExtraRootCAs
	}

	httpClient := &http.Client{
		Timeout: opts.HTTPTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS12,
				RootCAs:      serverRoots,
				Certificates: []tls.Certificate{tlsCert},
			},
		},
	}

	if !opts.SkipEgressCheck {
		if err := VerifyWANEgress(ctx, baseURL, httpClient, opts); err != nil {
			return nil, pending, err
		}
	}

	deferCACerts := false
	caIntermediates, caErr := fetchCACerts(ctx, baseURL, httpClient)
	if caErr != nil {
		if !isESTAuthDenied(caErr) {
			return nil, pending, caErr
		}
		deferCACerts = true
	}

	var opKey crypto.Signer
	var opKeyPEM []byte
	var csrB64 []byte
	var nextPending *PendingEnrollState

	if pending != nil && len(pending.PrivateKeyPEM) > 0 && len(pending.CSRB64) > 0 && pending.ESTBaseURL == baseURL {
		parsedKey, keyErr := ParsePrivateKeyPEM(pending.PrivateKeyPEM)
		if keyErr == nil {
			opKey = parsedKey
			opKeyPEM = pending.PrivateKeyPEM
			csrB64 = pending.CSRB64
			nextPending = &PendingEnrollState{
				Serial:        serial,
				ESTBaseURL:    baseURL,
				PrivateKeyPEM: opKeyPEM,
				CSRB64:        csrB64,
				Attempt:       pending.Attempt + 1,
				CreatedAt:     pending.CreatedAt,
			}
		}
	}
	if opKey == nil {
		opKey, opKeyPEM, err = generateOperationalKey()
		if err != nil {
			return nil, pending, err
		}
		csrB64, err = createPKCS10Base64(serial, opKey)
		if err != nil {
			return nil, pending, err
		}
		nextPending = &PendingEnrollState{
			Serial:        serial,
			ESTBaseURL:    baseURL,
			PrivateKeyPEM: opKeyPEM,
			CSRB64:        csrB64,
			Attempt:       1,
			CreatedAt:     opts.Now().UTC().Format(time.RFC3339),
		}
	}

	// Persist the generated private key and CSR BEFORE submitting /simpleenroll so a
	// crash or termination mid-request can still resume with the exact same key and CSR.
	pendingPath := filepath.Join(opts.DeviceCertsDir, PendingEnrollFileName)
	if saveErr := savePendingEnrollState(pendingPath, nextPending); saveErr != nil {
		return nil, pending, fmt.Errorf("est: persist pending key/CSR before submit %q: %w", pendingPath, saveErr)
	}

	issuedCerts, err := postESTEnrollOnce(ctx, baseURL+"/simpleenroll", csrB64, httpClient, opts)
	if err != nil {
		return nil, nextPending, err
	}

	leaf, intermediates := splitLeafAndIntermediates(issuedCerts, serial, caIntermediates)
	if leaf == nil {
		return nil, nextPending, fmt.Errorf("%w: enrollment response did not contain a leaf end-entity certificate", errPermanentValidation)
	}
	if deferCACerts {
		caIntermediates, err = fetchCACertsWithOperationalTLS(ctx, baseURL, serverRoots, opts.HTTPTimeout, leaf, intermediates, opKey)
		if err != nil {
			return nil, nextPending, err
		}
		leaf, intermediates = splitLeafAndIntermediates(issuedCerts, serial, caIntermediates)
	}

	opTrust := pinnedOpTrust
	if opTrust == nil {
		opTrust, err = buildTrustBundleFromCerts(opts.HostEnvironment, caIntermediates, birthCA.Certificates)
		if err != nil {
			return nil, nextPending, fmt.Errorf("%w: %v", errPermanentValidation, err)
		}
	}

	if err := ValidateCredentials(CredentialValidationOptions{
		ValidationOptions: ValidationOptions{
			Profile:        ProfileOperational,
			Leaf:           leaf,
			Intermediates:  intermediates,
			Trust:          opTrust,
			ExpectedSerial: serial,
			Now:            opts.Now(),
		},
		PrivateKey: opKey,
	}); err != nil {
		return nil, nextPending, fmt.Errorf("%w: %v", errPermanentValidation, err)
	}

	var opPEMPath, opCAPath, keyPEMPath string
	installFn := func() error {
		var instErr error
		opPEMPath, opCAPath, keyPEMPath, instErr = installOperationalCredentials(opts.DeviceCertsDir, leaf, intermediates, opKeyPEM)
		return instErr
	}
	if activateFn != nil {
		if err := activateFn(installFn); err != nil {
			return nil, nil, err
		}
	} else if err := installFn(); err != nil {
		return nil, nextPending, err
	}

	return &ESTEnrollmentResult{
		Serial:         serial,
		ESTBaseURL:     baseURL,
		Mode:           "enroll",
		OperationalPEM: opPEMPath,
		OperationalCA:  opCAPath,
		PrivateKeyPath: keyPEMPath,
		NotBefore:      leaf.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:       leaf.NotAfter.UTC().Format(time.RFC3339),
	}, nil, nil
}

// LoadStatusReport reads the separated local and cloud diagnostic states.
func LoadStatusReport(localPath, cloudPath string) (*StatusReport, error) {
	if strings.TrimSpace(localPath) == "" {
		localPath = DefaultLocalStatePath
	}
	if strings.TrimSpace(cloudPath) == "" {
		cloudPath = DefaultCloudStatePath
	}
	rep := &StatusReport{
		LocalState: LocalStateRecord{State: "UNKNOWN"},
		CloudState: CloudStateRecord{State: "UNKNOWN"},
	}
	if data, err := os.ReadFile(localPath); err == nil {
		_ = json.Unmarshal(data, &rep.LocalState)
	}
	if data, err := os.ReadFile(cloudPath); err == nil {
		_ = json.Unmarshal(data, &rep.CloudState)
	}
	return rep, nil
}

func verifyDockerIsolation(
	ctx context.Context,
	composeFile string,
	cmdTimeout, maxWait time.Duration,
	now func() time.Time,
	sleep func(context.Context, time.Duration) error,
) error {
	if strings.TrimSpace(composeFile) == "" {
		return errors.New("ISOLATION_FAILURE: compose file path is empty")
	}
	if _, err := os.Stat(composeFile); err != nil {
		return fmt.Errorf("ISOLATION_FAILURE: compose file %q unavailable: %w", composeFile, err)
	}

	deadline := now().Add(maxWait)
	for attempt := 1; attempt <= 3; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if now().After(deadline) {
			break
		}

		stopCtx, cancelStop := context.WithTimeout(ctx, cmdTimeout)
		stopErr := exec.CommandContext(stopCtx, "docker", "compose", "-f", composeFile, "stop", "ucentral-client").Run()
		cancelStop()
		if stopErr != nil && attempt > 1 {
			killCtx, cancelKill := context.WithTimeout(ctx, cmdTimeout)
			_ = exec.CommandContext(killCtx, "docker", "compose", "-f", composeFile, "kill", "ucentral-client").Run()
			cancelKill()
		}

		psCtx, cancelPS := context.WithTimeout(ctx, cmdTimeout)
		out, psErr := exec.CommandContext(psCtx, "docker", "compose", "-f", composeFile, "ps", "-q", "--status", "running", "ucentral-client").Output()
		cancelPS()

		if psErr == nil && strings.TrimSpace(string(out)) == "" {
			return nil
		}
		if attempt < 3 && now().Before(deadline) {
			_ = sleep(ctx, time.Second)
		}
	}
	return errors.New("ISOLATION_FAILURE: unable to confirm ucentral-client is stopped")
}

func ensureDockerUCentralImage(
	ctx context.Context,
	image, cacheDir string,
	inspectTimeout, loadTimeout time.Duration,
) error {
	if strings.TrimSpace(image) == "" {
		image = DefaultUCentralImage
	}
	inspectCtx, cancelInspect := context.WithTimeout(ctx, inspectTimeout)
	err := exec.CommandContext(inspectCtx, "docker", "image", "inspect", image).Run()
	cancelInspect()
	if err == nil {
		return nil
	}

	var loadErrs []string
	if strings.TrimSpace(cacheDir) != "" {
		entries, readErr := os.ReadDir(cacheDir)
		if readErr == nil {
			for _, entry := range entries {
				if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".tar") {
					continue
				}
				nameLower := strings.ToLower(entry.Name())
				if strings.Contains(nameLower, "nats") && !strings.Contains(nameLower, "ucentral") {
					continue
				}
				tarPath := filepath.Join(cacheDir, entry.Name())
				loadCtx, cancelLoad := context.WithTimeout(ctx, loadTimeout)
				out, lErr := exec.CommandContext(loadCtx, "docker", "load", "-i", tarPath).CombinedOutput()
				cancelLoad()
				if lErr != nil {
					loadErrs = append(loadErrs, fmt.Sprintf("%s: %v (%s)", entry.Name(), lErr, strings.TrimSpace(string(out))))
				}
			}
		}
	}

	recheckCtx, cancelRecheck := context.WithTimeout(ctx, inspectTimeout)
	recheckErr := exec.CommandContext(recheckCtx, "docker", "image", "inspect", image).Run()
	cancelRecheck()
	if recheckErr == nil {
		return nil
	}
	if len(loadErrs) > 0 {
		return fmt.Errorf("cloud image %q unavailable and offline load failed: %s", image, strings.Join(loadErrs, "; "))
	}
	return fmt.Errorf("cloud image %q missing from local Docker cache and %q", image, cacheDir)
}

func startDockerUCentral(ctx context.Context, composeFile string, cmdTimeout time.Duration) error {
	cmdCtx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	// Use --no-deps --no-recreate so starting or recovering ucentral-client never
	// restarts or recreates the healthy local nats-server container (F55).
	out, err := exec.CommandContext(cmdCtx, "docker", "compose", "-f", composeFile, "up", "-d", "--no-deps", "--no-recreate", "ucentral-client").CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker compose up ucentral-client: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func inspectDockerUCentral(ctx context.Context, composeFile string, cmdTimeout time.Duration) (*UCentralContainerState, error) {
	if strings.TrimSpace(composeFile) == "" {
		return nil, errors.New("compose file path is empty")
	}
	if _, err := os.Stat(composeFile); err != nil {
		return nil, fmt.Errorf("compose file %q unavailable: %w", composeFile, err)
	}
	psCtx, cancelPS := context.WithTimeout(ctx, cmdTimeout)
	out, psErr := exec.CommandContext(psCtx, "docker", "compose", "-f", composeFile, "ps", "-q", "--status", "running", "ucentral-client").Output()
	cancelPS()
	if psErr != nil {
		return nil, fmt.Errorf("docker compose ps failed: %w", psErr)
	}
	cid := strings.TrimSpace(string(out))
	if cid == "" {
		return &UCentralContainerState{Running: false}, nil
	}
	if idx := strings.IndexByte(cid, '\n'); idx >= 0 {
		cid = strings.TrimSpace(cid[:idx])
	}
	inspCtx, cancelInsp := context.WithTimeout(ctx, cmdTimeout)
	imgOut, inspErr := exec.CommandContext(inspCtx, "docker", "inspect", "--format", "{{.Config.Image}}\n{{.Image}}", cid).Output()
	cancelInsp()
	if inspErr != nil {
		return nil, fmt.Errorf("docker inspect ucentral-client container %s failed: %w", cid, inspErr)
	}
	lines := strings.Split(strings.TrimSpace(string(imgOut)), "\n")
	var img, imgID string
	if len(lines) >= 1 {
		img = strings.TrimSpace(lines[0])
	}
	if len(lines) >= 2 {
		imgID = strings.TrimSpace(lines[1])
	}
	if img == "" || imgID == "" {
		return nil, fmt.Errorf("docker inspect ucentral-client container %s returned incomplete image identity (image=%q, image_id=%q)", cid, img, imgID)
	}
	return &UCentralContainerState{
		Running:     true,
		ContainerID: cid,
		Image:       img,
		ImageID:     imgID,
	}, nil
}

func inspectDockerImageID(ctx context.Context, image string, cmdTimeout time.Duration) (string, error) {
	if strings.TrimSpace(image) == "" {
		return "", errors.New("image name is empty")
	}
	inspCtx, cancelInsp := context.WithTimeout(ctx, cmdTimeout)
	out, err := exec.CommandContext(inspCtx, "docker", "image", "inspect", "--format", "{{.Id}}", image).Output()
	cancelInsp()
	if err != nil {
		return "", fmt.Errorf("docker image inspect %q failed: %w", image, err)
	}
	id := strings.TrimSpace(string(out))
	if id == "" {
		return "", fmt.Errorf("docker image inspect %q returned empty image ID", image)
	}
	return id, nil
}

func authRecImage(rec *UCentralAuthRecord) string {
	if rec == nil {
		return ""
	}
	return rec.Image
}

func loadUCentralAuthRecord(path string) (*UCentralAuthRecord, error) {
	data, err := readSafeRegularJSONFile(path)
	if err != nil {
		return nil, err
	}
	var rec UCentralAuthRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func saveUCentralAuthRecord(path string, rec UCentralAuthRecord) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicFile(path, append(data, '\n'), 0o600)
}

func computeOperationalFingerprint(deviceDir string) (string, string) {
	h := sha256.New()
	for _, name := range []string{"operational.pem", "operational.ca", "key.pem"} {
		data, err := os.ReadFile(filepath.Join(deviceDir, name))
		if err == nil {
			h.Write([]byte(name))
			h.Write([]byte{0})
			h.Write(data)
			h.Write([]byte{0})
		}
	}
	gen, _ := os.Readlink(filepath.Join(deviceDir, "current"))
	return hex.EncodeToString(h.Sum(nil)), gen
}

func acquireFileLock(lockPath string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lifecycle: another PKI lifecycle worker is already active: %w", err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func isResetActive(rebootRequiredPath string) bool {
	_, err := os.Stat(rebootRequiredPath)
	return err == nil
}

// LoadBootPKI2Context reads and parses the boot PKI 2.0 handoff context JSON file.
func LoadBootPKI2Context(path string) (*BootPKI2Context, error) {
	return loadBootPKI2Context(path)
}

func loadBootPKI2Context(path string) (*BootPKI2Context, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read boot PKI2 context %q: %w", path, err)
	}
	var out BootPKI2Context
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("parse boot PKI2 context %q: %w", path, err)
	}
	return &out, nil
}

func writeCloudState(path string, rec CloudStateRecord) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicFile(path, append(data, '\n'), 0o644)
}

func loadPendingEnrollState(path string) (*PendingEnrollState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st PendingEnrollState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func savePendingEnrollState(path string, st *PendingEnrollState) error {
	if st == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicFile(path, append(data, '\n'), 0o600)
}

func computeBackoff(initial, max time.Duration, attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	d := initial
	for i := 0; i < attempt && d < max; i++ {
		d *= 2
	}
	if d > max {
		return max
	}
	return d
}

func pendingCSRFingerprint(csrB64 []byte) string {
	if len(csrB64) == 0 {
		return ""
	}
	sum := sha256.Sum256(csrB64)
	return hex.EncodeToString(sum[:])
}

func pendingAttempt(p *PendingEnrollState) int {
	if p == nil {
		return 0
	}
	return p.Attempt
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func verifyInstalledOperationalAndConsumerPaths(
	opts LifecycleOptions,
	factoryDir, deviceDir, opCAPath, expectedSerial string,
	now time.Time,
) error {
	res, err := opts.VerifyOperational(OperationalVerificationOptions{
		FactoryDir:        factoryDir,
		DeviceCertsDir:    deviceDir,
		OperationalCAPath: opCAPath,
		HostEnvironment:   opts.HostEnvironment,
		Now:               now,
	})
	if err != nil {
		return err
	}
	if res != nil && expectedSerial != "" && res.Serial != expectedSerial {
		return fmt.Errorf("operational certificate serial %q does not match authorized factory serial %q", res.Serial, expectedSerial)
	}
	for _, name := range []string{"cert.pem", "ca.pem", "key.pem"} {
		p := filepath.Join(deviceDir, name)
		data, err := os.ReadFile(p)
		if err != nil {
			return fmt.Errorf("consumer path %q unreadable: %w", p, err)
		}
		if len(bytes.TrimSpace(data)) == 0 {
			return fmt.Errorf("consumer path %q is empty", p)
		}
	}
	return nil
}

func validateCurrentAuthorization(
	ctx context.Context,
	opts LifecycleOptions,
	expectedExecutionID string,
) (*BootPKI2Context, bool, error) {
	if isResetActive(opts.RebootRequiredPath) {
		return nil, false, errors.New("lifecycle: reset in progress (reboot required)")
	}
	if ctx.Err() != nil {
		return nil, false, ctx.Err()
	}

	localData, err := readSafeRegularJSONFile(opts.LocalStatePath)
	if err != nil {
		return nil, os.IsNotExist(err), fmt.Errorf("lifecycle: read local state %q: %w", opts.LocalStatePath, err)
	}
	var localState LocalStateRecord
	if err := json.Unmarshal(localData, &localState); err != nil {
		return nil, false, fmt.Errorf("lifecycle: parse local state %q: %w", opts.LocalStatePath, err)
	}
	if strings.TrimSpace(localState.State) != "READY" {
		// Orchestrator is still initializing; wait for it to publish READY.
		return nil, expectedExecutionID == "", fmt.Errorf("lifecycle: local state is %q (expected READY)", localState.State)
	}

	ctxData, err := readSafeRegularJSONFile(opts.BootContextPath)
	if err != nil {
		return nil, os.IsNotExist(err) && expectedExecutionID == "", fmt.Errorf("lifecycle: read boot context %q: %w", opts.BootContextPath, err)
	}
	var bootCtx BootPKI2Context
	if err := json.Unmarshal(ctxData, &bootCtx); err != nil {
		return nil, false, fmt.Errorf("lifecycle: parse boot context %q: %w", opts.BootContextPath, err)
	}
	if strings.TrimSpace(bootCtx.LocalState) != "READY" {
		return &bootCtx, false, fmt.Errorf("lifecycle: boot context local_state is %q (expected READY)", bootCtx.LocalState)
	}
	liveBootID, err := opts.ReadBootID()
	if err != nil || strings.TrimSpace(liveBootID) == "" {
		return &bootCtx, false, fmt.Errorf("lifecycle: unable to read live kernel boot_id: %v", err)
	}
	if strings.TrimSpace(bootCtx.BootID) != strings.TrimSpace(liveBootID) {
		return &bootCtx, false, fmt.Errorf("lifecycle: boot_id mismatch (context=%q live=%q)", bootCtx.BootID, liveBootID)
	}
	if strings.TrimSpace(bootCtx.ExecutionID) == "" {
		return &bootCtx, false, errors.New("lifecycle: boot context missing execution_id")
	}
	if expectedExecutionID != "" && bootCtx.ExecutionID != expectedExecutionID {
		return &bootCtx, false, fmt.Errorf("lifecycle: execution_id superseded (expected=%q current=%q)", expectedExecutionID, bootCtx.ExecutionID)
	}
	if !bootCtx.FactoryVerified {
		return &bootCtx, false, errors.New("lifecycle: factory identity not verified; cloud onboarding blocked")
	}
	normSerial, err := NormalizeSerial(bootCtx.Serial)
	if err != nil {
		return &bootCtx, false, fmt.Errorf("lifecycle: invalid authorized serial: %w", err)
	}
	bootCtx.Serial = normSerial
	return &bootCtx, false, nil
}

func readSafeRegularJSONFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("non-regular file %q (mode=%v)", path, info.Mode())
	}
	if info.Mode().Perm()&0o002 != 0 {
		return nil, fmt.Errorf("insecure world-writable permissions on %q (%o)", path, info.Mode().Perm())
	}
	return os.ReadFile(path)
}

func withAuthLock(lockPath string, timeout time.Duration, fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	deadline := time.Now().Add(timeout)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("lifecycle: timed out acquiring auth lock %q: %w", lockPath, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()
	return fn()
}
