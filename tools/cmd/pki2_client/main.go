package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/routerarchitects/olg-ubuntu-orchestrator/tools/internal/pki2"
)

const defaultHostConfigPath = pki2.DefaultRuntimeConfigPath

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, pki2.SysfsHardwareInspector{}))
}

func run(args []string, stdout, stderr io.Writer, inspector pki2.HardwareInspector) int {
	fs := flag.NewFlagSet("pki2_client", flag.ContinueOnError)
	fs.SetOutput(stderr)

	mode := fs.String("mode", "", "Operation mode (supported: verify-factory, verify-operational, validate-config, enroll, reenroll, lifecycle, status)")
	factoryDir := fs.String("factory-dir", pki2.DefaultFactoryDir, "Factory credentials directory")
	deviceCertsDir := fs.String("device-certs-dir", pki2.DefaultDeviceCertsDir, "Operational device certificates directory")
	operationalCA := fs.String("operational-ca", "", "Optional pinned operational root CA bundle PEM path (defaults to /usr/share/olg/pki2/operational_roots.ca if present, else birth.ca)")
	mfgPubKey := fs.String("manufacturing-pubkey", pki2.DefaultManufacturingPubKey, "Trusted manufacturing public key PEM path")
	bootRecord := fs.String("boot-record", pki2.DefaultBootVerificationRecord, "Same-boot VFIO verification record path")
	ifaceMap := fs.String("interface-map", pki2.DefaultInterfaceMapPath, "Runtime interface_map.json path")
	hostCfgPath := fs.String("host-config", defaultHostConfigPath, "Trusted host PKI 2.0 configuration path")
	bootContextPath := fs.String("boot-context", pki2.DefaultBootContextPath, "Boot PKI2 context path for lifecycle mode")
	localStatePath := fs.String("local-state", pki2.DefaultLocalStatePath, "Local readiness state path")
	cloudStatePath := fs.String("cloud-state", pki2.DefaultCloudStatePath, "Cloud onboarding state path")
	rebootReqPath := fs.String("reboot-required", pki2.DefaultRebootRequiredPath, "Reset reboot-required marker path")
	lifecycleLockPath := fs.String("lifecycle-lock", pki2.DefaultLifecycleLockPath, "Lifecycle worker lock path")
	journalPath := fs.String("journal-file", pki2.DefaultJournalPath, "Rotation transaction journal path")
	composeFile := fs.String("compose-file", pki2.DefaultComposeFilePath, "Docker Compose file path")
	estURL := fs.String("est-url", "", "Override EST server URL or host:port")
	envFlag := fs.String("env", "", "Effective PKI environment (production, qa, development)")
	wanPCI := fs.String("wan-pci", "", "WAN PCI controller BDF (e.g. 0000:02:00.0)")
	output := fs.String("output", "text", "Output format: text or json")
	skipOwnership := fs.Bool("skip-ownership-check", false, "Skip root:root ownership check (for non-root testing)")
	skipEgress := fs.Bool("skip-egress-check", false, "Skip WAN egress readiness gate (for offline/unit testing)")
	validateMfgPub := fs.Bool("validate-manufacturing-pubkey", false, "Also validate --manufacturing-pubkey ECDSA P-256 profile in validate-config mode")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	switch strings.TrimSpace(*mode) {
	case "validate-config":
		return runValidateConfig(*hostCfgPath, *mfgPubKey, *validateMfgPub, *output, stdout, stderr)
	case "verify-operational":
		return runVerifyOperational(*factoryDir, *deviceCertsDir, *operationalCA, *hostCfgPath, *envFlag, *output, stdout, stderr)
	case "enroll", "reenroll":
		return runESTMode(strings.TrimSpace(*mode) == "reenroll", *estURL, *hostCfgPath, *factoryDir, *deviceCertsDir, *operationalCA, *envFlag, *skipEgress, *output, stdout, stderr)
	case "lifecycle":
		return runLifecycleMode(*estURL, *hostCfgPath, *factoryDir, *deviceCertsDir, *operationalCA, *bootContextPath, *localStatePath, *cloudStatePath, *rebootReqPath, *lifecycleLockPath, *composeFile, *envFlag, *skipEgress, stderr)
	case "status":
		return runStatusMode(*localStatePath, *cloudStatePath, *output, stdout, stderr)
	case "check-expiry":
		return runCheckExpiryMode(*hostCfgPath, *deviceCertsDir, *journalPath, *envFlag, *output, stdout, stderr)
	case "recover-rotation":
		return runRecoverRotationMode(*deviceCertsDir, stdout, stderr)
	case "verify-factory":
	case "":
		fmt.Fprintln(stderr, "pki2_client: --mode is required (supported: verify-factory, verify-operational, validate-config, enroll, reenroll, lifecycle, status, check-expiry, recover-rotation)")
		return 2
	default:
		fmt.Fprintf(stderr, "pki2_client: unsupported mode %q (supported: verify-factory, verify-operational, validate-config, enroll, reenroll, lifecycle, status, check-expiry, recover-rotation)\n", *mode)
		return 2
	}

	effectiveEnv, err := resolveEffectiveEnvironment(*hostCfgPath, *envFlag)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", pki2.ErrCodeEnvironmentMismatch, err)
		return 1
	}

	checkOwnership := os.Geteuid() == 0 && !*skipOwnership

	res, err := pki2.VerifyFactory(pki2.FactoryVerificationOptions{
		FactoryDir:              *factoryDir,
		ManufacturingPubKeyPath: *mfgPubKey,
		BootRecordPath:          *bootRecord,
		InterfaceMapPath:        *ifaceMap,
		HostEnvironment:         effectiveEnv,
		WANPCI:                  *wanPCI,
		Inspector:               inspector,
		CheckOwnership:          checkOwnership,
	})
	if err != nil {
		var fe *pki2.FactoryError
		if errors.As(err, &fe) {
			fmt.Fprintln(stderr, fe.Error())
		} else {
			fmt.Fprintf(stderr, "FACTORY_VERIFICATION_FAILED: %v\n", err)
		}
		return 1
	}

	switch strings.ToLower(strings.TrimSpace(*output)) {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			fmt.Fprintf(stderr, "pki2_client: encode JSON output: %v\n", err)
			return 1
		}
	case "text", "":
		fmt.Fprintln(stdout, "Factory manifest signature verified")
		fmt.Fprintln(stdout, "Factory environment verified")
		fmt.Fprintln(stdout, "Birth Certificate chain verified")
		fmt.Fprintln(stdout, "Birth Certificate profile verified")
		fmt.Fprintln(stdout, "Birth Certificate keypair verified")
		fmt.Fprintln(stdout, "Appliance serial verified")
		fmt.Fprintln(stdout, "Hardware identity verified")
		fmt.Fprintln(stdout, "Factory verification successful")
	default:
		fmt.Fprintf(stderr, "pki2_client: unsupported --output format %q\n", *output)
		return 2
	}

	return 0
}

func runESTMode(
	isReenroll bool,
	estURL, hostCfgPath, factoryDir, deviceCertsDir, operationalCA, envFlag string,
	skipEgress bool,
	output string,
	stdout, stderr io.Writer,
) int {
	effectiveEnv, err := resolveEffectiveEnvironment(hostCfgPath, envFlag)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", pki2.ErrCodeEnvironmentMismatch, err)
		return 1
	}

	opts := pki2.ESTClientOptions{
		ESTURL:            estURL,
		HostConfigPath:    hostCfgPath,
		FactoryDir:        factoryDir,
		DeviceCertsDir:    deviceCertsDir,
		OperationalCAPath: operationalCA,
		HostEnvironment:   effectiveEnv,
		SkipEgressCheck:   skipEgress,
	}

	var res *pki2.ESTEnrollmentResult
	if isReenroll {
		res, err = pki2.ReenrollOperational(context.Background(), opts)
	} else {
		res, err = pki2.EnrollOperational(context.Background(), opts)
	}
	if err != nil {
		fmt.Fprintf(stderr, "EST_ENROLLMENT_FAILED: %v\n", err)
		return 1
	}

	switch strings.ToLower(strings.TrimSpace(output)) {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			fmt.Fprintf(stderr, "pki2_client: encode EST JSON output: %v\n", err)
			return 1
		}
	case "text", "":
		fmt.Fprintf(stdout, "EST %s successful for serial %s\n", res.Mode, res.Serial)
	default:
		fmt.Fprintf(stderr, "pki2_client: unsupported --output format %q\n", output)
		return 2
	}
	return 0
}

func runVerifyOperational(
	factoryDir, deviceCertsDir, operationalCA, hostCfgPath, envFlag, output string,
	stdout, stderr io.Writer,
) int {
	effectiveEnv, err := resolveEffectiveEnvironment(hostCfgPath, envFlag)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", pki2.ErrCodeEnvironmentMismatch, err)
		return 1
	}

	res, err := pki2.VerifyOperationalCredentials(pki2.OperationalVerificationOptions{
		FactoryDir:        factoryDir,
		DeviceCertsDir:    deviceCertsDir,
		OperationalCAPath: operationalCA,
		HostEnvironment:   effectiveEnv,
	})
	if err != nil {
		fmt.Fprintf(stderr, "OPERATIONAL_VERIFICATION_FAILED: %v\n", err)
		return 1
	}

	switch strings.ToLower(strings.TrimSpace(output)) {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			fmt.Fprintf(stderr, "pki2_client: encode operational JSON output: %v\n", err)
			return 1
		}
	case "text", "":
		fmt.Fprintf(stdout, "Operational credentials verified for serial %s\n", res.Serial)
	default:
		fmt.Fprintf(stderr, "pki2_client: unsupported --output format %q\n", output)
		return 2
	}
	return 0
}

func runValidateConfig(hostCfgPath, mfgPubKeyPath string, validateMfgPub bool, output string, stdout, stderr io.Writer) int {
	cfg, err := pki2.LoadPKI2Config(hostCfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "PKI2_CONFIG_INVALID: %v\n", err)
		return 1
	}

	if validateMfgPub {
		if _, err := pki2.LoadManufacturingPublicKey(mfgPubKeyPath); err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", pki2.ErrCodeTrustMismatch, err)
			return 1
		}
	}

	switch strings.ToLower(strings.TrimSpace(output)) {
	case "json":
		enc := json.NewEncoder(stdout)
		if err := enc.Encode(cfg); err != nil {
			fmt.Fprintf(stderr, "pki2_client: encode config JSON: %v\n", err)
			return 1
		}
	case "text", "":
		fmt.Fprintf(stdout, "est_url=%s environment=%s\n", cfg.ESTURL, cfg.Environment)
	default:
		fmt.Fprintf(stderr, "pki2_client: unsupported --output format %q\n", output)
		return 2
	}
	return 0
}

// resolveEffectiveEnvironment loads the host PKI 2.0 configuration via LoadPKI2Config
// and ensures a CLI --env flag cannot downgrade or bypass a configured host environment.
func resolveEffectiveEnvironment(hostCfgPath, cliEnv string) (pki2.Environment, error) {
	cfg, err := pki2.LoadPKI2Config(hostCfgPath)
	if err != nil {
		return "", err
	}

	if strings.TrimSpace(cliEnv) != "" {
		parsedCLI, err := pki2.ParseEnvironment(cliEnv)
		if err != nil {
			return "", err
		}
		if cfg.Environment != "" && parsedCLI != cfg.Environment {
			return "", fmt.Errorf("CLI --env %q conflicts with host-configured environment %q", parsedCLI, cfg.Environment)
		}
		return parsedCLI, nil
	}

	if cfg.Environment != "" {
		return cfg.Environment, nil
	}
	return pki2.EnvProduction, nil
}

func runLifecycleMode(
	estURL, hostCfgPath, factoryDir, deviceCertsDir, operationalCA string,
	bootContextPath, localStatePath, cloudStatePath, rebootReqPath, lifecycleLockPath, composeFile string,
	envFlag string,
	skipEgress bool,
	stderr io.Writer,
) int {
	effectiveEnv, err := resolveEffectiveEnvironment(hostCfgPath, envFlag)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", pki2.ErrCodeEnvironmentMismatch, err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	err = pki2.RunLifecycle(ctx, pki2.LifecycleOptions{
		BootContextPath:    bootContextPath,
		LocalStatePath:     localStatePath,
		CloudStatePath:     cloudStatePath,
		RebootRequiredPath: rebootReqPath,
		LifecycleLockPath:  lifecycleLockPath,
		ESTURL:             estURL,
		HostConfigPath:     hostCfgPath,
		FactoryDir:         factoryDir,
		DeviceCertsDir:     deviceCertsDir,
		OperationalCAPath:  operationalCA,
		ComposeFile:        composeFile,
		HostEnvironment:    effectiveEnv,
		SkipEgressCheck:    skipEgress,
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(stderr, "PKI_LIFECYCLE_STOPPED: %v\n", err)
		// Permanent blocks return 0 so systemd Restart=on-failure stops rapid retries
		// until corrected or explicitly restarted.
		if pki2.IsPermanentESTError(err) || strings.Contains(err.Error(), "factory identity not verified") || strings.Contains(err.Error(), "reset in progress") {
			return 0
		}
		return 1
	}
	return 0
}

func runStatusMode(localStatePath, cloudStatePath, output string, stdout, stderr io.Writer) int {
	rep, err := pki2.LoadStatusReport(localStatePath, cloudStatePath)
	if err != nil {
		fmt.Fprintf(stderr, "pki2_client: load status: %v\n", err)
		return 1
	}
	switch strings.ToLower(strings.TrimSpace(output)) {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(stderr, "pki2_client: encode status JSON: %v\n", err)
			return 1
		}
	case "text", "":
		fmt.Fprintf(stdout, "Local state: %s\n", rep.LocalState.State)
		fmt.Fprintf(stdout, "Cloud state: %s\n", rep.CloudState.State)
		if rep.CloudState.CredentialsState != "" {
			fmt.Fprintf(stdout, "  credentials: %s\n", rep.CloudState.CredentialsState)
		}
		if rep.CloudState.ContainerState != "" {
			fmt.Fprintf(stdout, "  container: %s\n", rep.CloudState.ContainerState)
		}
		if rep.CloudState.ConnectivityState != "" {
			fmt.Fprintf(stdout, "  connectivity: %s\n", rep.CloudState.ConnectivityState)
		}
		if rep.CloudState.LastError != "" {
			fmt.Fprintf(stdout, "  last_error: %s\n", rep.CloudState.LastError)
		}
		if rep.CloudState.NextRetry != "" {
			fmt.Fprintf(stdout, "  next_retry: %s\n", rep.CloudState.NextRetry)
		}
	default:
		fmt.Fprintf(stderr, "pki2_client: unsupported --output format %q\n", output)
		return 2
	}
	return 0
}

// runCheckExpiryMode runs in audit-only mode until Phase 6 consumer probes (ProbeUCentral and
// ProbeGuestReadiness) are wired. It checks for unresolved rotation transactions before the expiry
// fast path and reports RENEWAL_DUE without switching active credentials when renewal is needed.
func runCheckExpiryMode(hostCfgPath, deviceCertsDir, journalPath, envFlag, output string, stdout, stderr io.Writer) int {
	effectiveEnv, err := resolveEffectiveEnvironment(hostCfgPath, envFlag)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", pki2.ErrCodeEnvironmentMismatch, err)
		return 1
	}

	// Reconcile / surface pending rotation transactions before the expiry fast path so an
	// unresolved PREPARED or FILES_INSTALLED journal is never masked by a fresh certificate.
	if strings.TrimSpace(journalPath) != "" {
		if raw, readErr := os.ReadFile(journalPath); readErr == nil {
			var journal pki2.RotationJournal
			if uErr := json.Unmarshal(raw, &journal); uErr != nil {
				fmt.Fprintf(stderr, "pki2_client: check-expiry: invalid rotation journal %q: %v\n", journalPath, uErr)
				return 1
			}
			if journal.State == pki2.JournalStatePrepared || journal.State == pki2.JournalStateFilesInstalled {
				if strings.EqualFold(strings.TrimSpace(output), "json") {
					_ = json.NewEncoder(stdout).Encode(journal)
				} else {
					fmt.Fprintf(stderr, "PENDING_ROTATION: generation=%s state=%s last_error=%s\n", journal.Generation, journal.State, journal.LastError)
				}
				return 1
			}
		} else if !os.IsNotExist(readErr) {
			fmt.Fprintf(stderr, "pki2_client: check-expiry: read rotation journal %q: %v\n", journalPath, readErr)
			return 1
		}
	}

	exp, err := pki2.CheckOperationalExpiry(deviceCertsDir, effectiveEnv, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(stderr, "pki2_client: check-expiry: %v\n", err)
		return 1
	}
	if !exp.NeedsRenewal {
		if strings.EqualFold(strings.TrimSpace(output), "json") {
			_ = json.NewEncoder(stdout).Encode(exp)
		} else {
			fmt.Fprintf(stdout, "OK: operational certificate valid until %s (%s remaining)\n", exp.NotAfter, exp.Remaining.Round(time.Second))
		}
		return 0
	}
	if strings.EqualFold(strings.TrimSpace(output), "json") {
		_ = json.NewEncoder(stdout).Encode(exp)
	} else {
		fmt.Fprintf(stdout, "RENEWAL_DUE: operational certificate expires %s (%s remaining); automated rotation awaiting consumer probes\n", exp.NotAfter, exp.Remaining.Round(time.Second))
	}
	return 1
}

func runRecoverRotationMode(deviceCertsDir string, stdout, stderr io.Writer) int {
	journal, err := pki2.RecoverPendingRotation(pki2.DefaultJournalPath, deviceCertsDir, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(stderr, "pki2_client: recover-rotation: %v\n", err)
		return 1
	}
	if journal != nil {
		fmt.Fprintf(stdout, "Rotation journal state: %s (generation=%s)\n", journal.State, journal.Generation)
	}
	return 0
}
