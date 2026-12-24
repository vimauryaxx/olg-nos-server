package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/routerarchitects/olg-ubuntu-orchestrator/tools/internal/pki2"
)

func main() {
	os.Exit(runCLI(os.Args[1:]))
}

func runCLI(args []string) int {
	fs := flag.NewFlagSet("pki2_discovery", flag.ContinueOnError)
	once := fs.Bool("once", false, "Run a single discovery FSM step and exit")
	bootCtxPath := fs.String("boot-context", pki2.DefaultBootContextPath, "Boot PKI 2.0 context path")
	statePath := fs.String("state-file", pki2.DefaultDiscoveryStatePath, "Discovery state JSON path")
	natsURL := fs.String("nats-server", pki2.DefaultNATSServerURL, "NATS server TLS URL")
	credsPath := fs.String("nats-creds", pki2.DefaultDiscoveryCredsPath, "NATS discovery credentials path")
	natsCAPath := fs.String("nats-ca", pki2.DefaultNATSCAPath, "NATS CA certificate path")
	flashPath := fs.String("flash-gateway", pki2.DefaultFlashGatewayPath, "Static flash gateway file path")
	imageDetailsPath := fs.String("image-details", pki2.DefaultImageDetailsPath, "Image details JSON path")
	deviceDir := fs.String("device-dir", pki2.DefaultDeviceCertsDir, "Operational certificates directory")
	clientCfgPath := fs.String("client-config", pki2.DefaultClientConfigPath, "uCentral client config.json path")
	composeFile := fs.String("compose-file", pki2.DefaultComposeFilePath, "Docker compose file path")
	allowOpt138Bypass := fs.Bool("allow-option138-ip-bypass", false, "Explicitly bypass IP-SAN verification for Option 138 IP gateways")
	pollInterval := fs.Duration("poll-interval", 30*time.Second, "Discovery FSM poll interval")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var rec *pki2.DiscoveryStateRecord
	if raw, err := os.ReadFile(*statePath); err == nil {
		var loaded pki2.DiscoveryStateRecord
		if json.Unmarshal(raw, &loaded) == nil && loaded.State != "" {
			rec = &loaded
		}
	}

	for {
		var serial, env, cdsURL, activeCompose string
		activeCompose = *composeFile
		if bctx, err := pki2.LoadBootPKI2Context(*bootCtxPath); err == nil && bctx != nil {
			serial = strings.TrimSpace(bctx.Serial)
			if strings.TrimSpace(bctx.ComposeFile) != "" {
				activeCompose = strings.TrimSpace(bctx.ComposeFile)
			}
			if strings.TrimSpace(bctx.HostConfigPath) != "" {
				if cfg, cfgErr := pki2.LoadPKI2Config(bctx.HostConfigPath); cfgErr == nil && cfg != nil {
					env = string(cfg.Environment)
					cdsURL = strings.TrimSpace(cfg.CDSURL)
				}
			}
		}

		opts := pki2.DiscoveryOptions{
			Serial:                 serial,
			HostEnvironment:        env,
			CDSBaseURL:             cdsURL,
			DiscoveryStatePath:     *statePath,
			NATSServerURL:          *natsURL,
			DiscoveryCredsPath:     *credsPath,
			NATSCAPath:             *natsCAPath,
			FlashGatewayPath:       *flashPath,
			ImageDetailsPath:       *imageDetailsPath,
			DeviceCertsDir:         *deviceDir,
			ClientConfigPath:       *clientCfgPath,
			ComposeFile:            activeCompose,
			AllowOption138IPBypass: *allowOpt138Bypass,
			ApplyCandidate: func(cCtx context.Context, cand pki2.DiscoveryCandidate) error {
				return pki2.DefaultApplyDiscoveryCandidate(cCtx, *clientCfgPath, activeCompose, cand)
			},
			CheckControllerOnline: func(cCtx context.Context, cand pki2.DiscoveryCandidate) (bool, error) {
				return pki2.DefaultCheckUCentralControllerOnline(cCtx, activeCompose, *clientCfgPath, cand)
			},
		}

		nextRec, err := pki2.StepDiscoveryFSM(ctx, opts, rec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "pki2_discovery: step error: %v\n", err)
		}
		if nextRec != nil {
			rec = nextRec
		}

		if *once {
			if rec != nil {
				out, _ := json.MarshalIndent(rec, "", "  ")
				fmt.Println(string(out))
			}
			if err != nil {
				return 1
			}
			return 0
		}

		select {
		case <-ctx.Done():
			return 0
		case <-time.After(*pollInterval):
		}
	}
}
