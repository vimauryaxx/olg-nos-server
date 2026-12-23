package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
)

// These are the exact allowlists from the base branch before state publication
// and state request/reply permissions were added. Keep them explicit: deriving
// a migration fixture from the current allowlists could hide an accidental
// removal or addition in the legacy contract.
var (
	baseUcentralPubAllow = []string{
		"cmd.configure.>",
		"cmd.action.>",
		"status.get.>",
		"capabilities.get.>",
		"$KV.cfg_desired.>",
		"$JS.API.STREAM.INFO.KV_cfg_desired",
		"$JS.API.DIRECT.GET.KV_cfg_desired.>",
		"$JS.ACK.KV_cfg_desired.>",
		"_INBOX.>",
	}
	baseUcentralSubAllow = []string{
		"status.>",
		"telemetry.>",
		"logs.>",
		"health.>",
		"result.>",
		"_INBOX.>",
	}
	baseVyosPubAllow = []string{
		"status.>",
		"telemetry.>",
		"logs.>",
		"health.>",
		"result.>",
		"$JS.API.STREAM.INFO.KV_cfg_desired",
		"$JS.API.DIRECT.GET.KV_cfg_desired.>",
		"$JS.API.CONSUMER.CREATE.KV_cfg_desired.>",
		"$JS.API.CONSUMER.INFO.KV_cfg_desired.>",
		"$JS.API.CONSUMER.MSG.NEXT.KV_cfg_desired.>",
		"$JS.API.CONSUMER.DELETE.KV_cfg_desired.>",
		"$JS.ACK.KV_cfg_desired.>",
		"_INBOX.>",
	}
	baseVyosSubAllow = []string{
		"cmd.configure.>",
		"cmd.action.>",
		"status.get.>",
		"capabilities.get.>",
		"$KV.cfg_desired.>",
		"_INBOX.>",
	}
)

// matchNATSSubject implements NATS publish/subscribe subject matching semantics
// for literal tokens, single-token wildcards ('*'), and multi-token tail wildcards ('>').
func matchNATSSubject(pattern, subject string) bool {
	if pattern == "" || subject == "" {
		return false
	}
	patTokens := strings.Split(pattern, ".")
	subTokens := strings.Split(subject, ".")

	for i, pt := range patTokens {
		if pt == ">" {
			return i == len(patTokens)-1 && len(subTokens) > i
		}
		if i >= len(subTokens) || subTokens[i] == "" {
			return false
		}
		if pt != "*" && pt != subTokens[i] {
			return false
		}
	}
	return len(patTokens) == len(subTokens)
}

func isSubjectAllowed(allowList []string, subject string) bool {
	for _, pat := range allowList {
		if matchNATSSubject(pat, subject) {
			return true
		}
	}
	return false
}

func decodeCredsClaims(t *testing.T, credsPath string) *jwt.UserClaims {
	t.Helper()
	data, err := os.ReadFile(credsPath)
	if err != nil {
		t.Fatalf("failed to read %s: %v", credsPath, err)
	}
	userJWT, err := jwt.ParseDecoratedJWT(data)
	if err != nil {
		t.Fatalf("failed to parse JWT from %s: %v", credsPath, err)
	}
	claims, err := jwt.DecodeUserClaims(userJWT)
	if err != nil {
		t.Fatalf("failed to decode user claims from %s: %v", credsPath, err)
	}
	return claims
}

func TestStateSubjectPermissionsAndReplyInbox(t *testing.T) {
	tmpDir := t.TempDir()
	jwtDir := filepath.Join(tmpDir, "jwt")
	clientDir := filepath.Join(tmpDir, "client")
	guestDir := filepath.Join(tmpDir, "guest")
	resolverPath := filepath.Join(tmpDir, "resolver.conf")

	if err := run(jwtDir, clientDir, guestDir, resolverPath); err != nil {
		t.Fatalf("run() failed: %v", err)
	}

	ucentralClaims := decodeCredsClaims(t, filepath.Join(clientDir, "ucentral.creds"))
	vyosClaims := decodeCredsClaims(t, filepath.Join(guestDir, "vyos_agent.creds"))

	for _, tc := range []struct {
		name   string
		claims *jwt.UserClaims
	}{
		{"ucentral_client", ucentralClaims},
		{"vyos_agent", vyosClaims},
	} {
		if !slices.Contains(tc.claims.Permissions.Pub.Allow, "_INBOX.>") {
			t.Errorf("%s Pub.Allow missing _INBOX.>", tc.name)
		}
		if !slices.Contains(tc.claims.Permissions.Sub.Allow, "_INBOX.>") {
			t.Errorf("%s Sub.Allow missing _INBOX.>", tc.name)
		}
	}

	type authCase struct {
		subject string
		want    bool
	}

	checkMatrix := func(role string, op string, allow []string, cases []authCase) {
		t.Helper()
		for _, c := range cases {
			got := isSubjectAllowed(allow, c.subject)
			if got != c.want {
				t.Errorf("%s %s %q: got allowed=%v, want %v (allow=%v)", role, op, c.subject, got, c.want, allow)
			}
		}
	}

	checkMatrix("ucentral_client", "Publish", ucentralClaims.Permissions.Pub.Allow, []authCase{
		{"state.get.vyos", true},
		{"state.get.host", true},
		{"_INBOX.reply123", true},
		{"_INBOX.req.sub", true},
		{"state.vyos", false},
		{"state.get", false},
		{"state.get.vyos.extra", false},
		{"state.", false},
	})
	checkMatrix("ucentral_client", "Subscribe", ucentralClaims.Permissions.Sub.Allow, []authCase{
		{"state.vyos", true},
		{"state.host", true},
		{"_INBOX.>", true},
		{"_INBOX.reply123", true},
		{"state.get.vyos", false},
		{"state.vyos.extra", false},
		{"state", false},
	})

	checkMatrix("vyos_agent", "Publish", vyosClaims.Permissions.Pub.Allow, []authCase{
		{"state.vyos", true},
		{"_INBOX.reply123", true},
		{"$KV.discovery_state.wan_dhcp", true},
		{"$KV.discovery_state.other", false},
		{"$KV.cfg_desired.desired.vyos", false},
		{"state.get.vyos", false},
		{"state.vyos.extra", false},
		{"state", false},
	})
	checkMatrix("vyos_agent", "Subscribe", vyosClaims.Permissions.Sub.Allow, []authCase{
		{"state.get.vyos", true},
		{"_INBOX.>", true},
		{"_INBOX.reply123", true},
		{"state.vyos", false},
		{"state.get", false},
		{"state.get.vyos.extra", false},
		{"state.", false},
	})

	discoveryClaims := decodeCredsClaims(t, filepath.Join(clientDir, "discovery.creds"))
	if discoveryClaims.Name != "pki2_discovery" {
		t.Fatalf("expected discovery.creds user pki2_discovery, got %q", discoveryClaims.Name)
	}
	checkMatrix("pki2_discovery", "Subscribe", discoveryClaims.Permissions.Sub.Allow, []authCase{
		{"$KV.discovery_state.wan_dhcp", true},
		{"_INBOX.reply123", true},
		{"$KV.cfg_desired.desired.vyos", false},
	})
	checkMatrix("pki2_discovery", "Publish", discoveryClaims.Permissions.Pub.Allow, []authCase{
		{"$KV.discovery_state.wan_dhcp", false},
		{"$JS.API.STREAM.INFO.KV_discovery_state", true},
		{"_INBOX.reply123", true},
	})
}

func TestIsValidUserCredsRejectsStaleBroadStateWildcards(t *testing.T) {
	tmpDir := t.TempDir()
	accKp, err := nkeys.CreateAccount()
	if err != nil {
		t.Fatalf("CreateAccount failed: %v", err)
	}
	accPub, err := accKp.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey failed: %v", err)
	}

	staleUcentralCreds, err := createUserCreds("ucentral_client", accKp, func(u *jwt.UserClaims) {
		u.Permissions.Pub.Allow = slices.Clone(ucentralPubAllow)
		for i, p := range u.Permissions.Pub.Allow {
			if p == "state.get.*" {
				u.Permissions.Pub.Allow[i] = "state.get.>"
			}
		}
		u.Permissions.Sub.Allow = slices.Clone(ucentralSubAllow)
		for i, p := range u.Permissions.Sub.Allow {
			if p == "state.*" {
				u.Permissions.Sub.Allow[i] = "state.>"
			}
		}
	})
	if err != nil {
		t.Fatalf("createUserCreds failed: %v", err)
	}

	stalePath := filepath.Join(tmpDir, "ucentral.creds")
	if err := os.WriteFile(stalePath, staleUcentralCreds, 0600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	if isValidUserCreds(stalePath, accPub, ucentralPubAllow, ucentralSubAllow) {
		t.Fatal("expected isValidUserCreds to reject stale creds using state.> / state.get.>")
	}
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to allocate free TCP port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func startNATSContainer(t *testing.T, containerName string, port int, natsConfPath, jwtDir, resolverPath, jetstreamDir string) {
	t.Helper()
	// Ensure container is stopped/removed on cleanup
	_ = exec.Command("docker", "rm", "-f", containerName).Run()
	args := []string{
		"run", "-d",
		"--name", containerName,
		"--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"-p", fmt.Sprintf("127.0.0.1:%d:4222", port),
		"-v", fmt.Sprintf("%s:/etc/nats/nats.conf:ro", natsConfPath),
		"-v", fmt.Sprintf("%s:/etc/nats/resolver.conf:ro", resolverPath),
		"-v", fmt.Sprintf("%s:/etc/nats/jwt/operator.jwt:ro", filepath.Join(jwtDir, "operator.jwt")),
		"-v", fmt.Sprintf("%s:/data/jetstream", jetstreamDir),
		"nats:2.10-alpine",
		"nats-server", "-c", "/etc/nats/nats.conf",
	}
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("failed to start nats-server container: %v\nOutput: %s", err, string(out))
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", containerName).Run()
	})

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		logs, _ := exec.Command("docker", "logs", containerName).CombinedOutput()
		if bytes.Contains(logs, []byte("Server is ready")) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	logs, _ := exec.Command("docker", "logs", containerName).CombinedOutput()
	t.Fatalf("nats-server container did not become ready on port %d; logs:\n%s", port, string(logs))
}

func isStrictNATSIntegration() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("NATS_INTEGRATION_REQUIRED"))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func requireDockerForNATSTest(t *testing.T, strict bool) {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		if strict {
			t.Fatalf("NATS_INTEGRATION_REQUIRED is set, but docker is not available: %v", err)
		}
		t.Skip("docker is not available; skipping live NATS server integration test")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		if strict {
			t.Fatalf("NATS_INTEGRATION_REQUIRED is set, but docker daemon is not accessible: %v", err)
		}
		t.Skipf("docker daemon not accessible; skipping live NATS server integration test: %v", err)
	}
}

func TestRealNATSServerReconciliationAndAuthorization(t *testing.T) {
	requireDockerForNATSTest(t, isStrictNATSIntegration())

	tmpDir := t.TempDir()
	// Make temp dir world-readable/executable so container user can read mounted configs
	if err := os.Chmod(tmpDir, 0755); err != nil {
		t.Fatalf("chmod tmpDir failed: %v", err)
	}

	jwtDir := filepath.Join(tmpDir, "jwt")
	clientDir := filepath.Join(tmpDir, "client")
	guestDir := filepath.Join(tmpDir, "guest")
	resolverPath := filepath.Join(tmpDir, "resolver.conf")
	natsConfPath := filepath.Join(tmpDir, "nats.conf")

	// 1. Initial bootstrap to create operator, accounts, and orchestrator creds
	if err := run(jwtDir, clientDir, guestDir, resolverPath); err != nil {
		t.Fatalf("initial run() failed: %v", err)
	}

	origOpSeed, err := os.ReadFile(filepath.Join(jwtDir, "operator.nk"))
	if err != nil {
		t.Fatalf("read operator.nk: %v", err)
	}
	origOlgSeed, err := os.ReadFile(filepath.Join(jwtDir, "olg_account.nk"))
	if err != nil {
		t.Fatalf("read olg_account.nk: %v", err)
	}
	origOrchCreds, err := os.ReadFile(filepath.Join(jwtDir, "orchestrator.creds"))
	if err != nil {
		t.Fatalf("read orchestrator.creds: %v", err)
	}

	// 2. Replace user credentials with the exact base-branch permissions. The
	// base branch had no state-related permissions; the separate wildcard test
	// above covers rejection of stale state.> / state.get.> credentials.
	olgKp, err := nkeys.FromSeed(bytes.TrimSpace(origOlgSeed))
	if err != nil {
		t.Fatalf("FromSeed olg_account.nk: %v", err)
	}
	olgPub, err := olgKp.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey olg_account: %v", err)
	}

	legacyUcentralCreds, err := createUserCreds("ucentral_client", olgKp, func(u *jwt.UserClaims) {
		u.Permissions.Pub.Allow = slices.Clone(baseUcentralPubAllow)
		u.Permissions.Sub.Allow = slices.Clone(baseUcentralSubAllow)
	})
	if err != nil {
		t.Fatalf("create legacy ucentral creds: %v", err)
	}
	legacyVyosCreds, err := createUserCreds("vyos_agent", olgKp, func(u *jwt.UserClaims) {
		u.Permissions.Pub.Allow = slices.Clone(baseVyosPubAllow)
		u.Permissions.Sub.Allow = slices.Clone(baseVyosSubAllow)
	})
	if err != nil {
		t.Fatalf("create legacy vyos creds: %v", err)
	}

	ucentralCredsPath := filepath.Join(clientDir, "ucentral.creds")
	vyosCredsPath := filepath.Join(guestDir, "vyos_agent.creds")
	if err := os.WriteFile(ucentralCredsPath, legacyUcentralCreds, 0600); err != nil {
		t.Fatalf("write legacy ucentral.creds: %v", err)
	}
	if err := os.WriteFile(vyosCredsPath, legacyVyosCreds, 0600); err != nil {
		t.Fatalf("write legacy vyos_agent.creds: %v", err)
	}
	legacyUcentralClaims := decodeCredsClaims(t, ucentralCredsPath)
	legacyVyosClaims := decodeCredsClaims(t, vyosCredsPath)
	if !equalStringSlices(legacyUcentralClaims.Permissions.Pub.Allow, baseUcentralPubAllow) ||
		!equalStringSlices(legacyUcentralClaims.Permissions.Sub.Allow, baseUcentralSubAllow) {
		t.Fatal("legacy uCentral fixture does not exactly match base-branch permissions")
	}
	if !equalStringSlices(legacyVyosClaims.Permissions.Pub.Allow, baseVyosPubAllow) ||
		!equalStringSlices(legacyVyosClaims.Permissions.Sub.Allow, baseVyosSubAllow) {
		t.Fatal("legacy VyOS fixture does not exactly match base-branch permissions")
	}

	// 3. Verify outdated credentials are detected
	if isValidUserCreds(ucentralCredsPath, olgPub, ucentralPubAllow, ucentralSubAllow) {
		t.Fatal("expected legacy ucentral.creds to be rejected by isValidUserCreds")
	}
	if isValidUserCreds(vyosCredsPath, olgPub, vyosPubAllow, vyosSubAllow) {
		t.Fatal("expected legacy vyos_agent.creds to be rejected by isValidUserCreds")
	}

	// 4. Re-run bootstrap reconciliation; verify operator/account keys & orchestrator creds preserved
	if err := run(jwtDir, clientDir, guestDir, resolverPath); err != nil {
		t.Fatalf("reconciliation run() failed: %v", err)
	}
	newOpSeed, _ := os.ReadFile(filepath.Join(jwtDir, "operator.nk"))
	newOlgSeed, _ := os.ReadFile(filepath.Join(jwtDir, "olg_account.nk"))
	newOrchCreds, _ := os.ReadFile(filepath.Join(jwtDir, "orchestrator.creds"))
	if !bytes.Equal(origOpSeed, newOpSeed) {
		t.Fatal("operator.nk was unexpectedly rotated during user credential reconciliation")
	}
	if !bytes.Equal(origOlgSeed, newOlgSeed) {
		t.Fatal("olg_account.nk was unexpectedly rotated during user credential reconciliation")
	}
	if !bytes.Equal(origOrchCreds, newOrchCreds) {
		t.Fatal("orchestrator.creds was unexpectedly rotated during user credential reconciliation")
	}
	if !isValidUserCreds(ucentralCredsPath, olgPub, ucentralPubAllow, ucentralSubAllow) {
		t.Fatal("reconciled ucentral.creds failed validation")
	}
	if !isValidUserCreds(vyosCredsPath, olgPub, vyosPubAllow, vyosSubAllow) {
		t.Fatal("reconciled vyos_agent.creds failed validation")
	}
	assertPreserved := func(role, direction string, baseline, reconciled []string) {
		t.Helper()
		for _, permission := range baseline {
			if !slices.Contains(reconciled, permission) {
				t.Errorf("%s reconciliation dropped base-branch %s permission %q", role, direction, permission)
			}
		}
	}
	reconciledUcentralClaims := decodeCredsClaims(t, ucentralCredsPath)
	reconciledVyosClaims := decodeCredsClaims(t, vyosCredsPath)
	assertPreserved("uCentral", "publish", baseUcentralPubAllow, reconciledUcentralClaims.Permissions.Pub.Allow)
	assertPreserved("uCentral", "subscribe", baseUcentralSubAllow, reconciledUcentralClaims.Permissions.Sub.Allow)
	assertPreserved("VyOS", "publish", baseVyosPubAllow, reconciledVyosClaims.Permissions.Pub.Allow)
	assertPreserved("VyOS", "subscribe", baseVyosSubAllow, reconciledVyosClaims.Permissions.Sub.Allow)

	// 5. Repeat reconciliation and verify valid credentials are NOT rotated
	refreshedUC, _ := os.ReadFile(ucentralCredsPath)
	refreshedVyos, _ := os.ReadFile(vyosCredsPath)
	if err := run(jwtDir, clientDir, guestDir, resolverPath); err != nil {
		t.Fatalf("second reconciliation run() failed: %v", err)
	}
	afterUC, _ := os.ReadFile(ucentralCredsPath)
	afterVyos, _ := os.ReadFile(vyosCredsPath)
	if !bytes.Equal(refreshedUC, afterUC) {
		t.Fatal("ucentral.creds was rotated on repeat reconciliation despite already being valid")
	}
	if !bytes.Equal(refreshedVyos, afterVyos) {
		t.Fatal("vyos_agent.creds was rotated on repeat reconciliation despite already being valid")
	}

	// Ensure mounted files are readable inside container
	for _, p := range []string{jwtDir, clientDir, guestDir, resolverPath, filepath.Join(jwtDir, "operator.jwt")} {
		_ = os.Chmod(p, 0755)
	}
	_ = os.Chmod(resolverPath, 0644)
	_ = os.Chmod(filepath.Join(jwtDir, "operator.jwt"), 0644)

	jetstreamDir := filepath.Join(tmpDir, "jetstream")
	if err := os.MkdirAll(jetstreamDir, 0777); err != nil {
		t.Fatalf("create JetStream storage directory: %v", err)
	}
	if err := os.Chmod(jetstreamDir, 0777); err != nil {
		t.Fatalf("chmod JetStream storage directory: %v", err)
	}
	natsConf := `port: 4222
jetstream {
  store_dir: "/data/jetstream"
}
include ./resolver.conf
`
	if err := os.WriteFile(natsConfPath, []byte(natsConf), 0644); err != nil {
		t.Fatalf("write nats.conf: %v", err)
	}

	// 6. Start real nats-server container and connect both refreshed identities
	port := freeTCPPort(t)
	containerName := fmt.Sprintf("pki-init-test-nats-%d", time.Now().UnixNano())
	startNATSContainer(t, containerName, port, natsConfPath, jwtDir, resolverPath, jetstreamDir)

	var errMu sync.Mutex
	var ucErrors, vyosErrors []string
	recordErr := func(dst *[]string) nats.Option {
		return nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) {
			errMu.Lock()
			defer errMu.Unlock()
			*dst = append(*dst, err.Error())
		})
	}

	reconnectedCh := make(chan struct{}, 2)
	natsURL := fmt.Sprintf("nats://127.0.0.1:%d", port)
	ucConn, err := nats.Connect(
		natsURL,
		nats.UserCredentials(ucentralCredsPath),
		nats.MaxReconnects(20),
		nats.ReconnectWait(100*time.Millisecond),
		nats.ReconnectHandler(func(_ *nats.Conn) {
			select {
			case reconnectedCh <- struct{}{}:
			default:
			}
		}),
		recordErr(&ucErrors),
	)
	if err != nil {
		t.Fatalf("ucentral_client connect failed: %v", err)
	}
	defer ucConn.Close()

	vyosConn, err := nats.Connect(
		natsURL,
		nats.UserCredentials(vyosCredsPath),
		nats.MaxReconnects(20),
		nats.ReconnectWait(100*time.Millisecond),
		nats.ReconnectHandler(func(_ *nats.Conn) {
			select {
			case reconnectedCh <- struct{}{}:
			default:
			}
		}),
		recordErr(&vyosErrors),
	)
	if err != nil {
		t.Fatalf("vyos_agent connect failed: %v", err)
	}
	defer vyosConn.Close()
	orchConn, err := nats.Connect(natsURL, nats.UserCredentials(filepath.Join(jwtDir, "orchestrator.creds")))
	if err != nil {
		t.Fatalf("orchestrator connect failed: %v", err)
	}
	defer orchConn.Close()

	// 7. Verify existing command, status, telemetry, and JetStream-backed
	// configuration access is preserved.
	cfgCh := make(chan string, 1)
	if _, err := vyosConn.Subscribe("cmd.configure.vyos", func(m *nats.Msg) {
		cfgCh <- string(m.Data)
	}); err != nil {
		t.Fatalf("vyos subscribe cmd.configure.vyos failed: %v", err)
	}
	_ = vyosConn.Flush()
	if err := ucConn.Publish("cmd.configure.vyos", []byte("cfg-ok")); err != nil {
		t.Fatalf("uc publish cmd.configure.vyos failed: %v", err)
	}
	_ = ucConn.Flush()
	select {
	case got := <-cfgCh:
		if got != "cfg-ok" {
			t.Fatalf("unexpected configure payload: %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for cmd.configure.vyos")
	}

	statusCh := make(chan string, 1)
	telemetryCh := make(chan string, 1)
	if _, err := ucConn.Subscribe("status.vyos", func(m *nats.Msg) { statusCh <- string(m.Data) }); err != nil {
		t.Fatalf("uc subscribe status.vyos failed: %v", err)
	}
	if _, err := ucConn.Subscribe("telemetry.vyos", func(m *nats.Msg) { telemetryCh <- string(m.Data) }); err != nil {
		t.Fatalf("uc subscribe telemetry.vyos failed: %v", err)
	}
	_ = ucConn.Flush()
	if err := vyosConn.Publish("status.vyos", []byte("status-ok")); err != nil {
		t.Fatalf("vyos publish status.vyos failed: %v", err)
	}
	if err := vyosConn.Publish("telemetry.vyos", []byte("telemetry-ok")); err != nil {
		t.Fatalf("vyos publish telemetry.vyos failed: %v", err)
	}
	_ = vyosConn.Flush()
	select {
	case got := <-statusCh:
		if got != "status-ok" {
			t.Fatalf("unexpected status payload: %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for status.vyos")
	}
	select {
	case got := <-telemetryCh:
		if got != "telemetry-ok" {
			t.Fatalf("unexpected telemetry payload: %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for telemetry.vyos")
	}

	orchJS, err := orchConn.JetStream()
	if err != nil {
		t.Fatalf("create orchestrator JetStream context: %v", err)
	}
	if _, err := orchJS.CreateKeyValue(&nats.KeyValueConfig{Bucket: "cfg_desired", Storage: nats.FileStorage}); err != nil {
		t.Fatalf("orchestrator create cfg_desired KV bucket: %v", err)
	}
	ucJS, err := ucConn.JetStream()
	if err != nil {
		t.Fatalf("create uCentral JetStream context: %v", err)
	}
	ucKV, err := ucJS.KeyValue("cfg_desired")
	if err != nil {
		t.Fatalf("uCentral open cfg_desired KV bucket: %v", err)
	}
	if _, err := ucKV.Put("desired.vyos", []byte("desired-config")); err != nil {
		t.Fatalf("uCentral write desired configuration: %v", err)
	}
	vyosJS, err := vyosConn.JetStream()
	if err != nil {
		t.Fatalf("create VyOS JetStream context: %v", err)
	}
	vyosKV, err := vyosJS.KeyValue("cfg_desired")
	if err != nil {
		t.Fatalf("VyOS open cfg_desired KV bucket: %v", err)
	}
	entry, err := vyosKV.Get("desired.vyos")
	if err != nil {
		t.Fatalf("VyOS read desired configuration: %v", err)
	}
	if string(entry.Value()) != "desired-config" {
		t.Fatalf("VyOS desired configuration = %q, want %q", entry.Value(), "desired-config")
	}

	// 8. Verify periodic state publication (vyos -> ucentral on state.vyos)
	stateCh := make(chan string, 2)
	if _, err := ucConn.Subscribe("state.*", func(m *nats.Msg) {
		stateCh <- string(m.Data)
	}); err != nil {
		t.Fatalf("uc subscribe state.* failed: %v", err)
	}
	_ = ucConn.Flush()
	if err := vyosConn.Publish("state.vyos", []byte(`{"state":"periodic"}`)); err != nil {
		t.Fatalf("vyos publish state.vyos failed: %v", err)
	}
	_ = vyosConn.Flush()
	select {
	case got := <-stateCh:
		if got != `{"state":"periodic"}` {
			t.Fatalf("unexpected periodic state payload: %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for periodic state.vyos")
	}

	// 9. Verify on-demand state request/reply including _INBOX.> reply inbox
	if _, err := vyosConn.Subscribe("state.get.*", func(m *nats.Msg) {
		if err := m.Respond([]byte(`{"state":"on-demand"}`)); err != nil {
			t.Errorf("vyos respond failed: %v", err)
		}
	}); err != nil {
		t.Fatalf("vyos subscribe state.get.* failed: %v", err)
	}
	_ = vyosConn.Flush()
	replyMsg, err := ucConn.Request("state.get.vyos", []byte(`{}`), 2*time.Second)
	if err != nil {
		t.Fatalf("uc Request state.get.vyos failed: %v", err)
	}
	if string(replyMsg.Data) != `{"state":"on-demand"}` {
		t.Fatalf("unexpected on-demand state reply: %q", string(replyMsg.Data))
	}

	// 10. Verify rejection of unauthorized operations by real NATS server
	_ = ucConn.Publish("state.vyos", []byte("unauthorized"))
	_ = ucConn.Flush()
	_, _ = ucConn.Subscribe("state.get.vyos", func(_ *nats.Msg) {})
	_ = ucConn.Flush()

	_ = vyosConn.Publish("state.get.vyos", []byte("unauthorized"))
	_ = vyosConn.Flush()
	_, _ = vyosConn.Subscribe("state.vyos", func(_ *nats.Msg) {})
	_ = vyosConn.Flush()

	time.Sleep(300 * time.Millisecond)
	errMu.Lock()
	ucJoined := strings.Join(ucErrors, "\n")
	vyosJoined := strings.Join(vyosErrors, "\n")
	errMu.Unlock()

	if !strings.Contains(ucJoined, `Permissions Violation for Publish to "state.vyos"`) {
		t.Errorf("expected ucentral publish to state.vyos to be rejected, got errors:\n%s", ucJoined)
	}
	if !strings.Contains(ucJoined, `Permissions Violation for Subscription to "state.get.vyos"`) {
		t.Errorf("expected ucentral subscribe to state.get.vyos to be rejected, got errors:\n%s", ucJoined)
	}
	if !strings.Contains(vyosJoined, `Permissions Violation for Publish to "state.get.vyos"`) {
		t.Errorf("expected vyos publish to state.get.vyos to be rejected, got errors:\n%s", vyosJoined)
	}
	if !strings.Contains(vyosJoined, `Permissions Violation for Subscription to "state.vyos"`) {
		t.Errorf("expected vyos subscribe to state.vyos to be rejected, got errors:\n%s", vyosJoined)
	}

	// 11. Simulate nats-server recreation (as in startup_node.sh) and verify reconnect with refreshed creds
	startNATSContainer(t, containerName, port, natsConfPath, jwtDir, resolverPath, jetstreamDir)
	for i := 0; i < 2; i++ {
		select {
		case <-reconnectedCh:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for client %d to reconnect after nats-server recreation", i+1)
		}
	}
	entry, err = vyosKV.Get("desired.vyos")
	if err != nil {
		t.Fatalf("VyOS read persisted desired configuration after NATS recreation: %v", err)
	}
	if string(entry.Value()) != "desired-config" {
		t.Fatalf("persisted desired configuration = %q, want %q", entry.Value(), "desired-config")
	}

	if err := vyosConn.Publish("state.vyos", []byte(`{"state":"post-recreate"}`)); err != nil {
		t.Fatalf("post-recreate publish state.vyos failed: %v", err)
	}
	_ = vyosConn.Flush()
	select {
	case got := <-stateCh:
		if got != `{"state":"post-recreate"}` {
			t.Fatalf("unexpected post-recreate state payload: %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for post-recreate state.vyos")
	}
}
