package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/p2p"
	"github.com/SIDECHANNEL1/geminus/internal/p2pcrypto"
	"github.com/SIDECHANNEL1/geminus/internal/p2pwire"
	"github.com/SIDECHANNEL1/geminus/internal/profile"
)

func buildGeminus(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "geminus")
	cmd := exec.Command("go", "build", "-o", bin, "../cmd/geminus")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go build geminus failed: %v\n%s", err, out)
	}
	return bin
}

func isolatedEnv(home string) []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "HERMES_HOME", "HOME", "GEMINUS_CONFIG", "TS_AUTHKEY":
			continue
		}
		env = append(env, kv)
	}
	return append(env, "HERMES_HOME="+home, "HOME="+home)
}

func TestCompiledGeminisedTailscaleCLISetupCommands(t *testing.T) {
	geminisedBin := buildGeminised(t)
	geminusBin := buildGeminus(t)

	clientHome := t.TempDir()
	nodeHome := t.TempDir()

	// 1. geminus p2p init creates 0700/0600 keys and 0644 identity.pub.json idempotently.
	runGeminus := func(home string, args ...string) (string, error) {
		cmd := exec.Command(geminusBin, args...)
		cmd.Env = isolatedEnv(home)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	initOut1, err := runGeminus(clientHome, "p2p", "init")
	if err != nil {
		t.Fatalf("geminus p2p init failed: %v\n%s", err, initOut1)
	}
	if !strings.Contains(initOut1, "sha256:") || !strings.Contains(initOut1, "identity.pub.json") {
		t.Fatalf("unexpected init output:\n%s", initOut1)
	}
	if runtime.GOOS != "windows" {
		for _, dir := range []string{
			filepath.Join(clientHome, "p2p"),
			filepath.Join(clientHome, "p2p", "peers"),
			filepath.Join(clientHome, "p2p", "authorized_clients"),
		} {
			info, statErr := os.Stat(dir)
			if statErr != nil || info.Mode().Perm() != 0o700 {
				t.Fatalf("dir %s stat=(%v,%v), want 0700", dir, info, statErr)
			}
		}
		for _, priv := range []string{
			filepath.Join(clientHome, "p2p", "identity.key"),
			filepath.Join(clientHome, profile.HumanKeyFile),
		} {
			info, statErr := os.Stat(priv)
			if statErr != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("key %s stat=(%v,%v), want 0600", priv, info, statErr)
			}
		}
	}

	idBefore, _ := os.ReadFile(filepath.Join(clientHome, "p2p", "identity.key"))
	ownerBefore, _ := os.ReadFile(filepath.Join(clientHome, profile.HumanKeyFile))
	initOut2, err := runGeminus(clientHome, "p2p", "init")
	if err != nil {
		t.Fatalf("second geminus p2p init failed: %v\n%s", err, initOut2)
	}
	idAfter, _ := os.ReadFile(filepath.Join(clientHome, "p2p", "identity.key"))
	ownerAfter, _ := os.ReadFile(filepath.Join(clientHome, profile.HumanKeyFile))
	if !bytes.Equal(idBefore, idAfter) || !bytes.Equal(ownerBefore, ownerAfter) {
		t.Fatal("second geminus p2p init overwrote existing key files")
	}

	// 2. geminus p2p trust mirai <nodePub> validates JSON, prints fingerprint, and enables zero-config discovery.
	if out, err := runGeminus(nodeHome, "p2p", "init", "--no-owner-key"); err != nil {
		t.Fatalf("node init failed: %v\n%s", err, out)
	}
	nodePubPath := filepath.Join(nodeHome, "p2p", "identity.pub.json")
	trustOut, err := runGeminus(clientHome, "p2p", "trust", "mirai", nodePubPath)
	if err != nil {
		t.Fatalf("geminus p2p trust failed: %v\n%s", err, trustOut)
	}
	if !strings.Contains(trustOut, "sha256:") || !strings.Contains(trustOut, "mirai.pub.json") {
		t.Fatalf("unexpected trust output:\n%s", trustOut)
	}
	peerCfg, ok := (profile.LocalConfig{}).ResolveP2PPeerIn("mirai", clientHome)
	if !ok {
		t.Fatal("trusted peer mirai not discovered by ResolveP2PPeerIn")
	}
	res, ok := peerCfg.ResolveDefaultTransport()
	if !ok || res.Route.Driver != "tailscale" || res.Route.Mode != profile.TailscaleModeSystem || res.Route.Addr != "mirai:8653" {
		t.Fatalf("unexpected resolved default transport for trusted peer: ok=%v res=%+v", ok, res)
	}
	if badTrustOut, err := runGeminus(clientHome, "p2p", "trust", "../evil", nodePubPath); err == nil {
		t.Fatalf("expected unsafe peer name rejection, got success: %s", badTrustOut)
	}

	// 3. geminus p2p migrate-config --dry-run and --apply.
	clawdOn := true
	legacyCfg := profile.LocalConfig{
		Channel: "latest",
		Clawd:   &clawdOn,
		P2P: &profile.LocalP2PConfig{
			Peers: map[string]profile.LocalP2PPeer{
				"mirai": {
					Relay:            "wss://sibyl.example/relay",
					DefaultTransport: "relay",
					Transports: map[string]profile.TransportRouteConfig{
						"tailscale": {Driver: "tailscale", Mode: "tsnet", StateDir: "/tmp/old", Addr: "mirai:8653"},
					},
				},
				"anon": {
					Tier:      2,
					TorSOCKS5: "127.0.0.1:9050",
					Onion:     "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.onion:443",
				},
			},
		},
	}
	cfgPath := filepath.Join(clientHome, profile.LocalConfigFile)
	if err := profile.SaveLocalConfigTo(cfgPath, legacyCfg); err != nil {
		t.Fatal(err)
	}
	origCfgBytes, _ := os.ReadFile(cfgPath)

	dryOut, err := runGeminus(clientHome, "p2p", "migrate-config", "--dry-run")
	if err != nil {
		t.Fatalf("migrate-config --dry-run failed: %v\n%s", err, dryOut)
	}
	if !strings.Contains(dryOut, "status: dry-run") {
		t.Fatalf("unexpected dry-run output:\n%s", dryOut)
	}
	if _, err := os.Stat(cfgPath + ".bak"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry-run created unexpected backup file: %v", err)
	}

	applyOut, err := runGeminus(clientHome, "p2p", "migrate-config", "--apply")
	if err != nil {
		t.Fatalf("migrate-config --apply failed: %v\n%s", err, applyOut)
	}
	if !strings.Contains(applyOut, "status: applied") {
		t.Fatalf("unexpected apply output:\n%s", applyOut)
	}
	bakBytes, err := os.ReadFile(cfgPath + ".bak")
	if err != nil || !bytes.Equal(bakBytes, origCfgBytes) {
		t.Fatalf("backup mismatch or read error: %v", err)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(cfgPath + ".bak"); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("backup mode error: info=%v err=%v", info, err)
		}
	}

	// 4. Non-TTY tsnet-login must exit non-zero immediately with zero URLs leaked.
	for _, tc := range []struct {
		name string
		bin  string
		args []string
	}{
		{name: "geminus_p2p_tsnet_login", bin: geminusBin, args: []string{"p2p", "tsnet-login"}},
		{name: "geminised_tsnet_login", bin: geminisedBin, args: []string{"tsnet-login"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, tc.bin, tc.args...)
			cmd.Env = isolatedEnv(clientHome)
			cmd.Stdin = strings.NewReader("")
			var stdoutBuf, stderrBuf bytes.Buffer
			cmd.Stdout = &stdoutBuf
			cmd.Stderr = &stderrBuf
			err := cmd.Run()
			if err == nil {
				t.Fatalf("%s unexpectedly exited 0 when piped; stdout=%q", tc.name, stdoutBuf.String())
			}
			if stdoutBuf.Len() != 0 {
				t.Fatalf("%s wrote stdout on non-TTY refusal: %q", tc.name, stdoutBuf.String())
			}
			lower := strings.ToLower(stdoutBuf.String() + stderrBuf.String())
			for _, bad := range []string{"http://", "https://", "login.tailscale.com", "tskey-"} {
				if strings.Contains(lower, bad) {
					t.Fatalf("%s leaked %q in %q", tc.name, bad, lower)
				}
			}
			if _, statErr := os.Stat(filepath.Join(clientHome, "p2p", "tsnet", "host")); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("%s created tsnet state dir on non-TTY refusal: err=%v", tc.name, statErr)
			}
		})
	}
}

func TestCompiledGeminisedTailscaleSystemLoopbackE2EAndFailClosed(t *testing.T) {
	bin := buildGeminised(t)
	nodeHome := t.TempDir()
	clientHome := t.TempDir()

	// Initialize node and client homes with compiled geminised init.
	initNode := exec.Command(bin, "init", "--no-owner-key")
	initNode.Env = isolatedEnv(nodeHome)
	if out, err := initNode.CombinedOutput(); err != nil {
		t.Fatalf("geminised init node failed: %v\n%s", err, out)
	}
	initClient := exec.Command(bin, "init")
	initClient.Env = isolatedEnv(clientHome)
	if out, err := initClient.CombinedOutput(); err != nil {
		t.Fatalf("geminised init client failed: %v\n%s", err, out)
	}

	clientPubPath := filepath.Join(clientHome, "p2p", "identity.pub.json")
	clientPubRaw, err := os.ReadFile(clientPubPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nodeHome, "p2p", "authorized_clients", "chrome.pub.json"), clientPubRaw, 0o644); err != nil {
		t.Fatal(err)
	}

	ownerPriv, err := p2p.LoadOwnerPrivateKey(filepath.Join(clientHome, profile.HumanKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	ownerPubHex := hex.EncodeToString(ownerPriv.Public().(ed25519.PublicKey))
	if err := os.WriteFile(filepath.Join(nodeHome, "p2p", "owner.pub"), []byte(ownerPubHex+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	nodePubPath := filepath.Join(nodeHome, "p2p", "identity.pub.json")
	nodePub, err := p2p.LoadPeerPublic(nodePubPath)
	if err != nil {
		t.Fatal(err)
	}
	clientID, err := p2pcrypto.LoadIdentity(filepath.Join(clientHome, "p2p", "identity.key"))
	if err != nil {
		t.Fatal(err)
	}

	// Start compiled geminised node with loopback tailscale mode=system and zero key flags
	// so default identity.key, authorized_clients/*.pub.json, owner.pub, and serve-loop are exercised.
	nodeCmd := exec.Command(bin, "node", "--listen", "tailscale:mode=system,addr=127.0.0.1:0")
	nodeCmd.Env = isolatedEnv(nodeHome)
	nodeStdout, err := nodeCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var nodeStderr bytes.Buffer
	nodeCmd.Stderr = &nodeStderr
	if err := nodeCmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nodeCmd.Process.Kill(); _ = nodeCmd.Wait() }()

	readyLine, err := bufio.NewReader(nodeStdout).ReadString('\n')
	if err != nil {
		t.Fatalf("read READY line failed: %v (stderr=%s)", err, nodeStderr.String())
	}
	fields := strings.Fields(readyLine)
	if len(fields) != 3 || fields[0] != "READY" || fields[1] != "TAILSCALE-SYSTEM" {
		t.Fatalf("unexpected READY line: %q", readyLine)
	}
	tsAddr := fields[2]

	// 1. Valid compiled geminised dial --tailscale PQ turn.
	dialCmd := exec.Command(bin, "dial",
		"--identity", filepath.Join(clientHome, "p2p", "identity.key"),
		"--peer-pub", nodePubPath,
		"--owner-key", filepath.Join(clientHome, profile.HumanKeyFile),
		"--tailscale", tsAddr,
		"--session", "ts-e2e-1",
		"--prompt", "TAILSCALE_SYSTEM_OK",
	)
	dialCmd.Env = isolatedEnv(clientHome)
	dialOut, err := dialCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("geminised dial --tailscale failed: %v\n%s\nnodeStderr=%s", err, dialOut, nodeStderr.String())
	}
	if !strings.Contains(string(dialOut), "ACK:ts-e2e-1:TAILSCALE_SYSTEM_OK") {
		t.Fatalf("unexpected tailscale dial output: %q", string(dialOut))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 2. Second valid turn via Go DialTransport verifies continuous serve loop + PathUnknown truth on raw loopback.
	fc, tier, err := p2p.DialTransport(ctx, p2p.TransportSpec{
		Driver: "tailscale",
		Mode:   "system",
		Addr:   tsAddr,
	}, p2p.DialContext{LocalID: clientID, RemotePub: nodePub})
	if err != nil {
		t.Fatalf("DialTransport turn 2: %v", err)
	}
	rep, ok := p2p.BearerPathReport(fc)
	if !ok || rep.Kind != p2p.PathUnknown {
		_ = fc.Close()
		t.Fatalf("expected PathUnknown on raw loopback, got ok=%v rep=%+v", ok, rep)
	}
	ep, err := p2p.DialSession(ctx, fc, clientID, nodePub, tier, nil)
	if err != nil {
		_ = fc.Close()
		t.Fatalf("DialSession turn 2: %v", err)
	}
	got2, err := ep.SendPromptAndRecv(ctx, ownerPriv, p2pwire.PromptEnvelope{
		SessionID: "ts-e2e-2",
		TurnNonce: "n2",
		Runtime:   "hermes",
		CWD:       ".",
		Payload:   "SERVE_LOOP_OK",
		Timestamp: time.Now().Unix(),
	}, nil)
	_ = fc.Close()
	if err != nil || got2 != "ACK:ts-e2e-2:SERVE_LOOP_OK" {
		t.Fatalf("turn 2 got=%q err=%v", got2, err)
	}

	// 3. Negative: unallowlisted client identity must fail closed at Layer 2 handshake.
	rogueID, err := p2pcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	rogueFC, rogueTier, err := p2p.DialTransport(ctx, p2p.TransportSpec{
		Driver: "tailscale",
		Mode:   "system",
		Addr:   tsAddr,
	}, p2p.DialContext{LocalID: rogueID, RemotePub: nodePub})
	if err != nil {
		t.Fatalf("rogue DialTransport: %v", err)
	}
	negCtx, negCancel := context.WithTimeout(ctx, 3*time.Second)
	_, rogueErr := p2p.DialSession(negCtx, rogueFC, rogueID, nodePub, rogueTier, nil)
	negCancel()
	_ = rogueFC.Close()
	if rogueErr == nil {
		t.Fatal("expected unallowlisted client handshake to fail closed")
	}

	// 4. Negative: forged owner signing key must fail closed at Layer 3.
	_, forgedOwnerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	forgedFC, forgedTier, err := p2p.DialTransport(ctx, p2p.TransportSpec{
		Driver: "tailscale",
		Mode:   "system",
		Addr:   tsAddr,
	}, p2p.DialContext{LocalID: clientID, RemotePub: nodePub})
	if err != nil {
		t.Fatalf("forged DialTransport: %v", err)
	}
	forgedEP, err := p2p.DialSession(ctx, forgedFC, clientID, nodePub, forgedTier, nil)
	if err != nil {
		_ = forgedFC.Close()
		t.Fatalf("forged DialSession: %v", err)
	}
	fCtx, fCancel := context.WithTimeout(ctx, 3*time.Second)
	forgedReply, forgedErr := forgedEP.SendPromptAndRecv(fCtx, forgedOwnerPriv, p2pwire.PromptEnvelope{
		SessionID: "ts-forged",
		TurnNonce: "nf1",
		Runtime:   "hermes",
		CWD:       ".",
		Payload:   "SHOULD_REJECT",
		Timestamp: time.Now().Unix(),
	}, nil)
	fCancel()
	_ = forgedFC.Close()
	if forgedErr == nil || strings.Contains(forgedReply, "ACK:") {
		t.Fatalf("expected forged owner key rejection, got reply=%q err=%v", forgedReply, forgedErr)
	}

	// 5. Negative: cross-peer A4 prompt redirection (signed by real owner for Peer B, sent to Peer A).
	otherPeerID, err := p2pcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	a4FC, a4Tier, err := p2p.DialTransport(ctx, p2p.TransportSpec{
		Driver: "tailscale",
		Mode:   "system",
		Addr:   tsAddr,
	}, p2p.DialContext{LocalID: clientID, RemotePub: nodePub})
	if err != nil {
		t.Fatalf("a4 DialTransport: %v", err)
	}
	a4EP, err := p2p.DialSession(ctx, a4FC, clientID, nodePub, a4Tier, nil)
	if err != nil {
		_ = a4FC.Close()
		t.Fatalf("a4 DialSession: %v", err)
	}
	redirectedPrompt, err := p2pwire.SignPrompt(ownerPriv, otherPeerID.SignPub, p2pwire.PromptEnvelope{
		SessionID: "ts-a4-redirect",
		TurnNonce: "na4",
		Runtime:   "hermes",
		CWD:       ".",
		Payload:   "REDIRECTED_TO_WRONG_PEER",
		Timestamp: time.Now().Unix(),
	})
	if err != nil {
		_ = a4FC.Close()
		t.Fatal(err)
	}
	redirectedRaw, err := p2pwire.MarshalJSON(redirectedPrompt)
	if err != nil {
		_ = a4FC.Close()
		t.Fatal(err)
	}
	if err := a4EP.SendEncrypted(ctx, p2pwire.StreamInteractive, p2pcrypto.FrameKindData, redirectedRaw); err != nil {
		_ = a4FC.Close()
		t.Fatalf("SendEncrypted redirected prompt: %v", err)
	}
	a4Ctx, a4Cancel := context.WithTimeout(ctx, 2*time.Second)
	a4Resp, a4Err := a4EP.RecvEncrypted(a4Ctx)
	a4Cancel()
	_ = a4FC.Close()
	if a4Err == nil {
		t.Fatalf("expected node to reject A4 redirected prompt fail-closed, got frame: %s", string(a4Resp.Payload))
	}

	// 6. Post-attack liveness: valid client + owner still completes a turn cleanly.
	liveFC, liveTier, err := p2p.DialTransport(ctx, p2p.TransportSpec{
		Driver: "tailscale",
		Mode:   "system",
		Addr:   tsAddr,
	}, p2p.DialContext{LocalID: clientID, RemotePub: nodePub})
	if err != nil {
		t.Fatalf("post-attack DialTransport: %v", err)
	}
	defer func() { _ = liveFC.Close() }()
	liveEP, err := p2p.DialSession(ctx, liveFC, clientID, nodePub, liveTier, nil)
	if err != nil {
		t.Fatalf("post-attack DialSession: %v", err)
	}
	got3, err := liveEP.SendPromptAndRecv(ctx, ownerPriv, p2pwire.PromptEnvelope{
		SessionID: "ts-e2e-3",
		TurnNonce: "n3",
		Runtime:   "hermes",
		CWD:       ".",
		Payload:   "ALIVE_AFTER_ATTACKS",
		Timestamp: time.Now().Unix(),
	}, nil)
	if err != nil || got3 != "ACK:ts-e2e-3:ALIVE_AFTER_ATTACKS" {
		t.Fatalf("post-attack turn got=%q err=%v", got3, err)
	}
}
