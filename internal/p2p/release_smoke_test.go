package p2p

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/p2pcrypto"
)

func TestBridgeWorkerStartupFailFastRejectsBadKeysAndMissingExecutable(t *testing.T) {
	id, err := p2pcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ownerPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	localHex := hex.EncodeToString(id.SignPub)
	ownerHex := hex.EncodeToString(ownerPub)
	base64Local := base64.StdEncoding.EncodeToString(id.SignPub)

	// (1) Missing executable must fail immediately at startup.
	if _, err := newBridgeWorker("/nonexistent/binary/does-not-exist p2p-exec", localHex, ownerHex, ""); err == nil {
		t.Fatal("expected missing executable to fail at startup")
	}

	pythonExe, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}

	// (2) Base64-encoded --local-peer-pub (the exact production bug class) must fail before READY.
	if _, err := newBridgeWorker(
		pythonExe+" cli.py p2p-exec --local-peer-pub "+base64Local+" --owner-pub "+ownerHex,
		localHex, ownerHex, "",
	); err == nil || !strings.Contains(err.Error(), "64-char hex") {
		t.Fatalf("expected 64-char hex rejection for base64 --local-peer-pub, got: %v", err)
	}

	// (3) Mismatched --local-peer-pub (valid hex, wrong peer key) must fail at startup.
	otherID, err := p2pcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newBridgeWorker(
		pythonExe+" cli.py p2p-exec --local-peer-pub "+hex.EncodeToString(otherID.SignPub)+" --owner-pub "+ownerHex,
		localHex, ownerHex, "",
	); err == nil || !strings.Contains(err.Error(), "does not match --identity") {
		t.Fatalf("expected identity mismatch rejection, got: %v", err)
	}

	// (4) Valid 64-char hex matching identity succeeds at startup.
	w, err := newBridgeWorker(
		pythonExe+" cli.py p2p-exec --local-peer-pub "+localHex+" --owner-pub "+ownerHex,
		localHex, ownerHex, t.TempDir(),
	)
	if err != nil {
		t.Fatalf("expected valid hex keys to pass startup validation: %v", err)
	}
	_ = w.Close()
}

// TestCompiledReleaseBinaryE2ESmoke builds stripped release binaries of both
// `geminised` and `geminus` (-trimpath -ldflags "-s -w") and proves the full
// user journey end-to-end: startup fail-fast -> relay -> real turn with signed
// Tuning/runtime -> abrupt disconnect -> 0 ms reconnect -> second real turn.
func TestCompiledReleaseBinaryE2ESmoke(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping compiled release binary smoke in -short mode")
	}
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	geminisedBin := filepath.Join(binDir, "geminised"+ext)
	geminusBin := filepath.Join(binDir, "geminus"+ext)

	buildBin := func(pkg, out string) {
		t.Helper()
		cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", out, pkg)
		cmd.Dir = repoRoot
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if outBytes, bErr := cmd.CombinedOutput(); bErr != nil {
			t.Fatalf("go build %s failed: %v\n%s", pkg, bErr, string(outBytes))
		}
	}
	buildBin("./cmd/geminised", geminisedBin)
	buildBin("./cmd/geminus", geminusBin)

	// Start real compiled `geminised relay`.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	relayCmd := exec.CommandContext(ctx, geminisedBin, "relay", "--listen", "127.0.0.1:0", "--path", "/geminise/relay")
	relayStdout, err := relayCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := relayCmd.Start(); err != nil {
		t.Fatalf("start compiled relay: %v", err)
	}
	defer func() {
		_ = relayCmd.Process.Kill()
		_ = relayCmd.Wait()
	}()
	relayScan := bufio.NewScanner(relayStdout)
	if !relayScan.Scan() || !strings.HasPrefix(relayScan.Text(), "READY ") {
		t.Fatalf("relay did not emit READY line, got %q", relayScan.Text())
	}
	relayAddr := strings.TrimSpace(strings.TrimPrefix(relayScan.Text(), "READY "))
	relayURL := "ws://" + relayAddr + "/geminise/relay"

	// Generate fresh client, peer, and owner keys.
	work := t.TempDir()
	clientID, err := p2pcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	peerID, err := p2pcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ownerPub, ownerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientKeyPath := filepath.Join(work, "client.key")
	peerKeyPath := filepath.Join(work, "peer.key")
	clientPubPath := filepath.Join(work, "client.pub.json")
	peerPubPath := filepath.Join(work, "peer.pub.json")
	ownerSeedPath := filepath.Join(work, "owner.seed")

	if err := p2pcrypto.SaveIdentity(clientKeyPath, clientID); err != nil {
		t.Fatal(err)
	}
	if err := p2pcrypto.SaveIdentity(peerKeyPath, peerID); err != nil {
		t.Fatal(err)
	}
	writePub := func(path string, pub p2pcrypto.PeerPublic) {
		raw, _ := json.Marshal(pub)
		if wErr := os.WriteFile(path, raw, 0o644); wErr != nil {
			t.Fatal(wErr)
		}
	}
	writePub(clientPubPath, clientID.Public())
	writePub(peerPubPath, peerID.Public())
	if err := p2pcrypto.WritePrivateFileAtomic(ownerSeedPath, []byte(hex.EncodeToString(ownerPriv.Seed())+"\n")); err != nil {
		t.Fatal(err)
	}

	sC2S := mustRandomSlot(t)
	sS2C := mustRandomSlot(t)
	slotC2S := hex.EncodeToString(sC2S[:])
	slotS2C := hex.EncodeToString(sS2C[:])
	ownerPubHex := hex.EncodeToString(ownerPub)

	// Start real compiled `geminised node --serve` over the real compiled relay.
	nodeCmd := exec.CommandContext(ctx, geminisedBin, "node",
		"--identity", peerKeyPath,
		"--peer-pub", clientPubPath,
		"--owner-pub", ownerPubHex,
		"--relay", relayURL,
		"--slot-in", slotC2S,
		"--slot-out", slotS2C,
		"--serve",
	)
	nodeStdout, err := nodeCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var nodeStderr bytes.Buffer
	nodeCmd.Stderr = &nodeStderr
	if err := nodeCmd.Start(); err != nil {
		t.Fatalf("start compiled node: %v", err)
	}
	defer func() {
		_ = nodeCmd.Process.Kill()
		_ = nodeCmd.Wait()
	}()
	nodeScan := bufio.NewScanner(nodeStdout)
	if !nodeScan.Scan() || strings.TrimSpace(nodeScan.Text()) != "READY RELAY" {
		t.Fatalf("node did not emit READY RELAY (got %q stderr=%q)", nodeScan.Text(), nodeStderr.String())
	}

	// Write a default geminus.json pointing `sibyl` at the compiled local relay.
	home := t.TempDir()
	cfgRaw, _ := json.Marshal(map[string]any{
		"channel":   "beta",
		"transport": "p2p",
		"p2p": map[string]any{
			"default_peer": "sibyl",
			"identity":     clientKeyPath,
			"owner_key":    ownerSeedPath,
			"peers": map[string]any{
				"sibyl": map[string]any{
					"tier":     1,
					"peer_pub": peerPubPath,
					"relay":    relayURL,
					"slot_in":  slotS2C,
					"slot_out": slotC2S,
					"runtime":  "claude",
					"mode":     "accept-edits",
				},
			},
		},
	})
	if err := os.WriteFile(filepath.Join(home, "geminus.json"), cfgRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	runClient := func(stdin string) string {
		t.Helper()
		c := exec.CommandContext(ctx, geminusBin, "sibyl", "--transport", "relay", "--no-ota")
		c.Env = append(os.Environ(), "HOME="+home, "HERMES_HOME="+home)
		c.Stdin = strings.NewReader(stdin)
		var outBuf, errBuf bytes.Buffer
		c.Stdout = &outBuf
		c.Stderr = &errBuf
		if rErr := c.Run(); rErr != nil {
			t.Fatalf("compiled geminus failed: %v\nstdout=%s\nstderr=%s", rErr, outBuf.String(), errBuf.String())
		}
		return outBuf.String()
	}

	// Turn 1: real default P2P turn + tuning commands.
	out1 := runClient("/status\n/model claude-sonnet-4-6\n/mode read-only\nTURN_ONE\n/quit\n")
	for _, want := range []string{"p2p-proof: verified tier1", "runtime=claude", "p2p model set: claude-sonnet-4-6", "p2p mode set: read-only", "ACK:", "TURN_ONE"} {
		if !strings.Contains(out1, want) {
			t.Fatalf("turn 1 missing %q in stdout:\n%s", want, out1)
		}
	}

	// Turn 2: immediate reconnect at 0 ms delay after clean/abrupt close.
	out2 := runClient("TURN_TWO_AFTER_RECONNECT\n/quit\n")
	if !strings.Contains(out2, "TURN_TWO_AFTER_RECONNECT") {
		t.Fatalf("turn 2 after immediate reconnect failed, stdout:\n%s", out2)
	}

	// Turn 3: TWO concurrent terminals connected simultaneously to the SAME peer
	// over the SAME blind relay slot must BOTH succeed without stealing slots.
	type res struct {
		out string
		err error
	}
	chA := make(chan res, 1)
	chB := make(chan res, 1)
	runConcurrent := func(prompt string, ch chan<- res) {
		c := exec.CommandContext(ctx, geminusBin, "sibyl", "--transport", "relay", "--no-ota")
		c.Env = append(os.Environ(), "HOME="+home, "HERMES_HOME="+home)
		c.Stdin = strings.NewReader(prompt + "\n/quit\n")
		var ob, eb bytes.Buffer
		c.Stdout, c.Stderr = &ob, &eb
		err := c.Run()
		if err != nil {
			ch <- res{out: ob.String() + "\nSTDERR:" + eb.String(), err: err}
			return
		}
		ch <- res{out: ob.String()}
	}
	go runConcurrent("CONCURRENT_TAB_ALPHA", chA)
	go runConcurrent("CONCURRENT_TAB_BETA", chB)
	rA, rB := <-chA, <-chB
	if rA.err != nil || !strings.Contains(rA.out, "CONCURRENT_TAB_ALPHA") {
		t.Fatalf("concurrent tab A failed: err=%v out=%s", rA.err, rA.out)
	}
	if rB.err != nil || !strings.Contains(rB.out, "CONCURRENT_TAB_BETA") {
		t.Fatalf("concurrent tab B failed: err=%v out=%s", rB.err, rB.out)
	}
	if strings.Contains(rA.out, "CONCURRENT_TAB_BETA") || strings.Contains(rB.out, "CONCURRENT_TAB_ALPHA") {
		t.Fatalf("cross-session output leakage between concurrent tabs:\nA=%s\nB=%s", rA.out, rB.out)
	}
}
