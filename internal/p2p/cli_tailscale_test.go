package p2p

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/p2pcrypto"
	"github.com/SIDECHANNEL1/geminus/internal/p2pwire"
	"github.com/SIDECHANNEL1/geminus/internal/profile"
)

func TestTailscaleCLINodeDefaultListenerAndKeyResolution(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HERMES_HOME", home)
	t.Setenv("HOME", home)

	// Initialize default node identity at <HERMES_HOME>/p2p/identity.key.
	var initOut, initErr bytes.Buffer
	if code := RunCLI(context.Background(), []string{"init", "--no-owner-key"}, &initOut, &initErr); code != 0 {
		t.Fatalf("init failed (%d): %s", code, initErr.String())
	}
	nodePub, err := LoadPeerPublic(filepath.Join(home, "p2p", "identity.pub.json"))
	if err != nil {
		t.Fatalf("load node identity.pub.json: %v", err)
	}

	// Generate two allowlisted clients under <HERMES_HOME>/p2p/authorized_clients/*.pub.json.
	client1, err := p2pcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	client2, err := p2pcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	authDir := filepath.Join(home, "p2p", "authorized_clients")
	if err := writePublicBundleAtomic(filepath.Join(authDir, "alpha.pub.json"), client1.Public()); err != nil {
		t.Fatal(err)
	}
	if err := writePublicBundleAtomic(filepath.Join(authDir, "beta.pub.json"), client2.Public()); err != nil {
		t.Fatal(err)
	}

	// Configure two owner pubkeys in <HERMES_HOME>/geminise.json (string + list).
	owner1Pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	owner2Pub, owner2Priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	geminiseDoc := map[string]any{
		"human_pubkeys": map[string]any{
			"alice": hex.EncodeToString(owner1Pub),
			"bob":   []string{hex.EncodeToString(owner2Pub)},
		},
	}
	geminiseRaw, err := json.MarshalIndent(geminiseDoc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "geminise.json"), geminiseRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Fake Tailscale inspector reporting a single verified host Tailscale IP.
	hostTSIP := netip.MustParseAddr("100.101.102.103")
	src := &fakeTailscaleStatusSource{
		status: &TailscaleStatus{
			BackendState: "Running",
			TailscaleIPs: []netip.Addr{hostTSIP},
			Self: &TailscalePeerStatus{
				HostName:     "mirai",
				DNSName:      "mirai.tail1234.ts.net.",
				TailscaleIPs: []netip.Addr{hostTSIP},
				Online:       true,
			},
		},
	}
	restoreIns := SetSystemTailscaleInspector(NewTailscaleInspector(src))
	defer restoreIns()

	// Redirect Tailscale IP bind to a real loopback socket while preserving the
	// reported bound IP so the system bind guard verifies 100.101.102.103:8653.
	var (
		mu          sync.Mutex
		boundAddrs  []string
		actualDial  string
		origListen  = tailscaleSystemListenTCP
	)
	tailscaleSystemListenTCP = func(_ context.Context, network, address string) (net.Listener, error) {
		host, _, splitErr := net.SplitHostPort(address)
		if splitErr != nil {
			return nil, splitErr
		}
		rawLn, lerr := net.Listen(network, "127.0.0.1:0")
		if lerr != nil {
			return nil, lerr
		}
		mu.Lock()
		boundAddrs = append(boundAddrs, address)
		actualDial = rawLn.Addr().String()
		mu.Unlock()
		return &fakeBoundTCPListener{
			Listener: rawLn,
			fakeAddr: &net.TCPAddr{IP: net.ParseIP(host), Port: DefaultTailscalePort},
		}, nil
	}
	t.Cleanup(func() { tailscaleSystemListenTCP = origListen })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	nodeCtx, nodeCancel := context.WithCancel(ctx)
	defer nodeCancel()

	var readyBuf bytes.Buffer
	readyCh := make(chan string, 4)
	readyWriter := &lineNotifyWriter{buf: &readyBuf, ch: readyCh}
	var nodeStderr bytes.Buffer

	nodeDone := make(chan int, 1)
	go func() {
		// Zero flags: must default to tailscale mode=system :8653, --serve on,
		// <HERMES_HOME>/p2p/identity.key, authorized_clients/*.pub.json, and geminise.json human_pubkeys.
		nodeDone <- RunCLI(nodeCtx, []string{"node"}, readyWriter, &nodeStderr)
	}()

	var readyLine string
	select {
	case readyLine = <-readyCh:
	case code := <-nodeDone:
		t.Fatalf("node exited early (code=%d): %s", code, nodeStderr.String())
	case <-ctx.Done():
		t.Fatalf("timed out waiting for default node READY line (stderr=%s)", nodeStderr.String())
	}

	if readyLine != "READY TAILSCALE-SYSTEM 100.101.102.103:8653" {
		t.Fatalf("ready line = %q, want %q", readyLine, "READY TAILSCALE-SYSTEM 100.101.102.103:8653")
	}

	mu.Lock()
	gotBinds := append([]string(nil), boundAddrs...)
	dialAddr := actualDial
	mu.Unlock()
	if !reflect.DeepEqual(gotBinds, []string{"100.101.102.103:8653"}) {
		t.Fatalf("boundAddrs = %v, want [100.101.102.103:8653]", gotBinds)
	}

	// Dial the underlying loopback listener using client2 and owner2Priv.
	fc, dialTier, err := DialTransport(ctx, TransportSpec{
		Driver: "tailscale",
		Mode:   "system",
		Addr:   dialAddr,
	}, DialContext{LocalID: client2, RemotePub: nodePub})
	if err != nil {
		t.Fatalf("DialTransport: %v", err)
	}
	defer func() { _ = fc.Close() }()

	ep, err := DialSession(ctx, fc, client2, nodePub, dialTier, nil)
	if err != nil {
		t.Fatalf("DialSession: %v", err)
	}
	got, err := ep.SendPromptAndRecv(ctx, owner2Priv, p2pwire.PromptEnvelope{
		SessionID: "zero-flag-1",
		TurnNonce: "n1",
		Runtime:   "hermes",
		CWD:       ".",
		Payload:   "PING",
		Timestamp: time.Now().Unix(),
	}, nil)
	if err != nil || got != "ACK:zero-flag-1:PING" {
		t.Fatalf("SendPromptAndRecv got=%q err=%v", got, err)
	}

	nodeCancel()
	if code := <-nodeDone; code != 0 {
		t.Fatalf("node exit code = %d, stderr=%s", code, nodeStderr.String())
	}

	// Verify owner.pub fallback when geminise.json is removed.
	if err := os.Remove(filepath.Join(home, "geminise.json")); err != nil {
		t.Fatal(err)
	}
	ownerPubContent := "# primary owner key\n" + hex.EncodeToString(owner1Pub) + "\n"
	if err := os.WriteFile(filepath.Join(home, "p2p", "owner.pub"), []byte(ownerPubContent), 0o644); err != nil {
		t.Fatal(err)
	}
	pubs, err := resolveNodeOwnerPubs(nil)
	if err != nil {
		t.Fatalf("resolveNodeOwnerPubs(owner.pub fallback): %v", err)
	}
	if len(pubs) != 1 || !bytes.Equal(pubs[0], owner1Pub) {
		t.Fatalf("resolveNodeOwnerPubs = %x, want %x", pubs, owner1Pub)
	}
}

func TestTailscaleCLINodeMissingAndInvalidKeyFailClosed(t *testing.T) {
	runExpectFail := func(t *testing.T, args []string, wantSubstr string) {
		t.Helper()
		var out, errOut bytes.Buffer
		code := RunCLI(context.Background(), args, &out, &errOut)
		if code == 0 {
			t.Fatalf("expected non-zero exit for %v, got stdout=%q", args, out.String())
		}
		if wantSubstr != "" && !strings.Contains(errOut.String(), wantSubstr) {
			t.Fatalf("stderr = %q, want substring %q", errOut.String(), wantSubstr)
		}
	}

	t.Run("missing_identity", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HERMES_HOME", home)
		runExpectFail(t, []string{"node"}, "geminus p2p init")
	})

	t.Run("missing_authorized_clients", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HERMES_HOME", home)
		var out, errOut bytes.Buffer
		if code := RunCLI(context.Background(), []string{"init"}, &out, &errOut); code != 0 {
			t.Fatalf("init failed: %s", errOut.String())
		}
		runExpectFail(t, []string{"node"}, "authorized_clients")
	})

	t.Run("corrupt_authorized_client", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HERMES_HOME", home)
		var out, errOut bytes.Buffer
		if code := RunCLI(context.Background(), []string{"init"}, &out, &errOut); code != 0 {
			t.Fatalf("init failed: %s", errOut.String())
		}
		if err := os.WriteFile(filepath.Join(home, "p2p", "authorized_clients", "bad.pub.json"), []byte("{not-json"), 0o644); err != nil {
			t.Fatal(err)
		}
		runExpectFail(t, []string{"node"}, "invalid authorized client")
	})

	t.Run("missing_owner_pub", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HERMES_HOME", home)
		var out, errOut bytes.Buffer
		if code := RunCLI(context.Background(), []string{"init", "--no-owner-key"}, &out, &errOut); code != 0 {
			t.Fatalf("init failed: %s", errOut.String())
		}
		clientID, _ := p2pcrypto.GenerateIdentity()
		if err := writePublicBundleAtomic(filepath.Join(home, "p2p", "authorized_clients", "c1.pub.json"), clientID.Public()); err != nil {
			t.Fatal(err)
		}
		runExpectFail(t, []string{"node"}, "missing owner Ed25519 public key")
	})

	t.Run("malformed_geminise_human_pubkeys", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HERMES_HOME", home)
		var out, errOut bytes.Buffer
		if code := RunCLI(context.Background(), []string{"init"}, &out, &errOut); code != 0 {
			t.Fatalf("init failed: %s", errOut.String())
		}
		clientID, _ := p2pcrypto.GenerateIdentity()
		if err := writePublicBundleAtomic(filepath.Join(home, "p2p", "authorized_clients", "c1.pub.json"), clientID.Public()); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, "geminise.json"), []byte(`{"human_pubkeys":{"alice":"not-hex"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		runExpectFail(t, []string{"node"}, "human_pubkeys")
	})

	t.Run("malformed_owner_pub_file", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HERMES_HOME", home)
		var out, errOut bytes.Buffer
		if code := RunCLI(context.Background(), []string{"init"}, &out, &errOut); code != 0 {
			t.Fatalf("init failed: %s", errOut.String())
		}
		clientID, _ := p2pcrypto.GenerateIdentity()
		if err := writePublicBundleAtomic(filepath.Join(home, "p2p", "authorized_clients", "c1.pub.json"), clientID.Public()); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, "p2p", "owner.pub"), []byte("bad-hex\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runExpectFail(t, []string{"node"}, "owner.pub")
	})

	t.Run("tier2_never_defaults_to_tailscale", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HERMES_HOME", home)
		runExpectFail(t, []string{"node", "--tier", "2"}, "--tcp-listen")
	})
}

func TestCLIInitIdempotentAndPermissions(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HERMES_HOME", home)

	var out1, err1 bytes.Buffer
	if code := RunCLI(context.Background(), []string{"init"}, &out1, &err1); code != 0 {
		t.Fatalf("first init failed (%d): %s", code, err1.String())
	}

	p2pDir := filepath.Join(home, "p2p")
	peersDir := filepath.Join(p2pDir, "peers")
	authDir := filepath.Join(p2pDir, "authorized_clients")
	idPath := filepath.Join(p2pDir, "identity.key")
	pubPath := filepath.Join(p2pDir, "identity.pub.json")
	ownerPath := filepath.Join(home, profile.HumanKeyFile)

	if runtime.GOOS != "windows" {
		for _, dir := range []string{p2pDir, peersDir, authDir} {
			info, err := os.Stat(dir)
			if err != nil {
				t.Fatalf("stat %s: %v", dir, err)
			}
			if info.Mode().Perm() != 0o700 {
				t.Fatalf("dir %s perm = %04o, want 0700", dir, info.Mode().Perm())
			}
		}
		for _, priv := range []string{idPath, ownerPath} {
			info, err := os.Stat(priv)
			if err != nil {
				t.Fatalf("stat %s: %v", priv, err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("file %s perm = %04o, want 0600", priv, info.Mode().Perm())
			}
		}
		pubInfo, err := os.Stat(pubPath)
		if err != nil {
			t.Fatalf("stat %s: %v", pubPath, err)
		}
		if pubInfo.Mode().Perm() != 0o644 {
			t.Fatalf("file %s perm = %04o, want 0644", pubPath, pubInfo.Mode().Perm())
		}
	}

	pub, err := LoadPeerPublic(pubPath)
	if err != nil {
		t.Fatalf("LoadPeerPublic: %v", err)
	}
	fp := pub.Fingerprint()
	wantFP := "sha256:" + hex.EncodeToString(fp[:])
	if !strings.Contains(out1.String(), pubPath) || !strings.Contains(out1.String(), wantFP) {
		t.Fatalf("init output missing pubPath or fingerprint %q:\n%s", wantFP, out1.String())
	}

	idBytesBefore, err := os.ReadFile(idPath)
	if err != nil {
		t.Fatal(err)
	}
	pubBytesBefore, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	ownerBytesBefore, err := os.ReadFile(ownerPath)
	if err != nil {
		t.Fatal(err)
	}

	// Second init must be idempotent and never overwrite existing keys.
	var out2, err2 bytes.Buffer
	if code := RunCLI(context.Background(), []string{"init"}, &out2, &err2); code != 0 {
		t.Fatalf("second init failed (%d): %s", code, err2.String())
	}
	if !strings.Contains(out2.String(), wantFP) {
		t.Fatalf("second init output missing fingerprint %q:\n%s", wantFP, out2.String())
	}
	idBytesAfter, _ := os.ReadFile(idPath)
	pubBytesAfter, _ := os.ReadFile(pubPath)
	ownerBytesAfter, _ := os.ReadFile(ownerPath)
	if !bytes.Equal(idBytesBefore, idBytesAfter) || !bytes.Equal(pubBytesBefore, pubBytesAfter) || !bytes.Equal(ownerBytesBefore, ownerBytesAfter) {
		t.Fatal("second init modified existing key files")
	}

	// --no-owner-key omits geminus_human.key.
	homeNoOwner := t.TempDir()
	var out3, err3 bytes.Buffer
	if code := RunCLI(context.Background(), []string{"init", "--home", homeNoOwner, "--no-owner-key"}, &out3, &err3); code != 0 {
		t.Fatalf("init --no-owner-key failed (%d): %s", code, err3.String())
	}
	if _, err := os.Stat(filepath.Join(homeNoOwner, profile.HumanKeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no geminus_human.key with --no-owner-key, stat err=%v", err)
	}

	// Weakening permissions on existing identity.key must fail closed.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(idPath, 0o644); err != nil {
			t.Fatal(err)
		}
		var badOut, badErr bytes.Buffer
		if code := RunCLI(context.Background(), []string{"init"}, &badOut, &badErr); code == 0 {
			t.Fatal("expected init to fail closed on 0644 identity.key")
		}
		_ = os.Chmod(idPath, 0o600)
	}

	// Mismatched identity.pub.json must fail closed without overwriting.
	otherID, _ := p2pcrypto.GenerateIdentity()
	if err := writePublicBundleAtomic(pubPath, otherID.Public()); err != nil {
		t.Fatal(err)
	}
	var mismatchOut, mismatchErr bytes.Buffer
	if code := RunCLI(context.Background(), []string{"init"}, &mismatchOut, &mismatchErr); code == 0 {
		t.Fatal("expected init to fail closed on mismatched identity.pub.json")
	}
	if !strings.Contains(mismatchErr.String(), "refusing to overwrite") {
		t.Fatalf("unexpected mismatch stderr: %q", mismatchErr.String())
	}

	// Orphaned identity.pub.json without identity.key must fail closed.
	orphanHome := t.TempDir()
	if err := os.MkdirAll(filepath.Join(orphanHome, "p2p"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writePublicBundleAtomic(filepath.Join(orphanHome, "p2p", "identity.pub.json"), otherID.Public()); err != nil {
		t.Fatal(err)
	}
	var orphanOut, orphanErr bytes.Buffer
	if code := RunCLI(context.Background(), []string{"init", "--home", orphanHome}, &orphanOut, &orphanErr); code == 0 {
		t.Fatal("expected init to fail closed when identity.pub.json exists without identity.key")
	}
}

func TestCLITrustValidationAndAtomicWrite(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HERMES_HOME", home)

	peerID, err := p2pcrypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	srcPub := filepath.Join(t.TempDir(), "mirai-src.pub.json")
	if err := writePublicBundleAtomic(srcPub, peerID.Public()); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	if code := RunCLI(context.Background(), []string{"trust", "mirai", srcPub}, &out, &errOut); code != 0 {
		t.Fatalf("trust failed (%d): %s", code, errOut.String())
	}

	dstPub := filepath.Join(home, "p2p", "peers", "mirai.pub.json")
	loaded, err := LoadPeerPublic(dstPub)
	if err != nil {
		t.Fatalf("LoadPeerPublic(%s): %v", dstPub, err)
	}
	if !loaded.Equal(peerID.Public()) {
		t.Fatal("trusted peer bundle mismatch")
	}
	fp := peerID.Public().Fingerprint()
	wantFP := "sha256:" + hex.EncodeToString(fp[:])
	if !strings.Contains(out.String(), wantFP) || !strings.Contains(out.String(), dstPub) {
		t.Fatalf("trust output missing path or fingerprint %q:\n%s", wantFP, out.String())
	}

	// Unsafe peer names must be rejected without writing files.
	unsafeNames := []string{"", ".", "..", "../evil", "a/b", `a\b`, "peer..x", ".hidden", "trailing.", "bad name", "c:drive"}
	for _, bad := range unsafeNames {
		if isValidTrustPeerName(bad) {
			t.Fatalf("isValidTrustPeerName(%q) = true, want false", bad)
		}
		var bOut, bErr bytes.Buffer
		if code := RunCLI(context.Background(), []string{"trust", bad, srcPub}, &bOut, &bErr); code == 0 {
			t.Fatalf("trust %q unexpectedly succeeded: %s", bad, bOut.String())
		}
	}

	// Invalid JSON or invalid key lengths must fail closed.
	badJSON := filepath.Join(t.TempDir(), "bad.pub.json")
	if err := os.WriteFile(badJSON, []byte(`{"sign_pub":"AA=="}`), 0o644); err != nil {
		t.Fatal(err)
	}
	var badOut, badErr bytes.Buffer
	if code := RunCLI(context.Background(), []string{"trust", "badpeer", badJSON}, &badOut, &badErr); code == 0 {
		t.Fatal("expected trust to fail closed on invalid PeerPublic JSON")
	}
	if _, err := os.Stat(filepath.Join(home, "p2p", "peers", "badpeer.pub.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid bundle created destination file: err=%v", err)
	}

	// Symlink destination must be rejected fail-closed on non-Windows.
	if runtime.GOOS != "windows" {
		symTarget := filepath.Join(home, "p2p", "peers", "sym.pub.json")
		if err := os.Symlink(filepath.Join(t.TempDir(), "decoy"), symTarget); err != nil {
			t.Fatal(err)
		}
		var sOut, sErr bytes.Buffer
		if code := RunCLI(context.Background(), []string{"trust", "sym", srcPub}, &sOut, &sErr); code == 0 {
			t.Fatal("expected trust to reject symlink destination")
		}
	}
}

func TestCLIMigrateConfigDryRunAndApply(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HERMES_HOME", home)
	t.Setenv(profile.EnvLocalConfig, "")

	if err := os.MkdirAll(filepath.Join(home, "p2p", "peers"), 0o700); err != nil {
		t.Fatal(err)
	}
	miraiID, _ := p2pcrypto.GenerateIdentity()
	if err := writePublicBundleAtomic(filepath.Join(home, "p2p", "peers", "mirai.pub.json"), miraiID.Public()); err != nil {
		t.Fatal(err)
	}

	clawdTrue := true
	legacyCfg := profile.LocalConfig{
		Channel: "beta",
		Clawd:   &clawdTrue,
		P2P: &profile.LocalP2PConfig{
			Peers: map[string]profile.LocalP2PPeer{
				"mirai": {
					Relay:            "wss://sibyl.example/relay",
					SlotIn:           "aa",
					SlotOut:          "bb",
					DefaultTransport: "relay",
					Transports: map[string]profile.TransportRouteConfig{
						"tailscale": {
							Driver:   "tailscale",
							Mode:     "tsnet",
							StateDir: filepath.Join(home, "p2p", "tsnet", "mirai"),
							Addr:     "mirai:8653",
						},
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
	cfgPath := filepath.Join(home, profile.LocalConfigFile)
	if err := profile.SaveLocalConfigTo(cfgPath, legacyCfg); err != nil {
		t.Fatal(err)
	}
	origBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	// Mutual exclusion of --dry-run and --apply.
	var mxOut, mxErr bytes.Buffer
	if code := RunCLI(context.Background(), []string{"migrate-config", "--dry-run", "--apply"}, &mxOut, &mxErr); code == 0 {
		t.Fatal("expected error for --dry-run --apply together")
	}

	// Dry run leaves geminus.json untouched and creates no .bak.
	var dryOut, dryErr bytes.Buffer
	if code := RunCLI(context.Background(), []string{"migrate-config", "--dry-run"}, &dryOut, &dryErr); code != 0 {
		t.Fatalf("migrate-config --dry-run failed (%d): %s", code, dryErr.String())
	}
	if !strings.Contains(dryOut.String(), "status: dry-run") || !strings.Contains(dryOut.String(), "mirai") {
		t.Fatalf("unexpected dry-run output:\n%s", dryOut.String())
	}
	afterDryBytes, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(origBytes, afterDryBytes) {
		t.Fatal("dry-run modified geminus.json")
	}
	if _, err := os.Stat(cfgPath + ".bak"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry-run created backup file: err=%v", err)
	}

	// Apply writes 0600 .bak and cleans deprecated relay/tsnet fields while keeping UI + Tier 2.
	var applyOut, applyErr bytes.Buffer
	if code := RunCLI(context.Background(), []string{"migrate-config", "--apply"}, &applyOut, &applyErr); code != 0 {
		t.Fatalf("migrate-config --apply failed (%d): %s", code, applyErr.String())
	}
	if !strings.Contains(applyOut.String(), "status: applied") || !strings.Contains(applyOut.String(), cfgPath+".bak") {
		t.Fatalf("unexpected apply output:\n%s", applyOut.String())
	}

	bakBytes, err := os.ReadFile(cfgPath + ".bak")
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if !bytes.Equal(bakBytes, origBytes) {
		t.Fatal("backup contents do not match original geminus.json")
	}
	if runtime.GOOS != "windows" {
		for _, p := range []string{cfgPath, cfgPath + ".bak"} {
			info, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("%s perm = %04o, want 0600", p, info.Mode().Perm())
			}
		}
	}

	migrated, err := profile.LoadLocalConfigFrom(cfgPath)
	if err != nil {
		t.Fatalf("LoadLocalConfigFrom: %v", err)
	}
	if migrated.Channel != "beta" || migrated.Clawd == nil || !*migrated.Clawd {
		t.Fatalf("UI preferences lost after migration: %+v", migrated)
	}
	if migrated.P2P == nil {
		t.Fatal("expected P2P config preserved for Tier 2 anon peer")
	}
	if _, hasMirai := migrated.P2P.Peers["mirai"]; hasMirai {
		t.Fatalf("expected redundant mirai entry omitted after stripping relay/tsnet, got %+v", migrated.P2P.Peers["mirai"])
	}
	anon, hasAnon := migrated.P2P.Peers["anon"]
	if !hasAnon || anon.Tier != 2 || anon.Onion == "" {
		t.Fatalf("Tier 2 anon peer altered: %+v", anon)
	}

	// Second dry-run reports no migration needed.
	var dry2Out, dry2Err bytes.Buffer
	if code := RunCLI(context.Background(), []string{"migrate-config", "--dry-run"}, &dry2Out, &dry2Err); code != 0 {
		t.Fatalf("second dry-run failed (%d): %s", code, dry2Err.String())
	}
	if !strings.Contains(dry2Out.String(), "no migration needed") {
		t.Fatalf("expected no migration needed, got:\n%s", dry2Out.String())
	}
}

func TestCLITSNetLoginTTYGuardAndHook(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HERMES_HOME", home)

	origTTY := isInteractiveTTYFn
	origHook := interactiveTSNetLoginHook
	t.Cleanup(func() {
		isInteractiveTTYFn = origTTY
		interactiveTSNetLoginHook = origHook
	})

	// 1. Non-TTY stdout/stdin must refuse immediately without calling hook or emitting URLs.
	var hookCalled bool
	interactiveTSNetLoginHook = func(_ context.Context, _ tsnetInteractiveLoginConfig, _ io.Writer) error {
		hookCalled = true
		return nil
	}

	var out, errOut bytes.Buffer
	code := RunCLI(context.Background(), []string{"tsnet-login"}, &out, &errOut)
	if code == 0 {
		t.Fatalf("expected non-zero exit when stdout/stdin is not a TTY; stdout=%q", out.String())
	}
	if hookCalled {
		t.Fatal("interactiveTSNetLoginHook must never run when non-TTY")
	}
	if out.Len() != 0 {
		t.Fatalf("expected empty stdout on non-TTY refusal, got %q", out.String())
	}
	combined := strings.ToLower(out.String() + errOut.String())
	for _, bad := range []string{"http://", "https://", "login.tailscale.com", "tskey-"} {
		if strings.Contains(combined, bad) {
			t.Fatalf("non-TTY refusal leaked %q in %q", bad, combined)
		}
	}

	// 2. Simulated interactive TTY routes to hook with single-host <HERMES_HOME>/p2p/tsnet/host dir.
	isInteractiveTTYFn = func(_ *os.File, _ io.Writer) bool { return true }
	var captured tsnetInteractiveLoginConfig
	interactiveTSNetLoginHook = func(_ context.Context, cfg tsnetInteractiveLoginConfig, stdout io.Writer) error {
		captured = cfg
		_, _ = io.WriteString(stdout, "hook-invoked\n")
		return nil
	}

	var ttyOut, ttyErr bytes.Buffer
	if code := RunCLI(context.Background(), []string{"tsnet-login"}, &ttyOut, &ttyErr); code != 0 {
		t.Fatalf("simulated TTY tsnet-login failed (%d): %s", code, ttyErr.String())
	}
	wantDir, err := DefaultTSNetStateDir()
	if err != nil {
		t.Fatalf("DefaultTSNetStateDir: %v", err)
	}
	if captured.StateDir != wantDir {
		t.Fatalf("captured StateDir = %q, want %q", captured.StateDir, wantDir)
	}
	if captured.Hostname != DefaultTSNetHostname() {
		t.Fatalf("captured Hostname = %q, want %q", captured.Hostname, DefaultTSNetHostname())
	}

	// 3. Default hook wiring matches build tag (!notsnet vs notsnet).
	interactiveTSNetLoginHook = origHook
	if tsnetAvailable() {
		if interactiveTSNetLoginHook == nil {
			t.Fatal("expected non-nil interactiveTSNetLoginHook in !notsnet build")
		}
	} else {
		var nsOut, nsErr bytes.Buffer
		if code := RunCLI(context.Background(), []string{"tsnet-login"}, &nsOut, &nsErr); code == 0 {
			t.Fatal("expected non-zero exit in -tags notsnet build")
		}
		if !strings.Contains(nsErr.String(), "notsnet") {
			t.Fatalf("expected notsnet error message, got %q", nsErr.String())
		}
	}
}
