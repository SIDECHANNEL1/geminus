package p2p

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SIDECHANNEL1/geminus/internal/p2pcrypto"
	"github.com/SIDECHANNEL1/geminus/internal/p2pwire"
	"github.com/SIDECHANNEL1/geminus/internal/profile"
)

// RunCLI executes the P2P Privacy CLI subcommands shared by `geminus p2p` and `geminised`.
func RunCLI(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: p2p <init|trust|migrate-config|tsnet-login|keygen|owner-keygen|relay|node|dial|verify> [flags]")
		return 2
	}
	var err error
	switch args[0] {
	case "init":
		err = runCLIInit(args[1:], stdout)
	case "trust":
		err = runCLITrust(args[1:], stdout)
	case "migrate-config":
		err = runCLIMigrateConfig(args[1:], stdout)
	case "tsnet-login":
		err = runCLITSNetLogin(ctx, args[1:], stdout)
	case "keygen":
		err = runCLIKeygen(args[1:], stdout)
	case "owner-keygen":
		err = runCLIOwnerKeygen(args[1:], stdout)
	case "relay":
		err = runCLIRelay(ctx, args[1:], stdout)
	case "node":
		err = runCLINode(ctx, args[1:], stdout)
	case "dial":
		err = runCLIDial(ctx, args[1:], stdout)
	case "verify":
		err = RunSelfVerify(ctx, stdout)
	default:
		err = fmt.Errorf("unknown subcommand %q", args[0])
	}
	if err != nil {
		fmt.Fprintf(stderr, "p2p: %v\n", err)
		return 1
	}
	return 0
}

type repeatableFlag struct {
	flagName string
	values   []string
}

func (f *repeatableFlag) String() string { return strings.Join(f.values, ",") }

func (f *repeatableFlag) Set(v string) error {
	v = strings.TrimSpace(v)
	if v == "" {
		return fmt.Errorf("empty %s value", f.flagName)
	}
	f.values = append(f.values, v)
	return nil
}

func resolveCLIHermesHome(override string) (string, error) {
	if trimmed := strings.TrimSpace(override); trimmed != "" {
		return expandLeadingTilde(trimmed), nil
	}
	return defaultTSNetHermesHome()
}

func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, p2pcrypto.IdentityDirMode); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, p2pcrypto.IdentityDirMode); err != nil {
			return err
		}
	}
	return nil
}

func writePublicBundleAtomic(pubPath string, pub p2pcrypto.PeerPublic) error {
	pubJSON, err := json.MarshalIndent(pub, "", "  ")
	if err != nil {
		return err
	}
	pubJSON = append(pubJSON, '\n')
	tmp, err := stagePublicBundleTemp(pubPath, pubJSON)
	if err != nil {
		return err
	}
	renamed := false
	defer func() {
		if !renamed && tmp != "" {
			_ = os.Remove(tmp)
		}
	}()
	if info, err := os.Lstat(pubPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s must not be a symlink", pubPath)
		}
		if info.IsDir() {
			return fmt.Errorf("%s must not be a directory", pubPath)
		}
	}
	if err := os.Rename(tmp, pubPath); err != nil {
		return fmt.Errorf("install public key bundle %s: %w", pubPath, err)
	}
	renamed = true
	return nil
}

func isValidTrustPeerName(name string) bool {
	if name == "" || len(name) > 64 || name == "." || name == ".." {
		return false
	}
	if strings.Contains(name, "..") || strings.HasSuffix(name, ".") {
		return false
	}
	if strings.ContainsAny(name, "/\\\x00") || filepath.VolumeName(name) != "" || filepath.Base(name) != name {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 && !isAlphaNum {
			return false
		}
		if !isAlphaNum && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

func resolveNodeIdentity(idPathFlag string) (*p2pcrypto.PeerIdentity, error) {
	if trimmed := strings.TrimSpace(idPathFlag); trimmed != "" {
		return p2pcrypto.LoadIdentity(expandLeadingTilde(trimmed))
	}
	home, err := resolveCLIHermesHome("")
	if err != nil {
		return nil, fmt.Errorf("missing --identity and cannot resolve HERMES_HOME: %w", err)
	}
	defaultPath := filepath.Join(home, "p2p", "identity.key")
	id, err := p2pcrypto.LoadIdentity(defaultPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("missing node identity %s (pass --identity or run 'geminus p2p init'): %w", defaultPath, err)
		}
		return nil, err
	}
	return id, nil
}

func appendUniquePeerPublic(dst []p2pcrypto.PeerPublic, pub p2pcrypto.PeerPublic) []p2pcrypto.PeerPublic {
	for _, existing := range dst {
		if existing.Equal(pub) {
			return dst
		}
	}
	return append(dst, pub)
}

func loadAuthorizedClientsDir(dir string) ([]p2pcrypto.PeerPublic, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".pub.json") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	var out []p2pcrypto.PeerPublic
	for _, name := range names {
		pub, err := LoadPeerPublic(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("invalid authorized client %s: %w", filepath.Join(dir, name), err)
		}
		out = appendUniquePeerPublic(out, pub)
	}
	return out, nil
}

func resolveNodeAllowedPeers(peerPubFlags []string, authClientsDirFlag string) ([]p2pcrypto.PeerPublic, error) {
	var peers []p2pcrypto.PeerPublic
	for _, raw := range peerPubFlags {
		pub, err := LoadPeerPublic(expandLeadingTilde(strings.TrimSpace(raw)))
		if err != nil {
			return nil, err
		}
		peers = appendUniquePeerPublic(peers, pub)
	}
	dirFlag := strings.TrimSpace(authClientsDirFlag)
	if dirFlag != "" {
		loaded, err := loadAuthorizedClientsDir(expandLeadingTilde(dirFlag))
		if err != nil {
			return nil, fmt.Errorf("read --authorized-clients %s: %w", dirFlag, err)
		}
		for _, pub := range loaded {
			peers = appendUniquePeerPublic(peers, pub)
		}
	} else if len(peerPubFlags) == 0 {
		home, err := resolveCLIHermesHome("")
		if err != nil {
			return nil, fmt.Errorf("missing --peer-pub and cannot resolve HERMES_HOME: %w", err)
		}
		defaultDir := filepath.Join(home, "p2p", "authorized_clients")
		loaded, err := loadAuthorizedClientsDir(defaultDir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("no allowlisted client public keys found: %s does not exist (pass --peer-pub or copy client identity.pub.json into %s)", defaultDir, defaultDir)
			}
			return nil, fmt.Errorf("read authorized clients %s: %w", defaultDir, err)
		}
		for _, pub := range loaded {
			peers = appendUniquePeerPublic(peers, pub)
		}
	}
	if len(peers) == 0 {
		return nil, errors.New("no allowlisted client public keys found (pass --peer-pub or place *.pub.json in <HERMES_HOME>/p2p/authorized_clients/)")
	}
	return peers, nil
}

func decodeOwnerPubHex(raw string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(strings.TrimSpace(raw))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("invalid owner Ed25519 public key hex (expected 64 hex chars)")
	}
	return ed25519.PublicKey(b), nil
}

func appendUniqueOwnerPub(dst []ed25519.PublicKey, pub ed25519.PublicKey) []ed25519.PublicKey {
	for _, existing := range dst {
		if bytes.Equal(existing, pub) {
			return dst
		}
	}
	return append(dst, pub)
}

func loadOwnerPubsFromGeminiseJSON(path string) ([]ed25519.PublicKey, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	var doc struct {
		HumanPubKeys map[string]json.RawMessage `json:"human_pubkeys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, false, fmt.Errorf("%s: %w", path, err)
	}
	if len(doc.HumanPubKeys) == 0 {
		return nil, false, nil
	}
	names := make([]string, 0, len(doc.HumanPubKeys))
	for k := range doc.HumanPubKeys {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []ed25519.PublicKey
	for _, name := range names {
		rawEntry := bytes.TrimSpace(doc.HumanPubKeys[name])
		if len(rawEntry) == 0 {
			continue
		}
		var hexList []string
		var single string
		if json.Unmarshal(rawEntry, &single) == nil {
			if strings.TrimSpace(single) != "" {
				hexList = []string{single}
			}
		} else if err := json.Unmarshal(rawEntry, &hexList); err != nil || len(hexList) == 0 {
			return nil, false, fmt.Errorf("%s human_pubkeys[%q] must be a 64-hex string or non-empty list of 64-hex strings", path, name)
		}
		for _, item := range hexList {
			pub, err := decodeOwnerPubHex(item)
			if err != nil {
				return nil, false, fmt.Errorf("%s human_pubkeys[%q]: %w", path, name, err)
			}
			out = appendUniqueOwnerPub(out, pub)
		}
	}
	return out, len(out) > 0, nil
}

func loadOwnerPubsFromFile(path string) ([]ed25519.PublicKey, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	var out []ed25519.PublicKey
	for i, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		pub, err := decodeOwnerPubHex(trimmed)
		if err != nil {
			return nil, false, fmt.Errorf("%s line %d: %w", path, i+1, err)
		}
		out = appendUniqueOwnerPub(out, pub)
	}
	if len(out) == 0 {
		return nil, false, fmt.Errorf("%s contains no valid 64-hex Ed25519 public keys", path)
	}
	return out, true, nil
}

func resolveNodeOwnerPubs(ownerPubFlags []string) ([]ed25519.PublicKey, error) {
	if len(ownerPubFlags) > 0 {
		var out []ed25519.PublicKey
		for _, raw := range ownerPubFlags {
			pub, err := decodeOwnerPubHex(raw)
			if err != nil {
				return nil, errors.New("invalid --owner-pub hex")
			}
			out = appendUniqueOwnerPub(out, pub)
		}
		return out, nil
	}
	home, err := resolveCLIHermesHome("")
	if err != nil {
		return nil, fmt.Errorf("missing --owner-pub and cannot resolve HERMES_HOME: %w", err)
	}
	geminisePath := filepath.Join(home, "geminise.json")
	if pubs, ok, err := loadOwnerPubsFromGeminiseJSON(geminisePath); err != nil {
		return nil, err
	} else if ok {
		return pubs, nil
	}
	ownerPubPath := filepath.Join(home, "p2p", "owner.pub")
	if pubs, ok, err := loadOwnerPubsFromFile(ownerPubPath); err != nil {
		return nil, err
	} else if ok {
		return pubs, nil
	}
	return nil, fmt.Errorf("missing owner Ed25519 public key (pass --owner-pub, add human_pubkeys to %s, or write 64-hex key to %s)", geminisePath, ownerPubPath)
}

func runCLIInit(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	homeFlag := fs.String("home", "", "override HERMES_HOME directory")
	noOwnerKey := fs.Bool("no-owner-key", false, "skip generating <HERMES_HOME>/geminus_human.key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments %v", fs.Args())
	}

	home, err := resolveCLIHermesHome(*homeFlag)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(home, p2pcrypto.IdentityDirMode); err != nil {
		return fmt.Errorf("create HERMES_HOME %s: %w", home, err)
	}
	p2pDir := filepath.Join(home, "p2p")
	if err := ensurePrivateDir(p2pDir); err != nil {
		return fmt.Errorf("create p2p directory %s: %w", p2pDir, err)
	}
	for _, sub := range []string{"peers", "authorized_clients"} {
		if err := ensurePrivateDir(filepath.Join(p2pDir, sub)); err != nil {
			return fmt.Errorf("create p2p/%s directory: %w", sub, err)
		}
	}

	idPath := filepath.Join(p2pDir, "identity.key")
	pubPath := filepath.Join(p2pDir, "identity.pub.json")

	var (
		id       *p2pcrypto.PeerIdentity
		idStatus string
	)
	if info, err := os.Lstat(idPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s must not be a symlink", idPath)
		}
		if info.IsDir() {
			return fmt.Errorf("%s must not be a directory", idPath)
		}
		id, err = p2pcrypto.LoadIdentity(idPath)
		if err != nil {
			return err
		}
		idStatus = "existing"
		if pubInfo, perr := os.Lstat(pubPath); errors.Is(perr, os.ErrNotExist) {
			if err := writePublicBundleAtomic(pubPath, id.Public()); err != nil {
				return err
			}
		} else if perr != nil {
			return perr
		} else {
			if pubInfo.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%s must not be a symlink", pubPath)
			}
			if pubInfo.IsDir() {
				return fmt.Errorf("%s must not be a directory", pubPath)
			}
			existingPub, err := LoadPeerPublic(pubPath)
			if err != nil || !existingPub.Equal(id.Public()) {
				return fmt.Errorf("existing %s does not match %s; refusing to overwrite", pubPath, idPath)
			}
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if _, perr := os.Lstat(pubPath); perr == nil {
			return fmt.Errorf("%s already exists without %s; refusing to overwrite", pubPath, idPath)
		} else if !errors.Is(perr, os.ErrNotExist) {
			return perr
		}
		id, err = p2pcrypto.GenerateIdentity()
		if err != nil {
			return err
		}
		pubJSON, err := json.MarshalIndent(id.Public(), "", "  ")
		if err != nil {
			return err
		}
		pubJSON = append(pubJSON, '\n')
		pubTmp, err := stagePublicBundleTemp(pubPath, pubJSON)
		if err != nil {
			return err
		}
		pubRenamed := false
		defer func() {
			if !pubRenamed && pubTmp != "" {
				_ = os.Remove(pubTmp)
			}
		}()
		if err := p2pcrypto.SaveIdentity(idPath, id); err != nil {
			return err
		}
		if pinfo, perr := os.Lstat(pubPath); perr == nil && pinfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s must not be a symlink", pubPath)
		}
		if err := os.Rename(pubTmp, pubPath); err != nil {
			return fmt.Errorf("install public key bundle %s: %w", pubPath, err)
		}
		pubRenamed = true
		idStatus = "created"
	} else {
		return err
	}

	var (
		ownerKeyPath string
		ownerPub     ed25519.PublicKey
		ownerStatus  string
	)
	if !*noOwnerKey {
		ownerKeyPath = filepath.Join(home, profile.HumanKeyFile)
		if info, err := os.Lstat(ownerKeyPath); err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%s must not be a symlink", ownerKeyPath)
			}
			if info.IsDir() {
				return fmt.Errorf("%s must not be a directory", ownerKeyPath)
			}
			ownerPriv, err := LoadOwnerPrivateKey(ownerKeyPath)
			if err != nil {
				return err
			}
			ownerPub = ownerPriv.Public().(ed25519.PublicKey)
			ownerStatus = "existing"
		} else if errors.Is(err, os.ErrNotExist) {
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return err
			}
			seedHex := []byte(hex.EncodeToString(priv.Seed()) + "\n")
			defer p2pcrypto.Zeroize(seedHex)
			if err := writePrivateFileAtomic(ownerKeyPath, seedHex); err != nil {
				return err
			}
			ownerPub = pub
			ownerStatus = "created"
		} else {
			return err
		}
	}

	fp := id.Public().Fingerprint()
	fmt.Fprintf(stdout, "identity:    %s (%s)\n", idPath, idStatus)
	fmt.Fprintf(stdout, "public_key:  %s\n", pubPath)
	fmt.Fprintf(stdout, "fingerprint: sha256:%s\n", hex.EncodeToString(fp[:]))
	fmt.Fprintf(stdout, "sign_pub:    %s\n", hex.EncodeToString(id.SignPub))
	if !*noOwnerKey {
		fmt.Fprintf(stdout, "owner_key:   %s (%s)\n", ownerKeyPath, ownerStatus)
		fmt.Fprintf(stdout, "owner_pub:   %s\n", hex.EncodeToString(ownerPub))
	}
	return nil
}

func runCLITrust(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("trust", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	homeFlag := fs.String("home", "", "override HERMES_HOME directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return errors.New("usage: p2p trust [--home DIR] <peer> <pub.json>")
	}
	peerName := strings.TrimSpace(fs.Arg(0))
	if !isValidTrustPeerName(peerName) {
		return fmt.Errorf("invalid peer name %q (must start with alphanumeric and contain only [A-Za-z0-9._-] without '..' or path separators)", peerName)
	}
	srcPath := strings.TrimSpace(fs.Arg(1))
	if srcPath == "" {
		return errors.New("public key bundle path is required")
	}
	pub, err := LoadPeerPublic(expandLeadingTilde(srcPath))
	if err != nil {
		return fmt.Errorf("invalid PeerPublic bundle %s: %w", srcPath, err)
	}

	home, err := resolveCLIHermesHome(*homeFlag)
	if err != nil {
		return err
	}
	if err := ensurePrivateDir(filepath.Join(home, "p2p")); err != nil {
		return fmt.Errorf("create p2p directory: %w", err)
	}
	peersDir := filepath.Join(home, "p2p", "peers")
	if err := ensurePrivateDir(peersDir); err != nil {
		return fmt.Errorf("create p2p/peers directory: %w", err)
	}
	dstPath := filepath.Join(peersDir, peerName+".pub.json")
	if filepath.Dir(dstPath) != peersDir {
		return fmt.Errorf("invalid peer target path for %q", peerName)
	}
	if err := writePublicBundleAtomic(dstPath, pub); err != nil {
		return err
	}

	fp := pub.Fingerprint()
	fmt.Fprintf(stdout, "trusted:     %s\n", peerName)
	fmt.Fprintf(stdout, "path:        %s\n", dstPath)
	fmt.Fprintf(stdout, "fingerprint: sha256:%s\n", hex.EncodeToString(fp[:]))
	fmt.Fprintf(stdout, "sign_pub:    %s\n", hex.EncodeToString(pub.SignPub))
	return nil
}

func runCLIMigrateConfig(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("migrate-config", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dryRun := fs.Bool("dry-run", false, "preview migration changes without modifying files")
	apply := fs.Bool("apply", false, "write migrated config atomically with a 0600 .bak backup")
	configFlag := fs.String("config", "", "path to geminus.json (default: $GEMINUS_CONFIG or <HERMES_HOME>/geminus.json)")
	homeFlag := fs.String("home", "", "override HERMES_HOME directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dryRun && *apply {
		return errors.New("--dry-run and --apply are mutually exclusive")
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments %v", fs.Args())
	}

	home, err := resolveCLIHermesHome(*homeFlag)
	if err != nil && strings.TrimSpace(*configFlag) == "" {
		return err
	}
	cfgPath := strings.TrimSpace(*configFlag)
	if cfgPath != "" {
		cfgPath = expandLeadingTilde(cfgPath)
	} else if envCfg := strings.TrimSpace(os.Getenv(profile.EnvLocalConfig)); envCfg != "" {
		cfgPath = expandLeadingTilde(envCfg)
	} else {
		cfgPath = filepath.Join(home, profile.LocalConfigFile)
	}

	res, err := profile.MigrateLocalConfigFile(cfgPath, home, *apply)
	if err != nil {
		return err
	}

	fmt.Fprintf(stdout, "config: %s\n", res.ConfigPath)
	if !res.Plan.Changed {
		fmt.Fprintln(stdout, "status: no migration needed")
		return nil
	}
	if res.Applied {
		fmt.Fprintln(stdout, "status: applied")
		fmt.Fprintf(stdout, "backup: %s\n", res.BackupPath)
	} else {
		fmt.Fprintln(stdout, "status: dry-run (pass --apply to write changes and 0600 .bak)")
	}
	fmt.Fprintf(stdout, "changes:\n%s\n", res.Plan.FormatSummary())
	return nil
}

func isTTYFile(v any) bool {
	f, ok := v.(*os.File)
	if !ok || f == nil {
		return false
	}
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	if devNull, err := os.Stat(os.DevNull); err == nil && os.SameFile(info, devNull) {
		return false
	}
	return true
}

var isInteractiveTTYFn = func(stdin *os.File, stdout io.Writer) bool {
	return isTTYFile(stdin) && isTTYFile(stdout)
}

type tsnetInteractiveLoginConfig struct {
	StateDir   string
	Hostname   string
	ControlURL string
	AuthKeyEnv string
	Timeout    time.Duration
}

var interactiveTSNetLoginHook func(ctx context.Context, cfg tsnetInteractiveLoginConfig, stdout io.Writer) error

func runCLITSNetLogin(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("tsnet-login", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	stateDir := fs.String("state-dir", "", "tsnet state directory (default: <HERMES_HOME>/p2p/tsnet/host)")
	hostname := fs.String("hostname", "", "tsnet node hostname (default: geminus-<host>)")
	controlURL := fs.String("control-url", "", "optional Tailscale coordination URL")
	authKeyEnv := fs.String("auth-key-env", defaultTSAuthKeyEnv, "environment variable holding optional TS_AUTHKEY")
	timeout := fs.Duration("timeout", 2*time.Minute, "interactive login timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments %v", fs.Args())
	}
	if *timeout <= 0 {
		return errors.New("--timeout must be positive")
	}

	if !isInteractiveTTYFn(os.Stdin, stdout) {
		return errors.New("tsnet-login requires an interactive TTY on both stdin and stdout (refusing to run when piped or redirected; never write login URLs to logs/pipes; prefer default OS Tailscale mode=system with 'tailscale up')")
	}

	dir, err := normalizeTSNetStateDir(*stateDir)
	if err != nil {
		return fmt.Errorf("%w: invalid --state-dir %q: %v", ErrInvalidTransport, *stateDir, err)
	}
	if dir == "" {
		dir, err = DefaultTSNetStateDir()
		if err != nil {
			return fmt.Errorf("%w: resolve tsnet state_dir: %v", ErrInvalidTransport, err)
		}
	}
	host := strings.TrimSpace(*hostname)
	if host == "" {
		host = DefaultTSNetHostname()
	}

	if interactiveTSNetLoginHook == nil {
		return fmt.Errorf("%w: embedded tsnet is disabled in this -tags notsnet build (use mode=system or standard release binary)", ErrInvalidTransport)
	}
	return interactiveTSNetLoginHook(ctx, tsnetInteractiveLoginConfig{
		StateDir:   dir,
		Hostname:   host,
		ControlURL: strings.TrimSpace(*controlURL),
		AuthKeyEnv: strings.TrimSpace(*authKeyEnv),
		Timeout:    *timeout,
	}, stdout)
}

var defaultStreamIdleTimeout = 5 * time.Minute

func serveEndpointTurns(
	ctx context.Context,
	ep *Endpoint,
	ownerPubs []ed25519.PublicKey,
	emitCover bool,
	serveLoop bool,
	idleTimeout time.Duration,
	turnTimeout time.Duration,
	onTurnTimeout func(),
	handler InteractiveTurnHandler,
) error {
	for {
		dec, err := ep.RecvEncryptedWithIdleTimeout(ctx, idleTimeout)
		if err != nil {
			if serveLoop && ctx.Err() != nil {
				return nil
			}
			return err
		}
		turnCtx := ctx
		var turnCancel context.CancelFunc
		var stopTurn func() bool
		if turnTimeout > 0 {
			turnCtx, turnCancel = context.WithTimeout(ctx, turnTimeout)
			if onTurnTimeout != nil {
				stopTurn = context.AfterFunc(turnCtx, onTurnTimeout)
			}
		}
		err = ep.serveDecodedTurnInteractive(turnCtx, dec, ownerPubs, p2pcrypto.DefaultCoalesceWindow, emitCover, nil, handler)
		if stopTurn != nil {
			stopTurn()
		}
		if turnCancel != nil {
			turnCancel()
		}
		if !serveLoop {
			return err
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
}

func runCLINode(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("node", flag.ContinueOnError)
	idPath := fs.String("identity", "", "path to local 0600 peer identity JSON (default: <HERMES_HOME>/p2p/identity.key)")
	peerPubPaths := repeatableFlag{flagName: "--peer-pub"}
	fs.Var(&peerPubPaths, "peer-pub", "repeatable path to allowlisted client PeerPublic JSON (default: <HERMES_HOME>/p2p/authorized_clients/*.pub.json)")
	authClientsDir := fs.String("authorized-clients", "", "optional directory of allowlisted client *.pub.json files")
	ownerPubFlags := repeatableFlag{flagName: "--owner-pub"}
	fs.Var(&ownerPubFlags, "owner-pub", "repeatable owner Ed25519 public key in hex (default: geminise.json human_pubkeys or <HERMES_HOME>/p2p/owner.pub)")
	udpListen := fs.String("udp-listen", "", "direct UDP listen addr (e.g. 127.0.0.1:0)")
	tcpListen := fs.String("tcp-listen", "", "Tier 2 local hidden-service TCP stream listen addr (e.g. 127.0.0.1:0)")
	relayURL := fs.String("relay", "", "blind WSS relay URL")
	var listenSpecs multiStringFlag
	fs.Var(&listenSpecs, "listen", "repeatable pluggable transport listen spec (<driver>:k=v,... or JSON)")
	slotInHex := fs.String("slot-in", "", "32-byte hex receive slot for relay mode")
	slotOutHex := fs.String("slot-out", "", "32-byte hex send slot for relay mode")
	tierNum := fs.Int("tier", 1, "P-CERT privacy tier (1 or 2)")
	storeDir := fs.String("store-dir", "", "optional encrypted local store dir")
	echoCmd := fs.String("exec", "", "optional shell command to run per prompt (default: synthetic stream)")
	bridgeCmd := fs.String("bridge-cmd", "", "optional JSON-lines stdio bridge worker command (e.g. geminish p2p-exec)")
	emitCover := fs.Bool("cover", false, "emit constant-cadence cover ticks during turns")
	serveLoop := fs.Bool("serve", false, "keep accepting sequential turns/connections until stopped")
	connTimeout := fs.Duration("conn-timeout", 60*time.Second, "per-connection handshake deadline for stream/TCP node mode")
	turnTimeout := fs.Duration("turn-timeout", 0, "optional per-turn execution deadline for stream/TCP node mode (0 = unlimited)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *connTimeout <= 0 {
		return errors.New("--conn-timeout must be positive")
	}
	if *turnTimeout < 0 {
		return errors.New("--turn-timeout must be non-negative")
	}
	if *echoCmd != "" && *bridgeCmd != "" {
		return errors.New("--exec and --bridge-cmd are mutually exclusive")
	}
	var tier p2pwire.TransportMode
	var normalizedTCP string
	var parsedListeners []TransportSpec
	if len(listenSpecs) > 0 {
		if *udpListen != "" || *tcpListen != "" || *relayURL != "" {
			return errors.New("cannot combine --listen with legacy --udp-listen/--tcp-listen/--relay flags")
		}
		switch *tierNum {
		case 1:
			tier = p2pwire.ModeP2PPrivacyTier1
		case 2:
			tier = p2pwire.ModeP2PPrivacyTier2
		default:
			return fmt.Errorf("invalid --tier %d: must be 1 or 2", *tierNum)
		}
		for _, raw := range listenSpecs {
			spec, perr := ParseListenSpec(raw)
			if perr != nil {
				return perr
			}
			parsedListeners = append(parsedListeners, spec)
		}
	} else if *udpListen == "" && *tcpListen == "" && *relayURL == "" && *tierNum == 1 {
		tier = p2pwire.ModeP2PPrivacyTier1
		parsedListeners = []TransportSpec{{
			Driver: "tailscale",
			Mode:   tailscaleModeSystem,
			Addr:   fmt.Sprintf(":%d", DefaultTailscalePort),
		}}
	} else {
		var verr error
		tier, normalizedTCP, verr = validateNodeTierAndBearer(*tierNum, *udpListen, *tcpListen, *relayURL)
		if verr != nil {
			return verr
		}
	}

	localID, err := resolveNodeIdentity(*idPath)
	if err != nil {
		return err
	}
	allowedPeers, err := resolveNodeAllowedPeers(peerPubPaths.values, *authClientsDir)
	if err != nil {
		return err
	}
	ownerPubs, err := resolveNodeOwnerPubs(ownerPubFlags.values)
	if err != nil {
		return err
	}

	var store *p2pwire.LocalStore
	if *storeDir != "" {
		store, err = OpenDerivedLocalStore(*storeDir, localID)
		if err != nil {
			return err
		}
	}

	var worker *bridgeWorkerPool
	if *bridgeCmd != "" {
		worker, err = newBridgeWorkerPool(*bridgeCmd, hex.EncodeToString(localID.SignPub), hex.EncodeToString(ownerPubs[0]), *storeDir)
		if err != nil {
			return err
		}
		defer func() { _ = worker.Close() }()
	}

	handler := func(tctx context.Context, p p2pwire.PromptEnvelope, emit func(string), askOwner AskCallback) (string, error) {
		if worker != nil {
			return worker.ExecuteInteractive(tctx, p, emit, askOwner)
		}
		if *echoCmd != "" {
			cmd := exec.CommandContext(tctx, "/bin/sh", "-c", *echoCmd)
			cmd.Stdin = strings.NewReader(p.Payload)
			out, err := cmd.CombinedOutput()
			emit(string(out))
			return string(out), err
		}
		chunks := []string{"ACK:", p.SessionID, ":", p.Payload}
		var full strings.Builder
		for _, ch := range chunks {
			emit(ch)
			full.WriteString(ch)
			time.Sleep(15 * time.Millisecond)
		}
		return full.String(), nil
	}

	if len(parsedListeners) > 0 {
		return serveMultiListenersWithTimeouts(ctx, parsedListeners, localID, allowedPeers, tier, store, ownerPubs, *emitCover, *connTimeout, defaultStreamIdleTimeout, *turnTimeout, handler, stdout)
	}
	if *tcpListen != "" {
		return runCLITCPNodeWithTimeouts(ctx, normalizedTCP, localID, allowedPeers, tier, store, ownerPubs, *emitCover, *serveLoop, *connTimeout, defaultStreamIdleTimeout, *turnTimeout, handler, stdout)
	}

	var bearer FrameConn
	if *udpListen != "" {
		intro, err := p2pcrypto.PairStaticIntroSecret(localID, allowedPeers[0])
		if err != nil {
			return err
		}
		udpEP, err := NewUDPPeerEndpoint(*udpListen, "", "client", intro)
		if err != nil {
			return err
		}
		defer func() { _ = udpEP.Close() }()
		fmt.Fprintf(stdout, "READY UDP %s\n", udpEP.LocalAddr().String())
		if *serveLoop {
			return serveSharedBearerSessionsInteractive(ctx, udpEP, localID, allowedPeers, tier, store, ownerPubs, *emitCover, newMsg1ReplayGuard(msg1ReplayCapacity), handler)
		}
		bearer = udpEP
	} else {
		slotIn, err := ParseSlotHex(*slotInHex)
		if err != nil {
			return err
		}
		slotOut, err := ParseSlotHex(*slotOutHex)
		if err != nil {
			return err
		}
		if *serveLoop {
			return runCLIRelayServeNodeInteractive(ctx, *relayURL, slotOut, slotIn, localID, allowedPeers, tier, store, ownerPubs, *emitCover, handler, stdout)
		}
		rc, err := DialRelay1HopContext(ctx, *relayURL, nil, slotOut, slotIn)
		if err != nil {
			return err
		}
		defer func() { _ = rc.Close() }()
		fmt.Fprintf(stdout, "READY RELAY\n")
		bearer = rc
	}

	ep, err := AcceptSession(ctx, bearer, localID, allowedPeers, tier, store)
	if err != nil {
		return err
	}
	return serveEndpointTurns(ctx, ep, ownerPubs, *emitCover, *serveLoop, 0, 0, nil, handler)
}

func runCLITCPNode(
	ctx context.Context,
	tcpListen string,
	localID *p2pcrypto.PeerIdentity,
	allowedPeers []p2pcrypto.PeerPublic,
	tier p2pwire.TransportMode,
	store *p2pwire.LocalStore,
	ownerPubs []ed25519.PublicKey,
	emitCover bool,
	serveLoop bool,
	connTimeout time.Duration,
	handler InteractiveTurnHandler,
	stdout io.Writer,
) error {
	return runCLITCPNodeWithTimeouts(ctx, tcpListen, localID, allowedPeers, tier, store, ownerPubs, emitCover, serveLoop, connTimeout, defaultStreamIdleTimeout, 0, handler, stdout)
}

func runCLITCPNodeWithTimeouts(
	ctx context.Context,
	tcpListen string,
	localID *p2pcrypto.PeerIdentity,
	allowedPeers []p2pcrypto.PeerPublic,
	tier p2pwire.TransportMode,
	store *p2pwire.LocalStore,
	ownerPubs []ed25519.PublicKey,
	emitCover bool,
	serveLoop bool,
	connTimeout time.Duration,
	idleTimeout time.Duration,
	turnTimeout time.Duration,
	handler InteractiveTurnHandler,
	stdout io.Writer,
) error {
	ln, err := net.Listen("tcp", tcpListen)
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close() }()
	// Verify the actual OS-bound socket address is loopback for Tier 2 (#11).
	if tier == p2pwire.ModeP2PPrivacyTier2 {
		if err := verifyLoopbackListener(ln); err != nil {
			return err
		}
	}
	fmt.Fprintf(stdout, "READY TCP %s\n", ln.Addr().String())

	handleConn := func(rawConn net.Conn, loop bool) error {
		defer func() { _ = rawConn.Close() }()
		// Interrupt blocked handshake/turn reads promptly on service ctx cancel (#17).
		stopConn := context.AfterFunc(ctx, func() { _ = rawConn.Close() })
		defer stopConn()

		hsCtx, hsCancel := context.WithTimeout(ctx, connTimeout)
		stopHS := context.AfterFunc(hsCtx, func() { _ = rawConn.Close() })
		ep, err := AcceptSession(hsCtx, WrapStreamFrameConn(rawConn), localID, allowedPeers, tier, store)
		stopHS()
		hsCancel()
		if err != nil {
			return err
		}
		effectiveIdle := time.Duration(0)
		if loop {
			effectiveIdle = idleTimeout
		}
		return serveEndpointTurns(ctx, ep, ownerPubs, emitCover, loop, effectiveIdle, turnTimeout, func() { _ = rawConn.Close() }, handler)
	}

	if !serveLoop {
		stopAccept := context.AfterFunc(ctx, func() { _ = ln.Close() })
		rawConn, err := ln.Accept()
		stopAccept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		return handleConn(rawConn, false)
	}

	stopAccept := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stopAccept()
	const maxConcurrentTCPConns = 32
	sem := make(chan struct{}, maxConcurrentTCPConns)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		rawConn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case sem <- struct{}{}:
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { <-sem }()
				_ = handleConn(c, true)
			}(rawConn)
		default:
			// Shed excess connections cleanly under load rather than exhausting FDs.
			_ = rawConn.Close()
		}
		if ctx.Err() != nil {
			return nil
		}
	}
}

func runCLIDial(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("dial", flag.ContinueOnError)
	idPath := fs.String("identity", "", "path to local 0600 peer identity JSON")
	peerPubPath := fs.String("peer-pub", "", "path to target PeerPublic JSON")
	ownerKeyPath := fs.String("owner-key", "", "path to 0600 owner Ed25519 seed file")
	tailscaleAddr := fs.String("tailscale", "", "Tier 1 system Tailscale target host[:port] (e.g. 127.0.0.1:8653 or mirai:8653)")
	udpAddr := fs.String("udp", "", "direct UDP target host:port")
	relayURL := fs.String("relay", "", "1-hop blind WSS relay URL")
	hop1URL := fs.String("hop1", "", "2-hop blind relay hop 1 URL")
	hop2URL := fs.String("hop2", "", "2-hop blind relay hop 2 URL")
	slotInHex := fs.String("slot-in", "", "32-byte hex receive slot")
	slotOutHex := fs.String("slot-out", "", "32-byte hex send slot")
	torProxy := fs.String("tor-socks5", "", "Tier 2 Tor SOCKS5 proxy addr")
	onionAddr := fs.String("onion", "", "Tier 2 Tor v3 .onion:port target")
	sessionID := fs.String("session", "p2p-sess-1", "session id")
	promptText := fs.String("prompt", "", "owner prompt text")
	timeout := fs.Duration("timeout", 60*time.Second, "deadline bounding handshake and turn completion")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *timeout <= 0 {
		return errors.New("--timeout must be positive")
	}
	var bearerKind string
	if strings.TrimSpace(*tailscaleAddr) != "" {
		if *udpAddr != "" || *relayURL != "" || *hop1URL != "" || *hop2URL != "" || *torProxy != "" || *onionAddr != "" {
			return errors.New("conflicting bearer flags: cannot combine --tailscale with --udp, --relay, --hop1/--hop2, or --tor-socks5/--onion")
		}
		bearerKind = "tailscale"
	} else {
		var verr error
		bearerKind, verr = validateDialBearerFlags(*udpAddr, *relayURL, *hop1URL, *hop2URL, *torProxy, *onionAddr)
		if verr != nil {
			return verr
		}
	}

	localID, err := p2pcrypto.LoadIdentity(*idPath)
	if err != nil {
		return err
	}
	peerPub, err := LoadPeerPublic(*peerPubPath)
	if err != nil {
		return err
	}
	ownerPriv, err := LoadOwnerPrivateKey(*ownerKeyPath)
	if err != nil {
		return err
	}

	dialCtx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	tier := p2pwire.ModeP2PPrivacyTier1
	var bearer FrameConn
	switch bearerKind {
	case "tailscale":
		fc, dialTier, derr := DialTransport(dialCtx, TransportSpec{
			Driver: "tailscale",
			Mode:   tailscaleModeSystem,
			Addr:   strings.TrimSpace(*tailscaleAddr),
		}, DialContext{LocalID: localID, RemotePub: peerPub})
		if derr != nil {
			return derr
		}
		defer func() { _ = fc.Close() }()
		tier = dialTier
		bearer = fc
	case "udp":
		intro, err := p2pcrypto.PairStaticIntroSecret(localID, peerPub)
		if err != nil {
			return err
		}
		bindAddr := ":0"
		if host, _, splitErr := net.SplitHostPort(*udpAddr); splitErr == nil && IsLoopbackHost(host) {
			if host == "::1" {
				bindAddr = "[::1]:0"
			} else {
				bindAddr = "127.0.0.1:0"
			}
		}
		udpEP, err := NewUDPPeerEndpoint(bindAddr, *udpAddr, "peer", intro)
		if err != nil {
			return err
		}
		defer func() { _ = udpEP.Close() }()
		bearer = udpEP
	case "relay2":
		slotIn, err := ParseSlotHex(*slotInHex)
		if err != nil {
			return err
		}
		slotOut, err := ParseSlotHex(*slotOutHex)
		if err != nil {
			return err
		}
		rc, err := DialRelay2HopContext(dialCtx, *hop1URL, *hop2URL, nil, slotOut, slotIn)
		if err != nil {
			return err
		}
		defer func() { _ = rc.Close() }()
		bearer = rc
	case "relay1":
		slotIn, err := ParseSlotHex(*slotInHex)
		if err != nil {
			return err
		}
		slotOut, err := ParseSlotHex(*slotOutHex)
		if err != nil {
			return err
		}
		rc, err := DialRelay1HopContext(dialCtx, *relayURL, nil, slotOut, slotIn)
		if err != nil {
			return err
		}
		defer func() { _ = rc.Close() }()
		bearer = rc
	case "tor":
		tier = p2pwire.ModeP2PPrivacyTier2
		tc, err := DialSOCKS5(dialCtx, *torProxy, *onionAddr)
		if err != nil {
			return err
		}
		defer func() { _ = tc.Close() }()
		bearer = tc
	default:
		return errors.New("specify --udp, --relay, --hop1/--hop2, or --tor-socks5/--onion")
	}

	ep, err := DialSession(dialCtx, bearer, localID, peerPub, tier, nil)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(dialCtx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("handshake timed out after %s: %w", *timeout, err)
		}
		return err
	}
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	reply, err := ep.SendPromptAndRecv(dialCtx, ownerPriv, p2pwire.PromptEnvelope{
		SessionID: *sessionID,
		TurnNonce: hex.EncodeToString(nonce[:]),
		Runtime:   "hermes",
		CWD:       ".",
		Payload:   *promptText,
		Timestamp: time.Now().Unix(),
	}, nil)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(dialCtx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("turn timed out after %s: %w", *timeout, err)
		}
		return err
	}
	fmt.Fprintln(stdout, reply)
	return nil
}
