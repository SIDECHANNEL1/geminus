package profile

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// EnvLocalConfig overrides the path to geminus's local client settings file.
const EnvLocalConfig = "GEMINUS_CONFIG"

// LocalConfigFile is the filename inside HERMES_HOME for local settings
// (release channel, pinned version, auto-update, default transport, P2P routes).
const LocalConfigFile = "geminus.json"

// LocalConfig stores per-device geminus preferences that work without Honcho.
type LocalConfig struct {
	Channel       string          `json:"channel,omitempty"`
	PinnedVersion string          `json:"pinned_version,omitempty"`
	AutoUpdate    *bool           `json:"auto_update,omitempty"`
	Transport     string          `json:"transport,omitempty"`
	PostHuman     *bool           `json:"post_human,omitempty"`
	Clawd         *bool           `json:"clawd,omitempty"`
	P2P           *LocalP2PConfig `json:"p2p,omitempty"`
}

// LocalP2PConfig holds default P2P identity paths, Tailscale preferences, and
// optional per-peer overrides so `geminus [PEER]` runs over Post-Quantum P2P
// out of the box with no extra flags.
type LocalP2PConfig struct {
	DefaultPeer     string                  `json:"default_peer,omitempty"`
	Identity        string                  `json:"identity,omitempty"`
	OwnerKey        string                  `json:"owner_key,omitempty"`
	StoreDir        string                  `json:"store_dir,omitempty"`
	Cover           bool                    `json:"cover,omitempty"`
	TailscaleMode   string                  `json:"tailscale_mode,omitempty"`
	RequireDirect   bool                    `json:"require_direct,omitempty"`
	AutoUpdateCheck *bool                   `json:"auto_update_check,omitempty"`
	Peers           map[string]LocalP2PPeer `json:"peers,omitempty"`
}

// EffectiveTailscaleMode returns the configured P2P Tailscale backend mode
// ("system" by default, or "tsnet" when explicitly opted in).
func (c LocalConfig) EffectiveTailscaleMode() string {
	if c.P2P != nil && strings.EqualFold(strings.TrimSpace(c.P2P.TailscaleMode), TailscaleModeTSNet) {
		return TailscaleModeTSNet
	}
	return TailscaleModeSystem
}

// P2PAutoUpdateCheckEnabled reports whether background OTA update checks are
// explicitly enabled for default P2P sessions (disabled by default).
func (c LocalConfig) P2PAutoUpdateCheckEnabled() bool {
	return c.P2P != nil && c.P2P.AutoUpdateCheck != nil && *c.P2P.AutoUpdateCheck
}

// LocalP2PPeer describes how to dial one named peer over P2P.
type LocalP2PPeer struct {
	Name                   string                          `json:"-"`
	Tier                   int                             `json:"tier,omitempty"`
	Identity               string                          `json:"identity,omitempty"`
	PeerPub                string                          `json:"peer_pub,omitempty"`
	OwnerKey               string                          `json:"owner_key,omitempty"`
	TailscaleNode          string                          `json:"tailscale_node,omitempty"`
	TailscaleMode          string                          `json:"tailscale_mode,omitempty"`
	RequireDirect          *bool                           `json:"require_direct,omitempty"`
	UDP                    string                          `json:"udp,omitempty"`
	Relay                  string                          `json:"relay,omitempty"`
	Hop1                   string                          `json:"hop1,omitempty"`
	Hop2                   string                          `json:"hop2,omitempty"`
	SlotIn                 string                          `json:"slot_in,omitempty"`
	SlotOut                string                          `json:"slot_out,omitempty"`
	TorSOCKS5              string                          `json:"tor_socks5,omitempty"`
	Onion                  string                          `json:"onion,omitempty"`
	DefaultTransport       string                          `json:"default_transport,omitempty"`
	Transports             map[string]TransportRouteConfig `json:"transports,omitempty"`
	StoreDir               string                          `json:"store_dir,omitempty"`
	Runtime                string                          `json:"runtime,omitempty"`
	CWD                    string                          `json:"cwd,omitempty"`
	Model                  string                          `json:"model,omitempty"`
	Effort                 string                          `json:"effort,omitempty"`
	Mode                   string                          `json:"mode,omitempty"`
	Cover                  *bool                           `json:"cover,omitempty"`
	IgnoredLegacyTransport bool                            `json:"-"`
	LegacyTransportNotice  string                          `json:"-"`
	resolvedHome           string
}

// LocalConfigPath returns the path to the local geminus settings file.
func LocalConfigPath() (string, error) {
	if p := strings.TrimSpace(os.Getenv(EnvLocalConfig)); p != "" {
		return expandPath(p), nil
	}
	home, err := hermesHome()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, LocalConfigFile), nil
}

// HermesHome returns the resolved Hermes profile directory for this computer.
func HermesHome() (string, error) { return hermesHome() }

// LoadLocalConfig reads local geminus settings. A missing file returns an empty
// LocalConfig without error and without creating any files.
func LoadLocalConfig() (LocalConfig, error) {
	path, err := LocalConfigPath()
	if err != nil {
		return LocalConfig{}, err
	}
	return LoadLocalConfigFrom(path)
}

// LoadLocalConfigFrom reads local geminus settings from path.
func LoadLocalConfigFrom(path string) (LocalConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return LocalConfig{}, nil
		}
		return LocalConfig{}, err
	}
	var cfg LocalConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return LocalConfig{}, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// SaveLocalConfig atomically persists cfg to the local geminus settings path.
func SaveLocalConfig(cfg LocalConfig) error {
	path, err := LocalConfigPath()
	if err != nil {
		return err
	}
	return SaveLocalConfigTo(path, cfg)
}

// SaveLocalConfigTo atomically writes cfg to path with 0600 permissions on Unix.
func SaveLocalConfigTo(path string, cfg LocalConfig) error {
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writeFileAtomic0600(path, ".geminus.json.tmp-*", raw)
}

// LoadUpdateSecret reads only the group secret from geminise.json so OTA
// updates work even when Honcho is not configured or not used.
func LoadUpdateSecret() ([]byte, error) {
	home, err := hermesHome()
	if err != nil {
		return nil, err
	}
	return LoadUpdateSecretFrom(home)
}

// LoadUpdateSecretFrom reads the group secret from <home>/geminise.json.
func LoadUpdateSecretFrom(home string) ([]byte, error) {
	var group struct {
		Secret string `json:"secret"`
	}
	if err := readJSON(filepath.Join(home, "geminise.json"), &group); err != nil {
		return nil, err
	}
	secret, err := hex.DecodeString(group.Secret)
	if err != nil || len(secret) < minSecretBytes {
		return nil, errors.New("geminise.json holds no usable signing secret")
	}
	return secret, nil
}

// ResolveP2PPeer resolves a named P2P peer from LocalConfig, a route file under
// <hermesHome>/p2p/routes/<name>.json, or an identity-only peer key under
// <hermesHome>/p2p/peers/<name>.pub.json. Returns (peer, true) when found.
func (c LocalConfig) ResolveP2PPeer(name string) (LocalP2PPeer, bool) {
	home, _ := hermesHome()
	return c.ResolveP2PPeerIn(name, home)
}

// ResolveP2PPeerIn resolves a named P2P peer using home for relative paths,
// key defaults, and fallback discovery under <home>/p2p/routes/<name>.json and
// <home>/p2p/peers/<name>.pub.json.
func (c LocalConfig) ResolveP2PPeerIn(name, home string) (LocalP2PPeer, bool) {
	name = strings.TrimSpace(name)
	if name == "" && c.P2P != nil {
		name = strings.TrimSpace(c.P2P.DefaultPeer)
	}
	if name == "" {
		return LocalP2PPeer{}, false
	}
	var peer LocalP2PPeer
	found := false
	if c.P2P != nil && c.P2P.Peers != nil {
		if p, ok := c.P2P.Peers[name]; ok {
			peer, found = p, true
		}
	}
	if !found && home != "" && isSafePeerName(name) {
		if p, ok := loadRouteFile(filepath.Join(home, "p2p", "routes", name+".json")); ok {
			peer, found = p, true
		}
	}
	if !found && home != "" && isSafePeerName(name) {
		pubPath := filepath.Join(home, "p2p", "peers", name+".pub.json")
		if info, err := os.Stat(pubPath); err == nil && !info.IsDir() {
			peer = LocalP2PPeer{PeerPub: pubPath}
			found = true
		}
	}
	if !found {
		return LocalP2PPeer{}, false
	}
	peer.Name = name
	peer.resolvedHome = home
	if c.P2P != nil {
		if peer.Identity == "" {
			peer.Identity = c.P2P.Identity
		}
		if peer.OwnerKey == "" {
			peer.OwnerKey = c.P2P.OwnerKey
		}
		if peer.StoreDir == "" {
			peer.StoreDir = c.P2P.StoreDir
		}
		if peer.Cover == nil && c.P2P.Cover {
			v := true
			peer.Cover = &v
		}
		if strings.TrimSpace(peer.TailscaleMode) == "" {
			peer.TailscaleMode = strings.TrimSpace(c.P2P.TailscaleMode)
		}
		if peer.RequireDirect == nil && c.P2P.RequireDirect {
			v := true
			peer.RequireDirect = &v
		}
	}
	if peer.IsTier2() {
		peer.Tier = 2
	} else if peer.Tier == 0 {
		peer.Tier = 1
	}
	if peer.Identity == "" && home != "" {
		candidate := filepath.Join(home, "p2p", "identity.key")
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			peer.Identity = candidate
		}
	}
	if peer.OwnerKey == "" && home != "" {
		for _, candidate := range []string{
			filepath.Join(home, HumanKeyFile),
			filepath.Join(home, "p2p", "owner.key"),
		} {
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				peer.OwnerKey = candidate
				break
			}
		}
	}
	if peer.PeerPub == "" && home != "" && isSafePeerName(name) {
		candidate := filepath.Join(home, "p2p", "peers", name+".pub.json")
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			peer.PeerPub = candidate
		}
	}
	peer.Identity = resolvePath(peer.Identity, home)
	peer.PeerPub = resolvePath(peer.PeerPub, home)
	peer.OwnerKey = resolvePath(peer.OwnerKey, home)
	peer.StoreDir = resolvePath(peer.StoreDir, home)
	resolvePeerTransportPaths(&peer, home)
	if res, ok := peer.ResolveDefaultTransport(); ok {
		peer.IgnoredLegacyTransport = res.IgnoredLegacyTransport
		peer.LegacyTransportNotice = res.Warning()
	}
	return peer, true
}

// ExplicitDefaultP2PPeer returns the explicitly configured default P2P peer
// name from LocalConfig, without implicitly selecting a sole configured peer.
func (c LocalConfig) ExplicitDefaultP2PPeer() string {
	if c.P2P == nil {
		return ""
	}
	return strings.TrimSpace(c.P2P.DefaultPeer)
}

// DefaultP2PPeerName returns the default P2P peer name if configured, or if
// exactly one peer exists under LocalConfig, <home>/p2p/routes/, or
// <home>/p2p/peers/.
func (c LocalConfig) DefaultP2PPeerName(home string) string {
	if c.P2P != nil && strings.TrimSpace(c.P2P.DefaultPeer) != "" {
		return strings.TrimSpace(c.P2P.DefaultPeer)
	}
	names := c.ListP2PPeers(home)
	if len(names) == 1 {
		return names[0]
	}
	return ""
}

// ListP2PPeers returns sorted unique peer names configured in LocalConfig or
// discovered under <home>/p2p/routes/*.json and <home>/p2p/peers/*.pub.json.
func (c LocalConfig) ListP2PPeers(home string) []string {
	seen := map[string]bool{}
	var out []string
	addPeer := func(name string) {
		name = strings.TrimSpace(name)
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	if c.P2P != nil {
		for k := range c.P2P.Peers {
			addPeer(k)
		}
	}
	if home != "" {
		if entries, err := os.ReadDir(filepath.Join(home, "p2p", "routes")); err == nil {
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
					continue
				}
				addPeer(strings.TrimSuffix(e.Name(), ".json"))
			}
		}
		if entries, err := os.ReadDir(filepath.Join(home, "p2p", "peers")); err == nil {
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".pub.json") {
					continue
				}
				addPeer(strings.TrimSuffix(e.Name(), ".pub.json"))
			}
		}
	}
	sort.Strings(out)
	return out
}

func isSafePeerName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, "/\\\x00") || filepath.VolumeName(name) != "" {
		return false
	}
	return filepath.Base(name) == name
}

func loadRouteFile(path string) (LocalP2PPeer, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return LocalP2PPeer{}, false
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return LocalP2PPeer{}, false
	}
	var p LocalP2PPeer
	if err := json.Unmarshal(raw, &p); err != nil {
		return LocalP2PPeer{}, false
	}
	str := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	if p.Identity == "" {
		p.Identity = str("identity", "identity_path", "client_key", "client_identity")
	}
	if p.PeerPub == "" {
		p.PeerPub = str("peer_pub", "peer_pub_path", "remote_pub")
	}
	if p.OwnerKey == "" {
		p.OwnerKey = str("owner_key", "owner_key_path")
	}
	if p.UDP == "" {
		p.UDP = str("udp", "udp_addr")
	}
	if p.Relay == "" {
		p.Relay = str("relay", "relay_url")
	}
	if p.Hop1 == "" {
		p.Hop1 = str("hop1", "hop1_url")
	}
	if p.Hop2 == "" {
		p.Hop2 = str("hop2", "hop2_url")
	}
	if p.Onion == "" {
		p.Onion = str("onion", "onion_addr")
	}
	if p.StoreDir == "" {
		p.StoreDir = str("store_dir", "store")
	}
	hasRouteContent := p.Tier > 0 ||
		p.Identity != "" ||
		p.PeerPub != "" ||
		p.OwnerKey != "" ||
		p.TailscaleNode != "" ||
		p.TailscaleMode != "" ||
		p.RequireDirect != nil ||
		p.UDP != "" ||
		p.Relay != "" ||
		p.Hop1 != "" ||
		p.Hop2 != "" ||
		p.TorSOCKS5 != "" ||
		p.Onion != "" ||
		p.DefaultTransport != "" ||
		len(p.Transports) > 0 ||
		p.StoreDir != "" ||
		p.Runtime != "" ||
		p.CWD != "" ||
		p.Model != "" ||
		p.Effort != "" ||
		p.Mode != "" ||
		p.Cover != nil
	if !hasRouteContent {
		return LocalP2PPeer{}, false
	}
	return p, true
}

func expandPath(p string) string {
	if p == "" {
		return ""
	}
	if strings.HasPrefix(p, "~/") || p == "~" {
		if u, err := os.UserHomeDir(); err == nil {
			if p == "~" {
				return u
			}
			return filepath.Join(u, p[2:])
		}
	}
	return p
}

func resolvePath(p, home string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = expandPath(p)
	if filepath.IsAbs(p) || home == "" {
		return p
	}
	return filepath.Join(home, p)
}

// ConfigMigrationPlan describes the changes needed to migrate a legacy
// geminus.json into an identity-only Tailscale-default configuration.
type ConfigMigrationPlan struct {
	Before  LocalConfig
	After   LocalConfig
	Changed bool
	Changes []string
}

// FormatSummary returns a deterministic human-readable summary of planned
// migration changes.
func (p ConfigMigrationPlan) FormatSummary() string {
	if !p.Changed || len(p.Changes) == 0 {
		return "no migration needed"
	}
	return strings.Join(p.Changes, "\n")
}

// ConfigMigrationResult reports the outcome of dry-run or applied config migration.
type ConfigMigrationResult struct {
	ConfigPath string
	BackupPath string
	Applied    bool
	Plan       ConfigMigrationPlan
}

// PlanConfigMigration computes a deterministic, non-destructive migration plan
// that strips deprecated relay/hop/slot/default_transport and per-peer tsnet
// boilerplate into minimal identity-only config while preserving UI settings
// and Tier 2 Tor peers.
func PlanConfigMigration(cfg LocalConfig, home string) ConfigMigrationPlan {
	before := cloneLocalConfig(cfg)
	after := cloneLocalConfig(cfg)
	if after.P2P == nil || len(after.P2P.Peers) == 0 {
		if isEmptyLocalP2PConfig(after.P2P) && after.P2P != nil {
			after.P2P = nil
			return ConfigMigrationPlan{
				Before:  before,
				After:   after,
				Changed: true,
				Changes: []string{"p2p: removed empty p2p section"},
			}
		}
		return ConfigMigrationPlan{Before: before, After: after}
	}

	var changes []string
	names := make([]string, 0, len(after.P2P.Peers))
	for name := range after.P2P.Peers {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		peer := after.P2P.Peers[name]
		if peer.IsTier2() {
			continue
		}

		var removed []string
		if strings.TrimSpace(peer.Relay) != "" {
			peer.Relay = ""
			removed = append(removed, "relay")
		}
		if strings.TrimSpace(peer.Hop1) != "" {
			peer.Hop1 = ""
			removed = append(removed, "hop1")
		}
		if strings.TrimSpace(peer.Hop2) != "" {
			peer.Hop2 = ""
			removed = append(removed, "hop2")
		}
		if strings.TrimSpace(peer.SlotIn) != "" {
			peer.SlotIn = ""
			removed = append(removed, "slot_in")
		}
		if strings.TrimSpace(peer.SlotOut) != "" {
			peer.SlotOut = ""
			removed = append(removed, "slot_out")
		}
		switch strings.ToLower(strings.TrimSpace(peer.DefaultTransport)) {
		case "relay", "relay2", "nostr", "udp", "tailscale":
			removed = append(removed, "default_transport="+strings.ToLower(strings.TrimSpace(peer.DefaultTransport)))
			peer.DefaultTransport = ""
		}

		if len(peer.Transports) > 0 {
			tKeys := make([]string, 0, len(peer.Transports))
			for k := range peer.Transports {
				tKeys = append(tKeys, k)
			}
			sort.Strings(tKeys)
			for _, tk := range tKeys {
				tr := peer.Transports[tk]
				lowerKey := strings.ToLower(strings.TrimSpace(tk))
				lowerDriver := strings.ToLower(strings.TrimSpace(tr.Driver))
				switch {
				case lowerKey == "relay" || lowerKey == "relay2" || lowerDriver == "relay" || lowerDriver == "relay2":
					delete(peer.Transports, tk)
					removed = append(removed, "transports."+tk)
				case lowerKey == "tailscale" || lowerDriver == "tailscale":
					if isLegacyTSNetRoute(tr) || strings.TrimSpace(tr.StateDir) != "" || isRedundantDefaultTailscaleRoute(tr, name, peer.TailscaleNode) {
						delete(peer.Transports, tk)
						removed = append(removed, "transports."+tk)
					}
				}
			}
			if len(peer.Transports) == 0 {
				peer.Transports = nil
			}
		}

		if len(removed) > 0 {
			changes = append(changes, fmt.Sprintf("peer %s: stripped %s", name, strings.Join(removed, ", ")))
		}
		after.P2P.Peers[name] = peer

		if home != "" && isSafePeerName(name) && isRedundantIdentityOnlyPeer(peer) {
			pubPath := filepath.Join(home, "p2p", "peers", name+".pub.json")
			if info, err := os.Stat(pubPath); err == nil && !info.IsDir() {
				delete(after.P2P.Peers, name)
				changes = append(changes, fmt.Sprintf("peer %s: omitted redundant entry (discovered from p2p/peers/%s.pub.json)", name, name))
			}
		}
	}

	if len(after.P2P.Peers) == 0 {
		after.P2P.Peers = nil
	}
	if isEmptyLocalP2PConfig(after.P2P) {
		after.P2P = nil
	}

	return ConfigMigrationPlan{
		Before:  before,
		After:   after,
		Changed: len(changes) > 0,
		Changes: changes,
	}
}

// MigrateLocalConfig inspects <home>/geminus.json (or LocalConfigPath when
// home is empty) and optionally applies PlanConfigMigration, saving a 0600
// .bak backup before overwriting geminus.json.
func MigrateLocalConfig(home string, apply bool) (ConfigMigrationResult, error) {
	resolvedHome := strings.TrimSpace(home)
	var configPath string
	if resolvedHome != "" {
		configPath = filepath.Join(resolvedHome, LocalConfigFile)
	} else {
		var err error
		configPath, err = LocalConfigPath()
		if err != nil {
			return ConfigMigrationResult{}, err
		}
		resolvedHome, _ = hermesHome()
	}
	return MigrateLocalConfigFile(configPath, resolvedHome, apply)
}

// MigrateLocalConfigFile inspects configPath and optionally applies
// PlanConfigMigration, writing a 0600 .bak backup alongside configPath before
// atomically updating it.
func MigrateLocalConfigFile(configPath, home string, apply bool) (ConfigMigrationResult, error) {
	cfg, err := LoadLocalConfigFrom(configPath)
	if err != nil {
		return ConfigMigrationResult{}, err
	}
	plan := PlanConfigMigration(cfg, home)
	res := ConfigMigrationResult{
		ConfigPath: configPath,
		Plan:       plan,
	}
	if !apply || !plan.Changed {
		return res, nil
	}
	origRaw, err := os.ReadFile(configPath)
	if err != nil {
		return ConfigMigrationResult{}, err
	}
	backupPath := configPath + ".bak"
	if err := writeFileAtomic0600(backupPath, ".geminus.bak.tmp-*", origRaw); err != nil {
		return ConfigMigrationResult{}, err
	}
	if err := SaveLocalConfigTo(configPath, plan.After); err != nil {
		return ConfigMigrationResult{}, err
	}
	res.BackupPath = backupPath
	res.Applied = true
	return res, nil
}

func writeFileAtomic0600(path, tempPattern string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, tempPattern)
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if runtime.GOOS != "windows" {
		_ = tmp.Chmod(0o600)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func cloneLocalConfig(cfg LocalConfig) LocalConfig {
	out := cfg
	out.AutoUpdate = cloneBoolPtr(cfg.AutoUpdate)
	out.PostHuman = cloneBoolPtr(cfg.PostHuman)
	out.Clawd = cloneBoolPtr(cfg.Clawd)
	if cfg.P2P != nil {
		p2pCopy := *cfg.P2P
		p2pCopy.AutoUpdateCheck = cloneBoolPtr(cfg.P2P.AutoUpdateCheck)
		if cfg.P2P.Peers != nil {
			p2pCopy.Peers = make(map[string]LocalP2PPeer, len(cfg.P2P.Peers))
			for k, v := range cfg.P2P.Peers {
				p2pCopy.Peers[k] = cloneLocalP2PPeer(v)
			}
		}
		out.P2P = &p2pCopy
	}
	return out
}

func cloneLocalP2PPeer(p LocalP2PPeer) LocalP2PPeer {
	out := p
	out.RequireDirect = cloneBoolPtr(p.RequireDirect)
	out.Cover = cloneBoolPtr(p.Cover)
	if p.Transports != nil {
		out.Transports = make(map[string]TransportRouteConfig, len(p.Transports))
		for k, v := range p.Transports {
			out.Transports[k] = cloneTransportRouteConfig(v)
		}
	}
	return out
}

func cloneBoolPtr(b *bool) *bool {
	if b == nil {
		return nil
	}
	v := *b
	return &v
}

func isRedundantDefaultTailscaleRoute(tr TransportRouteConfig, peerName, tailscaleNode string) bool {
	mode := strings.ToLower(strings.TrimSpace(tr.Mode))
	if mode != "" && mode != TailscaleModeSystem {
		return false
	}
	if strings.TrimSpace(tr.AuthKeyEnv) != "" || strings.TrimSpace(tr.ControlURL) != "" || len(tr.Extra) > 0 {
		return false
	}
	target := strings.TrimSpace(tailscaleNode)
	if target == "" {
		target = strings.TrimSpace(peerName)
	}
	expectedHost, expectedAddr := tailscaleHostAndAddr(target)
	addr := strings.TrimSpace(tr.Addr)
	hostname := strings.TrimSpace(tr.Hostname)
	addrMatches := addr == "" || strings.EqualFold(addr, expectedAddr)
	hostMatches := hostname == "" || strings.EqualFold(hostname, expectedHost)
	return addrMatches && hostMatches
}

func isRedundantIdentityOnlyPeer(p LocalP2PPeer) bool {
	return (p.Tier == 0 || p.Tier == 1) &&
		strings.TrimSpace(p.Identity) == "" &&
		strings.TrimSpace(p.PeerPub) == "" &&
		strings.TrimSpace(p.OwnerKey) == "" &&
		strings.TrimSpace(p.TailscaleNode) == "" &&
		strings.TrimSpace(p.TailscaleMode) == "" &&
		p.RequireDirect == nil &&
		strings.TrimSpace(p.UDP) == "" &&
		strings.TrimSpace(p.Relay) == "" &&
		strings.TrimSpace(p.Hop1) == "" &&
		strings.TrimSpace(p.Hop2) == "" &&
		strings.TrimSpace(p.SlotIn) == "" &&
		strings.TrimSpace(p.SlotOut) == "" &&
		strings.TrimSpace(p.TorSOCKS5) == "" &&
		strings.TrimSpace(p.Onion) == "" &&
		strings.TrimSpace(p.DefaultTransport) == "" &&
		len(p.Transports) == 0 &&
		strings.TrimSpace(p.StoreDir) == "" &&
		strings.TrimSpace(p.Runtime) == "" &&
		strings.TrimSpace(p.CWD) == "" &&
		strings.TrimSpace(p.Model) == "" &&
		strings.TrimSpace(p.Effort) == "" &&
		strings.TrimSpace(p.Mode) == "" &&
		p.Cover == nil
}

func isEmptyLocalP2PConfig(c *LocalP2PConfig) bool {
	if c == nil {
		return true
	}
	return strings.TrimSpace(c.DefaultPeer) == "" &&
		strings.TrimSpace(c.Identity) == "" &&
		strings.TrimSpace(c.OwnerKey) == "" &&
		strings.TrimSpace(c.StoreDir) == "" &&
		!c.Cover &&
		strings.TrimSpace(c.TailscaleMode) == "" &&
		!c.RequireDirect &&
		c.AutoUpdateCheck == nil &&
		len(c.Peers) == 0
}
