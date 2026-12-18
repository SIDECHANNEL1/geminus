# Tailscale-Default P2P Transport Architecture & Execution Plan for `geminus`

- **Target Repository HEAD**: `23aeeab045ed215268003fc67dd79de2cac5af4c` (`refs/heads/main`)
- **Contract Pair**: `plans/tailscale-default/plan.json` (Fly Face v1, `intent: "implement"`)
- **Execution Governance**:
  - **Implementation Owner**: Fresh `Revy` worker per unit (`t1`–`t6`) under `two-hand` or `9-ops` (pick one orchestrator, never both).
  - **Integration & Acceptance Owner**: Parent orchestrator (verifies unit scope with `birkin unit verify-scope`, test execution counts, and P-CERT non-regression).
  - **Live Verification Owner**: Gated unit `t7` (**blocked** on `Q1-owner-live-tailscale-approval`).
  - **Git Finalisation Owner**: `Sawyer` only when explicitly authorised by the owner in that run (no unapproved commits, pushes, tags, or releases).

---

## 1. Problem Statement & Structural Root Causes

Inspection of `geminus` at `23aeeab045ed215268003fc67dd79de2cac5af4c` alongside the live host defect reveals five structural bottlenecks that prevent Apple-like, Sibyl-free, direct P2P operation:

1. **Silent fallback to central Honcho and legacy Sibyl relays**:
   - `internal/chat/peer_router.go:357-382` (`runUnifiedSession`) silently falls back to `runHonchoSession` whenever a target peer lacks a local route entry, and `discoverUnifiedPeers` (`peer_router.go:56`) makes live HTTPS requests to Honcho on every bare `geminus`, `geminus persona`, and `/persona` invocation.
   - `internal/profile/transport_config.go:90-103` (`DefaultTransportName`) honours legacy `default_transport: "relay"` and flat `relay` fields, causing existing installations (including the observed live `geminus.json`) to silently route over the Sibyl WebSocket relay rather than Tailscale.
2. **Embedded `tsnet` as default mode (`resolveTailscaleMode` -> `"tsnet"`) causes `NeedsLogin` spins, log floods, auth-URL leaks, and multi-tab lock failures**:
   - `internal/p2p/tailscale_bearer.go:25-30` defaults `Mode == ""` to `"tsnet"`.
   - `internal/p2p/tailscale_tsnet.go:46-84,486` calls `srv.Up(ctx)` with an unbounded daemon context and forwards `srv.UserLogf` directly to `os.Stderr`. On an unauthenticated host without `TS_AUTHKEY`, `geminus p2p node --listen tailscale:mode=tsnet,addr=:0` spun at `NeedsLogin` for days, writing repeated `https://login.tailscale.com/a/...` URLs into a multi-megabyte log file—both exhausting disk logs and leaking single-use node-claim URLs to anyone with log read access.
   - Because each `tsnet` instance owns an exclusive `tailscaled.state` lock (`tailscale_tsnet.go:206-226`), opening a second `geminus` terminal tab on the same laptop fails closed with `errTSNetDirLocked` unless a reusable `TS_AUTHKEY` is exported in every shell.
3. **Wildcard bind exposure in `mode=system` and per-peer route boilerplate**:
   - `internal/p2p/tailscale_bearer.go:81` (`net.Listen("tcp", spec.Addr)`) allows `:8653` or `0.0.0.0:8653` in `system` mode, exposing the P2P TCP listener on untrusted LAN/WAN interfaces outside Tailscale.
   - `internal/profile/local_config.go:282` (`ListP2PPeers`) ignores `<HERMES_HOME>/p2p/peers/<peer>.pub.json` unless accompanied by manual JSON route blocks (`addr`, `state_dir`, `hostname`, `default_transport`).
4. **Zero direct-vs-DERP path truth**:
   - Neither `tailscaleDriver` nor `SessionProof` (`internal/p2p/self_verify.go:24-105`) inspects Tailscale's LocalAPI (`Status` / `PingDisco`). A session relayed through Tailscale DERP over HTTPS/443 is indistinguishable in UI/`/status`/`/proof` from a genuine direct UDP WireGuard path.
5. **Unsolicited background metadata leak to Sibyl OTA**:
   - `internal/chat/p2p_default.go:28,253` (`newDefaultP2POTA`) contacts `https://sibyl.haunted.fail/geminus/updates` on every P2P session start and periodic ticker (`p2p_session.go:298-312`, `p2p_rich.go:373-378`) unless `--no-ota` is passed, leaking client IP, version, session timing, and group-secret possession to Cloudflare and Sibyl.

---

## 2. Evidence-to-Decision Table

| # | Architectural Decision | Repository / Measured Evidence | Strength |
|---|---|---|---|
| D1 | Choose **OS-managed system Tailscale (`mode=system`)** as the primary default; retain hardened `tsnet` only as an explicit rootless opt-in | `internal/p2p/tailscale_tsnet.go:206-226` (second client tab hits `errTSNetDirLocked` without `TS_AUTHKEY`); live `NeedsLogin` multi-MB log spin; `go.mod:5` (`tailscale.com v1.106.3` `client/local` supports macOS/Linux/Windows OS `tailscaled` IPC with 0ms cold start) | Measured code + live failure |
| D2 | Require **only cryptographic identity pinning** (`identity.key`, `geminus_human.key`, `p2p/peers/<peer>.pub.json`), eliminating per-peer transport config and P2P CLI flags | `internal/profile/local_config.go:238-249` already probes `geminus_human.key` and `p2p/peers/<name>.pub.json`; `docs/p2p-certification-contract.md` IF-1/IF-7 require pinned PQ `PeerPublic` + offline owner `Ed25519` independent of Layer 1 | Measured code + formal contract |
| D3 | Fixed TCP port **`8653`**, bound strictly to host Tailscale interface IPs (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) and dialled by LocalAPI-resolved IP literal | `deploy/README.md:5` (`8651` updates), `deploy/geminised-relay.service:10` (`8652` relay), `internal/p2p/tailscale_bearer_test.go:20` (`8653` Tailscale); IP-literal dial emits 0 external DNS queries (IF-9) | Repo convention + security boundary |
| D4 | Fail closed on missing peer key or Tailscale unavailability; **never** fall back silently to Honcho or legacy Sibyl `relay` | `internal/chat/peer_router.go:357-382` (current silent Honcho fallback); `internal/profile/transport_config.go:90` (current silent `default_transport: "relay"` selection); `docs/p2p-certification-contract.md` IF-5 | Measured code + owner intent |
| D5 | Allow Tailscale DERP fallback by default for restricted-network stability **with prominent `RELAYED` warning**, plus optional `require_direct: true` fail-closed mode | Owner brief ("Verify the actual connection path (including any Tailscale relay fallback)... If direct P2P is infeasible in a condition, report it rather than silently treating a relay as direct. Consider use on restricted networks") | Owner requirement + Tailscale architecture |
| D6 | Disable automatic background OTA polling in P2P sessions by default; keep explicit `/update` and `geminus update` on demand | `internal/chat/p2p_default.go:28-73` signs requests with `geminise.json` group secret to `sibyl.haunted.fail` behind Cloudflare (`docs/architecture.md:94`); `docs/p2p-certification-contract.md` IF-9 | Measured metadata exposure |
| D7 | Harden opt-in `tsnet` with bounded `15s` startup check (`NeedsLogin` -> fail-fast), URL/token redaction + 5-line/min flood cap, and single `<HERMES_HOME>/p2p/tsnet/host` dir | `internal/p2p/tailscale_tsnet.go:46-65,486` (`tsnetUserLogf` writes raw `https://login.tailscale.com/a/...` forever during unbounded `srv.Up(ctx)`) | Live security/stability defect |

---

## 3. Architecture & End-User Experience ("Apple-Like Simplicity")

### 3.1 System Tailscale (Primary Default) vs Embedded `tsnet` (Explicit Opt-In)

| Criterion | System Tailscale (`mode: "system"` — **Primary Default**) | Embedded `tsnet` (`mode: "tsnet"` — **Explicit Opt-In**) |
|---|---|---|
| Daily UX | Zero extra login if Tailscale.app / `tailscaled` is signed in once via SSO/Passkey | Requires separate node enrollment (`tsnet-login` or `TS_AUTHKEY`) per host |
| Multi-tab concurrency | Unlimited concurrent `geminus` tabs + `geminised node` over OS TCP sockets | Exclusive `tailscaled.state` file lock blocks concurrent processes unless ephemeral auth keys are set |
| Startup latency | Immediate (`~0ms` warm WireGuard session & cached direct UDP endpoints) | `2–8s` userspace WireGuard + control-plane netmap fetch + DERP-first startup |
| Tailnet hygiene | Uses the computer's real Tailscale machine node (`chrome`, `mirai`, `sibyl`) | Creates extra synthetic nodes (`geminus-<host>`) in the tailnet admin console |
| `-tags notsnet` build | Works identically with zero `tailscale.com` Go dependencies | Disabled by build tag |
| Best fit | All macOS, Linux, and Windows workstations and servers with Tailscale installed | Unprivileged / rootless containers without `/dev/net/tun` or host `tailscaled` |

### 3.2 First-Run Setup, Node Naming, Discovery, and Daily CLI

Assuming Tailscale is installed and signed in on both computers (`chrome` and `mirai`):

1. **One-time identity generation** (no network calls, `0700` dir, `0600` private keys):
   - On client (`chrome`): `geminus p2p init`
     - Creates `<HERMES_HOME>/p2p/identity.key` (`0600`), `<HERMES_HOME>/p2p/identity.pub.json` (`0644`), and `<HERMES_HOME>/geminus_human.key` (`0600`, owner Ed25519 signing seed) if absent; never overwrites existing keys.
   - On remote agent host (`mirai`): `geminised p2p init` (or `geminus p2p init`) and copy `chrome`'s `identity.pub.json` into `<HERMES_HOME>/p2p/authorized_clients/chrome.pub.json` (plus owner's 64-hex Ed25519 public key in `geminise.json` `human_pubkeys` or `<HERMES_HOME>/p2p/owner.pub`).
   - On client (`chrome`): `geminus p2p trust mirai <mirai-identity.pub.json>`
     - Verifies JSON structure, prints the SHA-256 peer fingerprint for out-of-band confirmation, and writes `<HERMES_HOME>/p2p/peers/mirai.pub.json`.
2. **Start remote agent daemon** (no `--listen` boilerplate needed):
   - `geminised node --bridge-cmd "python3 /path/to/plugin/geminish/cli.py p2p-exec"`
   - Automatically queries local `tailscaled` for `mirai`'s own Tailscale IP(s) (`100.x.y.z` / `fd7a:...`), binds `tcp/8653` **exclusively** on those Tailscale IPs (never `0.0.0.0:8653`), loads allowlisted client keys from `<HERMES_HOME>/p2p/authorized_clients/*.pub.json`, and serves sequential/concurrent turns.
3. **Daily usage**:
   - `geminus mirai` (or bare `geminus` to pick from discovered `<HERMES_HOME>/p2p/peers/*.pub.json` peers, annotated with live Tailscale online/direct/DERP state).
   - Zero `--p2p*` or `--transport` flags. Zero `geminus.json` route configuration.

**Why keep cryptographic identity pinning (`<peer>.pub.json`, `identity.key`, `geminus_human.key`)?**
Tailscale authenticates tailnet machine keys coordinated by `controlplane.tailscale.com` using classical Curve25519. Retaining pinned Layer 2 `PeerPublic` (`Ed25519` + `X25519` + `ML-KEM-768`) and offline Layer 3 `geminus_human.key` (`Ed25519` bound to `target_peer_pubkey`) ensures that:
- A subverted Tailscale control plane or DERP relay cannot MITM or read traffic;
- Harvest-now-decrypt-later quantum adversaries cannot decrypt captured WireGuard/DERP traffic (A5);
- Another device inside the same tailnet cannot connect to `geminised` (`ErrPeerUnauthorized`) or forge/redirect owner prompts (`ErrTargetPeerMismatch`, A4 / IF-7).

### 3.3 Peer Name -> Tailscale Node Mapping & Key Expiry

`TailscaleInspector.ResolvePeer(ctx, peerName, overrideNode)` resolves a `geminus` peer name against local `tailscaled` `Status(ctx)` in strict deterministic order:
1. Optional explicit `tailscale_node` override in `geminus.json` (`p2p.peers.<peer>.tailscale_node`), needed only if the remote computer's Tailscale machine name differs from its `geminus` persona name.
2. Exact case-insensitive match against the unique MagicDNS first label of `PeerStatus.DNSName` (e.g. `mirai.tail1234.ts.net.` -> `mirai`).
3. Exact case-insensitive match against `PeerStatus.HostName` **only if unique** across all peers in `Status.Peer` (if two tailnet nodes share `HostName` without a unique MagicDNS match, resolution fails closed naming the competing `DNSName`s).
4. **Pre-dial health checks**:
   - Local `BackendState != "Running"` -> fail closed immediately (`ErrTailscaleNotLoggedIn` / `ErrTailscaleUnavailable`).
   - `Self.KeyExpiry` in the past -> fail closed (`ErrTailscaleKeyExpired`); within 7 days -> one-line warning on connect.
   - `PeerStatus.Expired == true` -> fail closed (`"Tailscale key for peer 'mirai' expired; re-authenticate Tailscale on mirai"`).
   - `PeerStatus.Online == false` -> fail closed immediately (`ErrTailscalePeerOffline`) instead of hanging 60s on a dead TCP SYN.
5. Dials `net.JoinHostPort(peerTailscaleIP.String(), "8653")` directly by IP literal (preferring Tailscale IPv4 `100.64.0.0/10`, then IPv6 `fd7a:115c:a1e0::/48`) — **emitting zero DNS queries**.

### 3.4 Config Migration Without Silently Using the Old Sibyl Relay

To prevent existing machines (whose `geminus.json` has `default_transport: "relay"`, flat `relay: "wss://..."`, and/or stale `transports.tailscale` `mode: "tsnet"`) from silently using the Sibyl relay or hanging in unauthenticated `tsnet`:

- Normal `geminus [PEER]` default transport synthesis **ignores** legacy `default_transport: "relay" | "relay2" | "nostr" | "udp"`, flat `relay`/`hop1`/`hop2`/`udp` fields, and legacy `transports.tailscale` (`mode: "tsnet"`), synthesising `tailscale` (`mode: "system"`, `<peer>:8653`) and printing a one-line notice:
  `notice: legacy relay config in geminus.json was not used; connected via default Tailscale P2P (run 'geminus p2p migrate-config --dry-run' to clean up, or pass '--transport relay' to opt into legacy relay explicitly).`
- **Tier 2 Tor Non-Downgrade Guarantee**: Any peer with `tier: 2`, `onion != ""`, or `default_transport: "tor"` stays strictly on Tier 2 Tor (`ModeP2PPrivacyTier2`) and is never routed over Tailscale.
- `geminus p2p migrate-config [--dry-run|--apply]` previews or atomically writes (`0600`, saving `geminus.json.bak` mode `0600`) a cleaned identity-only config removing deprecated `relay`, `hop1`, `hop2`, `slot_in`, `slot_out`, `default_transport`, and per-peer `tsnet` `state_dir`/`addr` fields.

---

## 4. Path Truth & Verification (Direct UDP vs Tailscale DERP Relay)

### 4.1 LocalAPI + Disco Path Classification Contract

```mermaid
flowchart TD
    A["TCP 100.x.y.z:8653 + Layer 2 PQ Noise_IK complete"] --> B["TailscaleInspector.InspectPeerPath(ctx, peerIP)"]
    B --> C{"LocalAPI Status: CurAddr != '' and PeerRelay == ''?"}
    C -- "Yes" --> D["PathDirect (direct UDP ip:port)"]
    C -- "No" --> E["Bounded LocalAPI Ping(peerIP, PingDisco, <=1.5s)"]
    E --> F{"PingResult.Endpoint != '' and PeerRelay == ''?"}
    F -- "Yes" --> D
    F -- "No, DERPRegionID != 0 or Status.Relay != '' or PeerRelay != ''" --> G["PathDERP (relayed via DERP region code/ID + InfeasibleReason)"]
    F -- "LocalAPI unreachable / raw loopback test" --> H["PathUnknown (UNVERIFIED)"]
    G --> I{"require_direct == true?"}
    H --> I
    I -- "Yes" --> J["Close bearer fail-closed & report direct infeasible"]
    I -- "No (default)" --> K["Allow session with prominent RELAYED / UNVERIFIED warning"]
```

- **Never claim direct without proof**: `PathDirect` is set **if and only if** Tailscale LocalAPI (`Status.Peer[k].CurAddr` or `PingDisco` `PingResult.Endpoint`) reports a non-empty direct UDP `ip:port` and `PeerRelay == ""`.
- **DERP and Peer-Relay**: Both Tailscale DERP (`DERPRegionID != 0` / `CurAddr == ""`) and Tailscale `PeerRelay` are classified as relayed (`PathDERP`), never `PathDirect`.

### 4.2 Exact User-Facing Output (`/status`, `/proof`, Banner, and Transitions)

1. **Verified Direct P2P (`Kind == PathDirect`)**:
   - Banner:
     `◆ P2P direct · tailscale-system (direct 203.0.113.14:41641, 4.2ms) · Noise_IK(X25519+ML-KEM-768)`
   - `/status`:
     `p2p status: mode=tier1 transport=tailscale bearer=tailscale-system path=direct endpoint=203.0.113.14:41641 rtt=4.2ms derp=none tailscale_peer=mirai.tailnet.ts.net(100.101.102.103) peer=9a1b2c3d4e5f6071 ... honcho=disabled ota=on-demand`
   - `/proof` additions:
     ```text
     network_path:  DIRECT P2P (verified via Tailscale LocalAPI + Disco)
     ts_nodes:      chrome.tailnet.ts.net -> mirai.tailnet.ts.net (100.101.102.103:8653)
     ts_endpoint:   203.0.113.14:41641 (direct UDP WireGuard · rtt=4.2ms)
     sibyl_relay:   not used (honcho=disabled · background_ota=disabled)
     ```
2. **Relayed via Tailscale DERP (`Kind == PathDERP`)**:
   - Banner (warning style):
     `⚠ P2P RELAYED via Tailscale DERP (tok#7, 28.5ms) — direct UDP P2P infeasible on this network; E2EE protected by WireGuard + PQ Noise_IK`
   - `/status`:
     `p2p status: mode=tier1 transport=tailscale bearer=tailscale-system path=relayed(tailscale-derp:tok#7) endpoint=none rtt=28.5ms direct_infeasible="direct UDP hole-punching did not converge" ... honcho=disabled ota=on-demand`
   - `/proof` additions:
     ```text
     network_path:  RELAYED via Tailscale DERP (NOT direct P2P — direct UDP path infeasible)
     ts_nodes:      chrome.tailnet.ts.net -> mirai.tailnet.ts.net (100.101.102.103:8653)
     ts_derp:       region=tok (id=7) · rtt=28.5ms
     infeasible:    direct UDP hole-punching did not converge (UDP blocked or symmetric NAT)
     sibyl_relay:   not used (honcho=disabled · background_ota=disabled)
     ```
3. **Unverified (`Kind == PathUnknown`, e.g. raw loopback socket test)**:
   - `/status`: `path=unknown(unverified)`
   - `/proof`: `network_path:  UNVERIFIED (Tailscale LocalAPI unavailable for target; direct P2P not claimed)`
4. **Re-evaluation on Reconnect and Network Change**:
   - `p2pConnector` runs active `InspectPeerPath` immediately after every `Reconnect()` and passive `LocalClient.Status` inspection on each 30s stream keepalive tick (plus on every `/status` and `/proof`). Any transition (`direct -> derp-relay` or `derp-relay -> direct`) prints a timestamped live notice (`⚠ Tailscale path degraded: direct -> RELAYED via DERP (tok)` or `◆ Tailscale path upgraded: DERP (tok) -> DIRECT P2P (203.0.113.14:41641)`), and triggers fail-closed disconnect if `require_direct: true`.

---

## 5. Stability, Reconnection & Log Hygiene

1. **Eliminating `NeedsLogin` Spin & Login-URL Persistence**:
   - `mode=system` queries `tailscaled` preflight (`3s` timeout) and exits 1 immediately with `Tailscale is not logged in (state: NeedsLogin). Run 'tailscale up' and retry.`
   - Opt-in `mode=tsnet` bounds startup to `15s`, aborts immediately on `NeedsLogin`/`NeedsMachineAuth` when `AuthKey == ""`, closes the `tsnet.Server`, and releases `.geminus-tsnet.lock`.
   - `tsnetUserLogf` scrubs every `https?://\S+` URL -> `[REDACTED-TAILSCALE-AUTH-URL]` and `tskey-\S+` -> `[REDACTED-TSKEY]`, deduplicates repeated lines, and caps output to 5 distinct lines per minute. Interactive `geminus p2p tsnet-login` refuses to run unless both `stdin` and `stdout` are interactive TTYs.
2. **Single Host Instance**:
   - `mode=system` shares the single OS `tailscaled` daemon across `geminised node` and unlimited `geminus` sessions with zero lock files.
   - Opt-in `mode=tsnet` uses one host-level `<HERMES_HOME>/p2p/tsnet/host` (`0700`) directory instead of per-peer `state_dir`s.
3. **Keepalive, Backoff, Clean Shutdown, and Mid-Turn No-Replay**:
   - OS TCP keepalive (`15s`) + Layer 2 encrypted `FrameKindCover` keepalive (`30s`) + server `5m` idle timeout (`RecvEncryptedWithIdleTimeout`) detect half-open NAT/Wi-Fi drops promptly.
   - `p2pConnector.Reconnect` uses 5 jittered exponential attempts (`250ms`, `500ms`, `1s`, `2s`, `4s`) for transient drops, while short-circuiting immediately (0 retries) on permanent errors (`ErrTailscaleUnavailable`, `ErrTailscaleNotLoggedIn`, `ErrTailscaleKeyExpired`, `ErrPeerUnauthorized`).
   - **Mid-turn no-replay preserved**: Pre-send failures (`ErrPromptNotSent`) reconnect and send once; mid-turn drops after `PromptEnvelope` transmission **never** replay the prompt, reconnecting only for subsequent turns while `msg1ReplayGuard` and `p2p_bridge.py`'s persistent `ReplayGuard` block duplicates.

---

## 6. Security, Privacy & Least-Privilege Access Boundaries

### 6.1 Layer Composition: What Tailscale Adds vs What Layer 2/3 Provide

- **Added by Tailscale (Layer 1)**: Authenticated mesh reachability, NAT traversal (STUN/Disco/UPnP/NAT-PMP), automatic HTTPS/443 DERP fallback without operating a Sibyl relay, outer WireGuard encryption, and tailnet/ACL network isolation (`tcp/8653` unreachable from the public Internet; `geminised` binds strictly to Tailscale interface IPs, blocking local LAN scans).
- **Not provided by Tailscale (enforced by Geminus Layer 2 & Layer 3)**:
  - **Post-Quantum HNDL Confidentiality (A5)**: WireGuard uses classical Curve25519; Layer 2 `Noise_IK(X25519 + ML-KEM-768)` + epochal `ML-KEM-768` Double Ratchet protects recorded DERP/WAN traffic against future quantum decryption.
  - **Zero Trust in Coordination / DERP Servers (A3)**: Compromising Tailscale's control plane or a DERP server cannot forge pinned `PeerPublic` identities or decrypt/inject Layer 2 frames.
  - **Target-Bound Human Authority & Sibling Isolation (A4 / IF-7)**: Compromising a sibling tailnet host cannot pass `AcceptResponderHandshake` unless pinned in `authorized_clients/`, and cannot issue or redirect prompts without the owner's offline `geminus_human.key` signed for `target_peer_pubkey`.
  - **Inner Size Bucket Shaping (IF-6)**: Strict `256B / 1024B / 4096B / k*4096B` padding and `40–80ms` coalescing inside the encrypted stream.

### 6.2 Least-Privilege Tailnet ACL / Tag Guidance & Key Expiry

Recommended Tailscale policy (HuJSON — **requires owner approval before applying to live tailnet**):

```json
{
  "tagOwners": {
    "tag:geminus-node": ["autogroup:owner"]
  },
  "acls": [
    {
      "action": "accept",
      "src": ["autogroup:owner"],
      "dst": ["tag:geminus-node:8653"]
    }
  ]
}
```

- Client laptops stay user-owned (`autogroup:owner`) with standard key expiry enabled (e.g. 180 days) and expose **zero** listening ports.
- Unattended agent hosts (`mirai`, `sibyl`) carry `tag:geminus-node` (tagged server keys do not expire unexpectedly during unattended operation and have **no** ACL permission to initiate inbound connections back to owner laptops or sibling `tag:geminus-node:8653` ports).

### 6.3 At-Rest Hygiene & Background Metadata Minimisation

- Directories (`<HERMES_HOME>/p2p`, `store`, `authorized_clients`, `tsnet/host`): `0700`.
- Secret/state files (`identity.key`, `geminus_human.key`, `geminus.json`, `*.enc.jsonl`, `.geminus-tsnet.lock`): `0600` with handle-level UID/mode checks on Unix (`ReadPrivateFileChecked`) and owner-only protected DACLs on Windows (`identity_windows.go`).
- Zero background OTA calls (`auto_update_check: false` default), zero Honcho calls, zero Mozilla Push calls, zero external DNS queries for peer names (IP-literal dial from LocalAPI netmap), and zero raw prompts/keys/auth-URLs in logs.

### 6.4 Network Observer Visibility Matrix

> **Explicit Privacy Boundary**: Default Tailscale mode is **P-CERT Tier 1 (`P-CERT-Core`)** authenticated P2P, **not** Tor-level anonymity. It does not conceal tailnet participation from Tailscale's control plane or public IP endpoints from the authenticated direct peer or a Global Passive Adversary (A6). Users requiring IP anonymity must explicitly run `--p2p --p2p-tier 2` (Tor v3 `.onion`).

| Observer | What They CAN Observe | What They CANNOT Observe |
|---|---|---|
| **Local LAN / Wi-Fi Neighbour** | Encrypted WireGuard UDP packets (typically UDP/41641) or TLS 1.3 TCP/443 packets to DERP; packet timing and bucketed byte volume. Cannot TCP-probe `:8653` because `geminised` binds only to `tailscale0`/`utun` IPs. | Prompts, agent outputs, harness/model names, `geminus` wire strings, session IDs, or PQ-protected plaintext (even under HNDL). |
| **ISP / Transit AS (A1)** | Direct mode: WireGuard UDP flow between client public IP and peer public IP. DERP mode: TLS 1.3 TCP/443 flow to Tailscale DERP server IP (hiding remote peer IP from a single-sided ISP) plus `tailscaled` control/DERP SNI/DNS. | Inner TCP port `8653`, `geminus` protocol usage inside WireGuard, prompts/outputs, or Layer 2/3 keys. |
| **Tailscale Control Plane (`controlplane.tailscale.com`) & Tailnet Admin** | Tailnet account/SSO identity, machine hostnames, OS versions, advertised endpoint IPs/ports, online timestamps, and key expiry. | Whether/when direct `geminus` turns occur over direct WireGuard, prompt/output content, or Layer 2 (`identity.key`) / Layer 3 (`geminus_human.key`) private keys. Cannot MITM pinned peers. |
| **Tailscale DERP Relay Server (only when direct UDP fails)** | Source public IP of connecting nodes, target WireGuard node public key, relayed packet timestamps, and bucketed encrypted frame sizes. | WireGuard plaintext or Layer 2 Hybrid PQ (`ML-KEM-768`) plaintext (quantum HNDL-safe even if DERP records ciphertext). |
| **Compromised Sibling Tailnet Device (A4)** | Tailnet peer list/IPs permitted by tailnet ACLs. Blocked at Layer 1 from `:8653` if recommended ACLs are active; rejected at Layer 2 (`ErrPeerUnauthorized`) and Layer 3 (`ErrTargetPeerMismatch`) even if ACLs are flat. | Any prompt/output between owner and other peers; cannot execute or redirect prompts on other peers. |

---

## 7. Restricted Networks Behaviour & Testing Limits

| Network Condition | Expected Runtime Behaviour | User-Visible Surface |
|---|---|---|
| Normal home/mobile broadband or same-LAN NAT | Tailscale establishes direct UDP WireGuard (or upgrades DERP -> direct UDP within ~0.2–2s via Disco) | `◆ P2P direct · tailscale-system (direct <ip:port>, <rtt>)` |
| Outbound UDP blocked (corporate/hotel/campus Wi-Fi) or dual hard symmetric NAT | `tailscaled` automatically tunnels WireGuard over **DERP HTTPS/TCP 443**; Layer 2 PQ `Noise_IK` runs inside it | `⚠ P2P RELAYED via Tailscale DERP (<region>) — direct UDP P2P infeasible` (or fail-closed exit if `require_direct: true`) |
| Captive portal not yet accepted, or TLS-intercepting proxy untrusted by `tailscaled` | `tailscaled` cannot authenticate control/DERP TLS; `geminus` fails closed within bounded timeout | Actionable error naming `tailscaled` state / unreachable peer; zero unencrypted fallback |
| All outbound Internet + LAN blocked | Physical reachability impossible; fails closed within dial/status timeout | Actionable error (`peer unreachable` / `tailscaled offline`); zero cloud queue fallback |

- **Testing Ethics & Boundary**: All restricted-network tests must run **only on owner-authorized networks and hosts** (e.g., via fake `TailscaleInspector` states in automated unit tests, and owner-approved temporary local host packet-filter rules on the owner's own test machine during `t7`). Never evade, tunnel around, or disable third-party corporate/ISP firewalls or endpoint controls.

---

## 8. Verification & Test Plan (Offline Automated vs Gated Live)

### 8.1 Offline Automated Gates (Executed in `t1`–`t6`, Zero Approval Required)

1. **Plan Contract Validation**:
   - Command: `python3 fly-face/scripts/validate_plan.py repo/plans/tailscale-default/plan.json` (or from `repo/`: `birkin plan verify plans/tailscale-default/plan.json --no-receipt --json`)
   - Expected: `{"valid": true, "errors": []}`, exit `0`.
2. **Unit Tests — Tailscale LocalAPI Fake, Peer Resolution, Bind Guard, & Path Truth (`t1`)**:
   - Command: `go test -race -count=1 -v ./internal/p2p -run 'TestTailscale'`
   - Expected: `PASS` covering `PathDirect`, `PathDERP` (DERP region + `PeerRelay`), `PathUnknown`, DERP->Direct Disco upgrade, `require_direct=true` rejection, `NeedsLogin`/expired/offline preflight errors, MagicDNS vs ambiguous `HostName` resolution, and `0.0.0.0:8653` / LAN IP bind rejection.
3. **Unit Tests — `tsnet` `NeedsLogin` Fail-Fast & 10,000-Line Auth-URL Flood Redaction (`t2`)**:
   - Command: `go test -race -count=1 -v ./internal/p2p -run 'TestTSNet|TestNewTailscaleServer|TestSetTSNetUserLogSink|TestListenTailscaleTSNet'`
   - Expected: `PASS`; `NeedsLogin` aborts fast and releases lock; `0` occurrences of `login.tailscale.com` or `tskey-` in captured stderr/sink; `<= 5` emitted lines.
4. **Unit Tests — Zero-Config `<peer>.pub.json` Discovery & No-Silent-Relay Migration (`t3`)**:
   - Command: `go test -race -count=1 -v ./internal/profile`
   - Expected: `PASS`; `<peer>.pub.json` auto-discovers as `tailscale` (`mode=system`, `:8653`); legacy `default_transport: "relay"` is ignored by default without dialling relay; `tier: 2` `.onion` stays on Tor; `0600` `.bak` migration works.
5. **Integration & Negative Auth Tests — Loopback System-Mode P2P, No-Honcho/No-Relay/No-OTA Defaults, Path Recheck, & Mid-Turn No-Replay (`t4`, `t5`)**:
   - Command: `go test -race -count=1 -v ./internal/chat ./test`
   - Expected: `PASS`; `geminus mirai` with zero flags completes PQ + Ed25519 turns over loopback `tailscale-system`; mock Honcho, mock Sibyl WSS relay, and mock OTA HTTP servers each record **`0` requests**; unpinned client key (`ErrPeerUnauthorized`), wrong server pubkey, wrong owner key, `0644` private key file, and cross-peer A4 prompt redirection (`ErrTargetPeerMismatch`) all fail closed; mid-turn drop executes prompt at most once and re-evaluates path on reconnect.
6. **`-tags notsnet`, Cross-Build, Python Bridge, Out-of-the-Box Self-Verify, & Formal Proofs (`t6`)**:
   - Commands:
     - `CGO_ENABLED=0 go test -tags notsnet -count=1 ./...` -> `PASS` (zero `tailscale.com/tsnet` dependency).
     - `go vet ./... && go test -race -count=1 ./...` -> `PASS`.
     - `python3 -m unittest discover -s plugin/geminish/tests -v && GEMINISE_CONFIG=/nonexistent pytest -p no:cacheprovider plugin/tests -q` -> `PASS`.
     - `go run ./cmd/geminus verify` -> `VERIFIED: 6/6 P2P cryptographic & wire-privacy invariants passed`, exit `0`.
     - `bash scripts/crossbuild.sh` -> builds 6 OS/arch binaries (`darwin`, `linux`, `windows` x `amd64`, `arm64`) with `CGO_ENABLED=0`.
     - When installed on verification host: `lean verification/pcert/lean/P2PInvariants.lean` (`0 sorry`) and `proverif verification/pcert/proverif/01_handshake_auth_and_nonredirect.pv` (`RESULT not event(PeerAAcceptedPromptForB) is true`).

### 8.2 Owner-Approval-Gated Live Multi-Host Verification (`t7` — Blocked)

Separated strictly into blocked task `t7` (`status: "blocked"`, gated by `Q1-owner-live-tailscale-approval`). Covers two-host OS Tailscale direct UDP verification, controlled local-firewall UDP-block DERP fallback verification, reconnect/path-shift reporting, and cleanup of the stuck live `tsnet` process/log. Anything not physically exercised (e.g., live Windows host if only macOS/Linux hosts are enrolled) must be explicitly recorded as **untested** in `plans/tailscale-default/live-verification-report.md`.

---

## 9. Explicit Owner Approval Gates (Stop Conditions — Do Not Execute Without Approval)

None of the following actions are authorised during planning or during offline code implementation (`t1`–`t6`). Each is a hard stop condition requiring explicit owner approval (`Q1-owner-live-tailscale-approval`):

1. **Installing or starting system software/services**: Installing Tailscale (`brew`, `apt`, `.pkg`, App Store) or enabling/starting `tailscaled` system daemons or `systemd`/`launchd` units on any host.
2. **Tailnet creation, login, or credential minting**: Creating a tailnet, running `tailscale up` / `geminus p2p tsnet-login`, generating OAuth clients or `TS_AUTHKEY` secrets, or generating production `~/.hermes/p2p/` keys on live machines.
3. **Tailnet ACL, tag, or key-expiry changes**: Applying `tag:geminus-node`, modifying Tailscale admin ACL HuJSON, or disabling key expiry on server nodes.
4. **Live host process or config mutation**: Killing the currently stuck `geminus p2p node --listen tailscale:mode=tsnet,addr=:0` daemon, rotating/deleting its live log and `tsnet` state directory, editing live `~/.hermes/geminus.json` or `~/.hermes/geminise.json`, or adding temporary local packet-filter rules for DERP fallback testing.
5. **External Git or release publication**: Pushing branches/tags to GitHub, triggering `scripts/release.sh` or Sibyl OTA builds (`POST /geminus/updates/<version>`), or publishing GitHub Releases.

---

## 10. Defaults Chosen Without Owner Input & Open Questions

### 10.1 Non-Material Defaults Chosen Without Owner Input

Per `fly-face` procedure (record defensible parameter/taste defaults rather than stalling implementation):

1. **Primary backend**: `mode = "system"` (OS `tailscaled` / Tailscale.app); `mode = "tsnet"` retained as explicit rootless opt-in.
2. **Default Tailscale P2P TCP port**: `8653` (continuing `8651` updates server, `8652` blind relay, and existing `8653` Tailscale test port convention).
3. **DERP fallback policy**: Allowed by default (`require_direct: false`) so restricted UDP-blocked networks work out of the box, paired with an unmistakable `⚠ RELAYED via Tailscale DERP (<region>) — direct UDP P2P infeasible` banner/status/proof warning; strict `require_direct: true` config toggle available for direct-only enforcement.
4. **Background OTA in P2P sessions**: `auto_update_check: false` by default (zero automatic Sibyl HTTP calls during P2P sessions; manual `/update` and `geminus update` remain available on demand).
5. **Timeouts & caps**: `3s` LocalAPI preflight timeout; `1.5s` bounded initial `PingDisco` path-verification budget; `15s` opt-in `tsnet` startup timeout before `NeedsLogin` fail-fast; `5 lines/min` deduplicated `tsnet` user-log cap with mandatory URL/`tskey-` redaction; `15s` OS TCP keepalive + `30s` L2 encrypted cover keepalive + passive path recheck; 5-attempt jittered reconnect backoff (`250ms..4s`).
6. **Conventional key/state paths under `<HERMES_HOME>`**: `p2p/identity.key` (`0600`), `geminus_human.key` (`0600`), `p2p/peers/<peer>.pub.json`, `p2p/authorized_clients/<client>.pub.json`, and (only when `tsnet` is explicitly enabled) `p2p/tsnet/host` (`0700`).

### 10.2 Open Questions

- **`Q1-owner-live-tailscale-approval`** *(blocks `t7` only; `t1`–`t6` are `ready`)*: Owner approval to install/start Tailscale on target hosts where missing, enroll hosts into the owner's tailnet, apply `tag:geminus-node:8653` ACLs, clean up the stuck `tsnet` process/log and migrate live `~/.hermes/geminus.json`, and run two-host live direct-vs-DERP verification.
