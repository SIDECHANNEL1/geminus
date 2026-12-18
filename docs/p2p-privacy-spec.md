# geminus P2P Privacy-Specialized Architecture Specification

Status: Implemented (`CGO_ENABLED=0` pure Go; `internal/p2pcrypto` and `internal/p2pwire` stdlib-only; `tailscale.com` used for LocalAPI path inspection and opt-in `tsnet`, removable with `-tags notsnet`)
Contract: [docs/p2p-certification-contract.md](p2p-certification-contract.md)
Audit Baseline: [VERDICT.md](../verification/pcert/97d30f02f79bd268bf47491f8ec4e5c21dcb2103/VERDICT.md) (Round 3: Tier 1 CERTIFIED, Tier 2 CERTIFIED)

## 1. Overview

`geminus` uses fail-closed, central-server-free P2P transport by default (`geminus PEER` and `geminised node`) over OS-managed Tailscale (`mode=system`, TCP port `8653`) beneath Layer 2 post-quantum encryption and Layer 3 target-bound owner signatures. No Honcho server, Sibyl relay, Nostr relay, or Mozilla Push endpoint is contacted in the default path.

The P2P Privacy stack enforces strict three-layer separation:

```text
Layer 3: internal/p2pwire + plugin/geminish/p2p_wire.py & p2p_bridge.py
  - Canonical Ed25519 owner prompts bound to target_peer_pubkey (blocks A4 redirection)
  - Peer-signed outputs, stream deltas, and node cards (zero shared HMAC)
  - Fail-closed transport policy (zero silent fallback to Honcho, Sibyl relay, Nostr, push, or plaintext)
  - Profile-scoped ChaCha20-Poly1305 encrypted LocalStore (0700/0600 on Unix; owner-only ACLs on Windows)
          |
Layer 2: internal/p2pcrypto (End-to-End Post-Quantum Session)
  - Hybrid PQ Noise_IK handshake (X25519 + Go stdlib crypto/mlkem ML-KEM-768)
  - Signal-style Double Ratchet + periodic ML-KEM-768 re-encapsulation
    (1-RTT / 2 half-steps for full PCS recovery after live responder DH+KEM compromise;
     re-attached transition headers + crossed-ratchet resilience)
  - Strict bucket padding (256B / 1024B / 4096B / k*4096B) + 40-80ms stream coalescing
    (encrypted inner frame kind; no outer flagCover bit)
  - Briar/Bramble BTP rotating ephemeral demux tags (O(1) lookup, zero cleartext PeerID,
    cross-endpoint CSPRNG intro-slot randomization, pre-session epoch refresh)
          |
Layer 1: internal/p2p (Pluggable Outer Bearers — Zero Static IDs / Zero Group Keys)
  - Tier 1 Default Bearer: OS-managed Tailscale (mode=system, TCP 8653 bound strictly to
    verified Tailscale interface IPs 100.64.0.0/10 & fd7a:115c:a1e0::/48; IP-literal dial;
    hardened opt-in tsnet under <HERMES_HOME>/p2p/tsnet/host; LocalAPI + Disco path truth)
  - Tier 1 Alternate Opt-In Bearers: Direct UDP (BTP + Silent Drop), 1-hop/2-hop zero-ID
    blind WSS relays, or serverless Nostr (kind 21077) via explicit --transport / --listen
  - Tier 2 High-Anonymity Bearer: Pure-Go SOCKS5 (RFC 1928 ATYP=0x03) for Tor v3 .onion
    circuits with zero local DNS queries (--tier 2 rejects --udp-listen, enforces
    loopback-only --tcp-listen, and never downgrades to Tailscale or Tier 1)
```

## 2. Cryptographic & Wire Hygiene Guarantees

1. **Zero shared group keys & randomized BTP intro slots (IF-1)**: Every peer pair `(A, B)` has independent static identities (`Ed25519` + `X25519` + `ML-KEM-768`), independent pairwise BTP intro secrets, and independent ephemeral handshake/ratchet keys. Handshake introduction tags use CSPRNG-randomized starting slot blocks (`IntroSlotBlockSize=8` across `IntroWindowSlots=1024`) via `RandomIntroSlotStart` so fresh endpoint instances within the same 5-minute epoch do not collide on slot `0`, and listener intro tag windows refresh proactively across epochs before a session exists.
2. **Zero-ID stateless relays (IF-2)**: `geminised relay` holds no accounts, no peer names, no static public keys, no decryption keys, and no disk logs. Non-loopback relays enforce TLS 1.3; in 2-hop mode (`--allow-hop-forward` on hop 1), hop 1 never observes peer B's endpoint, hop 2 never observes peer A's origin IP, and `ValidateHopTarget` blocks plaintext/private/loopback targets by default (with optional `--hop-allowlist`).
3. **Zero protocol fingerprint strings on the wire (IF-3)**: Neutral WebSocket path (`/v1/events`), standard RFC 6455 headers only, zero custom `X-*` headers, plain `404 Not Found` on non-WebSocket HTTP probes, and pseudorandom BTP-tagged UDP datagrams.
4. **True Silent Drop (IF-4)**: Any UDP datagram failing O(1) `TagTable` lookup is discarded immediately with zero bytes returned.
5. **Fail-closed privacy policy & Tier 2 CLI guardrails (IF-5)**: `ModeP2PPrivacyTier1` and `ModeP2PPrivacyTier2` never fall back automatically to plaintext, central Honcho, Sibyl relays (`relay`/`relay2`), Nostr, or third-party push services. Tier 2 (`tier: 2`, `onion`, `tor_socks5`, or `default_transport: "tor"`) peers never downgrade to Tailscale or another Tier 1 bearer. `--tier 2` explicitly rejects `--udp-listen` and enforces loopback-only `--tcp-listen` (for local Tor v3 `HiddenServicePort` forwarding).
6. **Qualified PCS healing & traffic-analysis shaping (IF-6)**:
   - **PCS recovery scope**: A single outgoing X25519 + ML-KEM-768 ratchet step heals immediately against compromise of symmetric root/chain keys or prior sender ephemeral keys. However, if an adversary holds the responder's **live** X25519 + ML-KEM-768 private keys together with the root key, that adversary can still derive the shared secrets for an initiator-only first half-step encapsulated to those compromised public keys. Full PCS recovery after live responder DH+KEM key compromise therefore requires **1-RTT (two half-steps, one in each direction)** so the compromised peer rotates its own DH + ML-KEM-768 keypairs and mixes fresh uncompromised entropy into the root key. Unacknowledged transition headers are re-attached so lost/reordered UDP datagrams and crossed bidirectional ratchet steps recover without wedging the session.
   - **Bucket padding & cover-traffic indistinguishability**: Every Layer 2 handshake and session frame is padded strictly into `{256, 1024, 4096}` or exact multiples of `4096` bytes; streaming deltas are coalesced on a clamped `40-80ms` micro-cadence with optional cover ticks. The unencrypted outer header carries **no** `flagCover` bit — frame kind (`FrameKindData` vs. `FrameKindCover`) is stored exclusively inside the AEAD-encrypted inner prefix so idle cover ticks and data ticks in the same bucket are indistinguishable on the wire.
7. **Target-bound owner authority & IF-7 verification scope (IF-7)**:
   - **Runtime enforcement**: Both Go (`internal/p2pwire`) and Python (`plugin/geminish/p2p_wire.py` + `plugin/geminish/p2p_bridge.py`) enforce canonical Ed25519 owner signature verification bound to `target_peer_pubkey`, rejecting cross-peer prompt redirection (`ErrTargetPeerMismatch`); `p2p_bridge.py` also enforces persistent `(target_peer, session_id, turn_nonce)` replay rejection.
   - **Formal verification scope**: ProVerif models (`verification/pcert/proverif/01_handshake_auth_and_nonredirect.pv`) verify the symbolic target-binding discipline (`not event(PeerAAcceptedPromptForB)`) under a Dolev-Yao adversary and ideal cryptographic primitives (uninterpreted AEAD, HKDF, DH, IND-CCA2 ML-KEM, and Ed25519 constructors). The proof establishes the modeled target-binding protocol discipline rather than a mechanical extraction from Go or Python source code.
8. **At-rest hygiene on Unix and Windows (IF-8)**: Private key files (`identity.key`, `geminus_human.key`, `peer.key`, `owner.key`), `geminus.json`, `geminus.json.bak`, `.geminus-tsnet.lock`, and encrypted `LocalStore` directories/files enforce `0700` directory and `0600` file permissions via handle-based checks (`ReadPrivateFileChecked` / `WritePrivateFileAtomic`). On Unix, the open file handle is verified via `f.Stat()` for regular file type, `0600` mode (`mode & 0o077 == 0`), and owner UID matching `os.Geteuid()`. On Windows (`internal/p2pcrypto/identity_windows.go`), staging files are created directly with a protected owner-only security descriptor (`O:<ownerSID>D:P(A;;GA;;;<ownerSID>)`) via `CreateFileW`, and loaded handles are verified via `GetSecurityInfo(f.Fd(), ...)` to reject any non-owner allow ACE or unprotected DACL.
9. **Metadata minimisation (IF-9)**:
   - **Zero background OTA polling**: `p2p.auto_update_check` defaults to `false`; P2P sessions make zero automatic startup or periodic HTTP requests to Sibyl. Explicit `/update` (Tier 1 unless `--no-ota`) and `geminus update` run only on demand; Tier 2 Tor and `--p2p` disable OTA completely.
   - **Zero Honcho/Sibyl/DNS calls in default path**: Peer discovery (`geminus`, `geminus persona`, `/persona`) reads `<HERMES_HOME>/p2p/peers/*.pub.json` locally (`includeHoncho=false`), and `tailscale` `mode=system` dials by Tailscale IP literal through `noDNSResolver` with zero external DNS lookups.
   - **Log scrubbing**: Prompts, private keys, `https://login.tailscale.com/...` URLs, and `tskey-*` secrets are never written to process logs.

### Layer Composition: What Tailscale Adds vs What Layers 2 & 3 Provide

- **Added by Tailscale (Layer 1)**: Authenticated tailnet mesh reachability, NAT traversal (STUN/Disco/UPnP/NAT-PMP), automatic HTTPS/TCP 443 DERP fallback when UDP fails, outer Curve25519 WireGuard encryption, and tailnet/ACL network isolation (`tcp/8653` unreachable from the public Internet and local LAN scans blocked by strict Tailscale interface binding).
- **Not provided by Tailscale (enforced by Geminus Layer 2 & Layer 3)**:
  - **Post-Quantum HNDL Confidentiality (A5)**: WireGuard uses classical Curve25519; Layer 2 `Noise_IK(X25519 + ML-KEM-768)` + epochal `ML-KEM-768` Double Ratchet protects recorded DERP/WAN traffic against future quantum decryption.
  - **Zero Trust in Coordination / DERP Servers (A3)**: A compromised Tailscale control plane or DERP server cannot forge pinned `PeerPublic` identities or decrypt/inject Layer 2 frames.
  - **Target-Bound Human Authority & Sibling Isolation (A4 / IF-7)**: Another tailnet host cannot pass `AcceptResponderHandshake` unless pinned in `authorized_clients/*.pub.json`, and cannot issue or redirect prompts without the offline `geminus_human.key` signed for `target_peer_pubkey`.
  - **Inner Size Bucket Shaping (IF-6)**: Strict `256B / 1024B / 4096B / k*4096B` padding and `40–80ms` coalescing inside the encrypted stream.

## 3. Tailscale-Default Layer 1 Architecture, Access Boundaries & Key Expiry

- **Strict bind & IP-literal dial (`mode=system`)**:
  - `geminised node` (`--tier 1` with no `--listen`/`--udp-listen`/`--tcp-listen`/`--relay`) binds TCP `8653` strictly to the host's verified Tailscale IPv4 (`100.64.0.0/10`) and/or IPv6 (`fd7a:115c:a1e0::/48`) interface addresses (`READY TAILSCALE-SYSTEM <ip>:8653`), rejecting `0.0.0.0`, `::`, and non-Tailscale LAN/WAN IPs with `ErrInvalidTransport` (while allowing explicit `127.0.0.1` / `[::1]` for loopback tests).
  - `geminus PEER` preflights `tailscaled` (`3s` timeout), failing closed immediately on `NeedsLogin`/`NeedsMachineAuth`, stopped daemon, expired local or peer keys, or offline peers (and warning on connect if local key expiry is within 7 days). Peer lookup resolves `tailscale_node` override → Tailscale IP literal / FQDN → unique MagicDNS first label → unique `HostName` (failing closed with `ErrTailscaleAmbiguousPeer` on duplicate hostnames), then dials the Tailscale IP literal (`100.64.0.0/10` preferred, then `fd7a:115c:a1e0::/48`) via `noDNSResolver` with `15s` OS TCP keepalive.
- **Least-privilege tailnet ACL & key-expiry policy (HuJSON — apply only with explicit owner approval)**:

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

  - Owner laptops stay user-owned (`autogroup:owner`) with standard key expiry enabled (e.g. 180 days) and expose zero listening ports.
  - Unattended agent hosts (`mirai`, `sibyl`) carry `tag:geminus-node`: tagged server keys do not expire unexpectedly during unattended operation, and have no ACL permission to initiate inbound connections to owner laptops or sibling `tag:geminus-node:8653` ports.
- **Hardened opt-in `tsnet` (`p2p.tailscale_mode: "tsnet"` or `--listen tailscale:mode=tsnet,...`)**:
  - Disabled under `-tags notsnet`.
  - Uses a single host-level state directory `<HERMES_HOME>/p2p/tsnet/host` (`0700` dir, `0600` `.geminus-tsnet.lock` and state files; falls back to `os.UserConfigDir()/geminus/tsnet/host` only if `HERMES_HOME` cannot be resolved) and node name `geminus-<sanitized-os-hostname>`.
  - Non-interactive `Dial`/`Listen` bound startup to `15s`, closing the `tsnet.Server` and releasing `.geminus-tsnet.lock` immediately on `NeedsLogin`/`NeedsMachineAuth` without `TS_AUTHKEY` or on expired keys (`ErrTailscaleNeedsLogin`).
  - `tsnetUserLogf` redacts every `http(s)://...` URL and `login.tailscale.com` path (`[REDACTED-TAILSCALE-AUTH-URL]`) plus `tskey-*` secrets (`[REDACTED-TSKEY]`), deduplicates lines, and caps output at 5 distinct lines per minute.
  - Interactive enrollment uses `geminus p2p tsnet-login`, which refuses to run unless both `stdin` and `stdout` are interactive TTYs.

## 4. Direct-vs-DERP Path Truth

`TailscaleInspector` (`tailscale.com/client/local` in standard builds; `tailscale status --json` and `tailscale ping --c=1 --timeout=2s` in `-tags notsnet` builds) classifies every Tailscale connection without ever labelling a relayed or unverified connection as direct:

- **`PathDirect` (`direct`)**: Assigned strictly when LocalAPI `Status.Peer[k].CurAddr` or bounded `<=1.5s` `PingDisco` `Endpoint` reports a valid non-empty direct UDP `ip:port` and `PeerRelay == ""`.
- **`PathDERP` (`relayed`)**: Assigned when `DERPRegionID != 0`, `DERPRegionCode != ""`, `CurAddr == ""` with `Relay != ""`, or `PeerRelay != ""`, recording region code/ID, latency, and `InfeasibleReason`.
- **`PathUnknown` (`UNVERIFIED`)**: Assigned when LocalAPI is unavailable or the target IP is absent from the netmap (e.g. raw loopback tests).

Exact user-facing surfaces:
- **Banner**: `◆ P2P DIRECT P2P · tailscale-system (direct <ip:port>, <rtt>) · Noise_IK(X25519+ML-KEM-768)` / `◆ DIRECT P2P (<ip:port>, <rtt>)` vs `⚠ P2P RELAYED via Tailscale DERP (<region>, <rtt>) — direct UDP P2P infeasible on this network; E2EE protected by WireGuard + PQ Noise_IK` vs `⚠ P2P path UNVERIFIED (Tailscale LocalAPI unavailable for target; direct P2P not claimed)`.
- **`/status`**: `path=direct endpoint=<ip:port> rtt=<rtt> derp=none ...` vs `path=relayed(tailscale-derp:<region>) endpoint=none rtt=<rtt> direct_infeasible="..." ...` vs `path=unknown(unverified) endpoint=none ...`.
- **`/proof`**: `network_path: DIRECT P2P (verified via Tailscale LocalAPI + Disco)` vs `RELAYED via Tailscale DERP (NOT direct P2P — direct UDP path infeasible)` (or `RELAYED via Tailscale DERP / PeerRelay (...)`) vs `UNVERIFIED (Tailscale LocalAPI unavailable for target; direct P2P not claimed)`, plus `ts_nodes:`, `ts_endpoint:` or `ts_derp:` / `ts_peer_relay:` / `infeasible:`, and `sibyl_relay: not used (honcho=disabled · background_ota=disabled)`.
- **Dynamic re-evaluation & `require_direct: true`**: `p2pConnector` runs active `InspectPeerPath` on connect, reconnect, and `/transport` switches, and passive `InspectPeerPathStatusOnly` on each `30s` encrypted `FrameKindCover` keepalive tick and on `/status`/`/proof`. Path changes emit live timestamped notices (`◆ [HH:MM:SS] Tailscale path upgraded: ...` / `⚠ [HH:MM:SS] Tailscale path degraded: ...`). Setting `require_direct: true` fails closed (`ErrFailClosed` + `ErrTailscaleDirectRequired`) whenever `Kind != PathDirect`.

## 5. Observer Metadata Visibility Matrix

> **Explicit Privacy Boundary**: Default Tailscale mode is **P-CERT Tier 1 (`P-CERT-Core`)** authenticated P2P, **not** Tor-level anonymity. It does not conceal tailnet participation from Tailscale's control plane or public IP endpoints from the authenticated direct peer or a Global Passive Adversary (A6). Users requiring IP anonymity must explicitly use Tier 2 Tor (`--p2p --p2p-tier 2`, or `tier: 2` / `.onion`), which never downgrades to Tailscale.

| Observer | What They CAN Observe | What They CANNOT Observe |
|---|---|---|
| **Local LAN / Wi-Fi Neighbour** | Encrypted WireGuard UDP packets (typically UDP/41641) or TLS 1.3 TCP/443 packets to DERP; packet timing and bucketed byte volume. Cannot TCP-probe `:8653` because `geminised` binds strictly to Tailscale interface IPs. | Prompts, agent outputs, harness/model names, `geminus` wire strings, session IDs, or PQ-protected plaintext (even under HNDL). |
| **ISP / Transit AS (A1)** | Direct mode: WireGuard UDP flow between client public IP and peer public IP. DERP mode: TLS 1.3 TCP/443 flow to Tailscale DERP server IP (hiding remote peer IP from a single-sided ISP) plus `tailscaled` control/DERP SNI/DNS. | Inner TCP port `8653`, `geminus` protocol usage inside WireGuard, prompts/outputs, or Layer 2/3 keys. |
| **Tailscale Control Plane (`controlplane.tailscale.com`) & Tailnet Admin** | Tailnet account/SSO identity, machine hostnames, OS versions, advertised endpoint IPs/ports, online timestamps, and key expiry. | Whether/when `geminus` turns occur over direct WireGuard, prompt/output content, or Layer 2 (`identity.key`) / Layer 3 (`geminus_human.key`) private keys. Cannot MITM pinned peers. |
| **Tailscale DERP Relay Server (only when direct UDP fails)** | Source public IP of connecting nodes, target WireGuard node public key, relayed packet timestamps, and bucketed encrypted frame sizes. | WireGuard plaintext or Layer 2 Hybrid PQ (`ML-KEM-768`) plaintext (quantum HNDL-safe even if DERP records ciphertext). |
| **Compromised Sibling Tailnet Device (A4)** | Tailnet peer list/IPs permitted by tailnet ACLs. Blocked at Layer 1 from `:8653` when recommended ACLs are active; rejected at Layer 2 (`ErrPeerUnauthorized`) and Layer 3 (`ErrTargetPeerMismatch`) even if ACLs are flat. | Any prompt/output between owner and other peers; cannot execute or redirect prompts on other peers. |

## 6. Restricted Networks Behaviour & Testing Limits

| Network Condition | Expected Runtime Behaviour | User-Visible Surface |
|---|---|---|
| Normal home/mobile broadband or same-LAN NAT | Tailscale establishes direct UDP WireGuard (or upgrades DERP → direct UDP via Disco) | `◆ P2P DIRECT P2P · tailscale-system (direct <ip:port>, <rtt>)` |
| Outbound UDP blocked (corporate/hotel/campus Wi-Fi) or dual hard symmetric NAT | `tailscaled` tunnels WireGuard over **DERP HTTPS/TCP 443**; Layer 2 PQ `Noise_IK` runs inside it | `⚠ P2P RELAYED via Tailscale DERP (<region>, <rtt>) — direct UDP P2P infeasible` (or fail-closed exit if `require_direct: true`) |
| Captive portal not yet accepted, or TLS-intercepting proxy untrusted by `tailscaled` | `tailscaled` cannot authenticate control/DERP TLS; `geminus` fails closed within bounded timeout | Actionable `tailscaled` error; zero unencrypted or cloud fallback |
| All outbound Internet + LAN blocked | Physical reachability impossible; fails closed within dial/preflight timeout | Actionable error (`tailscaled` / peer offline or unreachable); zero Honcho/relay/push fallback |

- **Testing Ethics & Boundary**: Restricted-network tests must run **only on owner-authorized networks and hosts** (e.g. fake `TailscaleInspector` states in automated offline tests, and owner-approved temporary local host packet-filter rules on owner test hardware during live validation). Never evade, tunnel around, or disable third-party firewalls, MDM profiles, TLS inspection, or endpoint security controls.

## 7. CLI, Interactive TUI & Python Bridge Integration

### 7.1 Zero-Flag Tailscale-Default TUI (`geminus PEER`) & Migration

- `geminus PEER` (or bare `geminus`) discovers trusted peers from `<HERMES_HOME>/p2p/peers/<name>.pub.json` alongside `geminus.json` and `p2p/routes/*.json`, connects over Tailscale `mode=system` `:8653` with zero Honcho or background OTA requests, and fails closed with `geminus p2p init` / `geminus p2p trust` guidance when keys are absent.
- Legacy `geminus.json` `default_transport: "relay"|"relay2"|"nostr"|"udp"`, flat `relay`/`hop1`/`hop2`/`udp`, and per-peer `transports.tailscale` `mode: "tsnet"` settings are ignored by default with a one-line notice; `geminus p2p migrate-config [--dry-run|--apply]` strips them atomically (`0600`, saving `0600` `geminus.json.bak`) while preserving UI settings and Tier 2 Tor peers.
- Explicit opt-ins: `--transport <name>` / `/transport <name>`, `--legacy-honcho` (deprecated, EOL `v1.0.0`), and `--p2p` (`--p2p-tier 1|2`, e.g. Tier 2 Tor v3 `.onion` validated as a 56-char base32 `.onion:<port>` destination with zero OTA or clearnet calls).
- `geminus verify` runs the 6-check compiled P2P cryptographic & wire-privacy suite and prints local Tailscale default mode, OTA state, and reachable peer path truth.

### 7.2 Standalone Daemon & Subcommand CLI (`geminus p2p` / `geminised`)

Both `geminus p2p ...` and standalone `geminised ...` expose the same pure-Go CLI:

- `geminus p2p init [--home DIR] [--no-owner-key]`
- `geminus p2p trust [--home DIR] <peer> <pub.json>`
- `geminus p2p migrate-config [--dry-run|--apply] [--config PATH] [--home DIR]`
- `geminus p2p tsnet-login [--state-dir DIR] [--hostname NAME] [--control-url URL] [--auth-key-env VAR] [--timeout DUR]` (interactive TTY on stdin and stdout required)
- `geminus p2p keygen --out <peer.key> --pub <peer.pub.json>`
- `geminus p2p owner-keygen --out <owner.key>`
- `geminus p2p relay --listen <addr> [--tls-cert ... --tls-key ...] [--allow-hop-forward] [--hop-allowlist <hosts>]`
- `geminus p2p node [--identity <peer.key>] [--peer-pub <client.pub.json> ...] [--authorized-clients <dir>] [--owner-pub <hex> ...] [--tier 1|2] [--listen <driver>:k=v,... | --udp-listen <addr> | --tcp-listen <loopback:port> | --relay <url> --slot-in <hex> --slot-out <hex>] [--store-dir <dir>] [--cover] [--serve] [--conn-timeout <dur>] [--turn-timeout <dur>] [--bridge-cmd <cmd> | --exec <cmd>]` (defaults with `--tier 1` and no listener flags to Tailscale `mode=system` `:8653`, `<HERMES_HOME>/p2p/identity.key`, `authorized_clients/*.pub.json`, and `geminise.json` `human_pubkeys` or `p2p/owner.pub`)
- `geminus p2p dial --identity <client.key> --peer-pub <peer.pub.json> --owner-key <owner.key> (--tailscale <addr> | --udp <addr> | --relay <url> | --hop1 <url> --hop2 <url> | --tor-socks5 <addr> --onion <v3-onion:port>) --prompt <text>`
- `geminus p2p verify`

### 7.3 Fail-Closed Python Agent Runtime Bridge (`plugin/geminish/p2p_bridge.py`)

To execute real local agent runtimes (`hermes`, `claude`, `codex`, `grok`, `pi`, `opencode`) on the remote peer without Honcho, `geminised node --bridge-cmd` spawns the fail-closed stdio worker `plugin/geminish/cli.py p2p-exec` (backed by `plugin/geminish/p2p_bridge.py`):

- Command: `python3 plugin/geminish/cli.py p2p-exec --local-peer-pub <hex> --owner-pub <hex> [--cwd <dir>] [--replay-state <path>] [--timeout <sec>]`
- Wire protocol: `geminised` writes one signed JSON `PromptEnvelope` per stdin line; `p2p_bridge.py` independently re-verifies the canonical Ed25519 signature and `target_peer_pubkey` via `p2p_wire.verify_prompt_for_target`, rejects unsupported `tuning.mode` combinations for the selected runtime before execution, enforces fail-closed `(target_peer, session_id, turn_nonce)` replay rejection (persisted across worker restarts in both Go and Python), dispatches to the local agent runtime, and streams JSONL `delta` and final `output` objects back on stdout.
- Isolation: `cli.py p2p-exec` fast-paths directly into `p2p_bridge.py` with zero Honcho, central relay, OTA, or third-party push imports or network calls (IF-5 / IF-7 / IF-9).

## 8. Certification Status & Known Boundaries

See the historical Gate 4 Round 3 audit record in [VERDICT.md](../verification/pcert/97d30f02f79bd268bf47491f8ec4e5c21dcb2103/VERDICT.md) (pinned to signed commit `97d30f0`, followed by post-Round-3 hardening commits verified against Stage 4 `--live-tor require` including external-interface DNS monitoring; that historical record is not a pass of this working tree):

- **Tier 1 (`P-CERT-Core`)**: **CERTIFIED (`PASS`)** on ProVerif 2.05, Lean 4 (`0 sorry`), race-enabled Go/Python adversarial test suites, and Stage 4 live PCAP forensics. Does not claim IP anonymity against A6 (Global Passive Adversary), against the Tailscale control plane/DERP in Tailscale mode, or against a direct peer.
- **Tier 2 (`P-CERT-Anon`)**: **CERTIFIED (`PASS`)** with strict `--tier 2` CLI guardrails (`--udp-listen` rejected, literal loopback `--tcp-listen` enforced before and after `net.Listen`, strict 56-char Tor v3 `.onion:<port>` destination validation, zero downgrade to Tailscale) and real public Tor v3 Onion Service circuit capture (`Tor 0.4.9.17`, `0` DNS queries on both loopback and default-route external interface, `0` forbidden wire strings, `100%` L2 bucket alignment). Does not claim anonymity against A6 (Global Passive Adversary).
- **Offline vs live Tailscale & Windows boundaries**:
  - Offline regression gates pass in this working tree: `go vet ./...`, full `go test -race -count=1 ./...`, `CGO_ENABLED=0 go test -tags notsnet -count=1 ./...`, Python unittest (60 OK), offline pytest (116 passed), `go run ./cmd/geminus verify` (6/6 PASS), the 6-target `CGO_ENABLED=0` cross-build, Lean 4, ProVerif (5/5 true), and `git diff --check` all exited 0.
  - Live multi-host OS `tailscaled` NAT/DERP interoperability (`t7`) and live Windows kernel runtime execution (Windows Named Pipe Tailscale, creation-time DACL `identity_windows.go`, and `/update` binary replacement; statically audited and cross-compiled only) have not been executed on live hosts.
- **Formal model boundary**: ProVerif and Lean 4 models prove symbolic/mathematical invariants under ideal cryptographic assumptions and are correlated with the Go/Python implementation via code audit and adversarial test suites rather than automated AST extraction.
