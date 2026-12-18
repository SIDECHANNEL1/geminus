# geminus architecture

This document describes how the code works today. [docs/protocol.md](protocol.md) specifies the records and wire formats exchanged; [docs/p2p-privacy-spec.md](p2p-privacy-spec.md) specifies P2P privacy boundaries, observer visibility, and certification scope; this document explains the shape and the design decisions.

## What geminus is for

The owner works on several computers and wants to stay at one of them: type to the agent on another computer and see what it does, without walking over and without relaying through a second agent that rephrases things.

geminus is the client for that and nothing else. It does not run a model and does not start or drive an agent program directly.

- **Default P2P mode (`geminus PEER`, `geminus p2p`, `geminised`)**: connects directly over OS-managed Tailscale (`mode=system`, TCP port `8653` bound strictly to verified Tailscale interface IPs) beneath Layer 2 Hybrid PQ `Noise_IK(X25519 + ML-KEM-768)` and Layer 3 target-bound Ed25519 signatures. It emits zero Honcho, Sibyl relay, Mozilla Push, or external DNS requests, disables background OTA polling by default, pins `0600` pairwise identities (`0700` dirs / owner-only Windows DACLs), and optionally persists `0600` ChaCha20-Poly1305 encrypted transcripts in `LocalStore`.
- **Deprecated central Honcho mode (`--legacy-honcho`)**: explicitly opted into when needed (scheduled EOL in `v1.0.0`). In this legacy mode, geminus opens no ports and stores no local session files; personas, harnesses, conversations, and defaults live in Honcho.

## Shape

Default Tailscale P2P mode (`geminus PEER` ↔ `geminised node` ↔ `cli.py p2p-exec`):

```
 this computer (owner)            Tailscale Layer 1 (WG / DERP)            remote agent host
┌──────────────────────┐   TCP 100.x.y.z:8653 (IP-literal, 0 DNS)   ┌──────────────────────────┐
│ geminus              │ ═══════════════════════════════════════════▶│ geminised node           │
│  ├─ L3 Ed25519 sign  │   Direct UDP WireGuard (or DERP TCP/443    │  ├─ Tailscale bind guard │
│  ├─ L2 PQ Noise_IK   │   with explicit RELAYED warning)           │  ├─ L2 PQ Noise_IK + DR  │
│  └─ LocalAPI / Disco │ ◀═══════════════════════════════════════════│  └─ L3 p2p_bridge.py     │
└──────────────────────┘                                             │     └─▶ hermes/claude/…  │
                                                                     └──────────────────────────┘
```

Explicit `--legacy-honcho` mode:

```
 this computer                         Honcho                      the persona's computer
┌───────────┐   HTTPS (outgoing)   ┌───────────┐   HTTPS (outgoing)   ┌───────────────────────┐
│  geminus  │ ───────────────────▶ │ sessions  │ ◀─────────────────── │ bridge (in geminish's │
│           │ ◀─────────────────── │ messages  │ ───────────────────▶ │ resident poller)      │
└───────────┘                      │ peers     │                      │   └─▶ hermes / claude │
      │                            └───────────┘                      │       / codex / …     │
      └── empty POST to Mozilla push ("doorbell") ───────────────────▶└───────────────────────┘
```

| Package | Responsibility |
|---|---|
| `cmd/geminus` | `main` only (routes `geminus p2p` to `internal/p2p`; routes `geminus [PEER]`, `verify`, `persona`, `update`, and `--p2p` to `internal/chat`). |
| `cmd/geminised` | Standalone pure-Go P2P daemon (`init`, `trust`, `migrate-config`, `tsnet-login`, `keygen`, `owner-keygen`, zero-ID stateless blind `relay`, edge `node` defaulting to Tailscale `mode=system` `:8653` with `--bridge-cmd`, `dial`, and `verify`). |
| `internal/p2pcrypto` | Stdlib-only Layer 2 E2E session: Hybrid PQ `Noise_IK` (`X25519` + `crypto/mlkem` `ML-KEM-768`), Double Ratchet with epochal ML-KEM re-encapsulation (1-RTT full PCS healing), strict bucket padding (`256B`/`1024B`/`4096B`/`k*4096B`, encrypted inner cover/data kind), 40–80ms coalescing, randomized BTP intro slots, and `0600`/Windows-ACL key hygiene. |
| `internal/p2pwire` | Stdlib-only Layer 3 transport-neutral canonical Ed25519 owner signatures bound to `target_peer_pubkey`, peer-signed records, fail-closed policy state machine, and `0600` encrypted `LocalStore`. |
| `internal/p2p` | Pluggable Layer 1 transport registry (`Driver` / `Registry`), multi-listener `ServeMultiListeners`, CLI (`init`, `trust`, `migrate-config`, `tsnet-login`, `node`, `dial`, `verify`), Tailscale `mode=system` driver with LocalAPI/Disco `TailscaleInspector` (`tailscale.com/client/local` in standard builds; `tailscale status --json` / `ping` under `-tags notsnet`), hardened opt-in `tsnet` backend (`-tags notsnet` stubbed), Direct UDP with BTP + Silent Drop, 1-hop/2-hop blind WSS relays, Nostr (`kind 21077`), and Tier 2 Tor v3 SOCKS5. |
| `internal/profile` | Discovers identity-only P2P peers from `<HERMES_HOME>/p2p/peers/<name>.pub.json` alongside `geminus.json` and `p2p/routes/*.json`, synthesises Tailscale `mode=system` `:8653` default routes while ignoring legacy relay/tsnet defaults, preserves Tier 2 Tor routes, implements `PlanConfigMigration`/`MigrateLocalConfig`, and reads legacy `honcho.json`/`geminise.json` when requested. |
| `internal/chat` | Fail-closed Tailscale-default peer router (`peer_router.go`, `p2p_default.go`), connector/reconnect & path-transition monitor (`p2p_reconnect.go`), terminal UI and slash commands (`/proof`, `/status`, `/reconnect`, `/transport`, `/update`), and explicit `--legacy-honcho` client. |
| `internal/wire` | Legacy Honcho protocol: record shapes, HMAC/Ed25519 signatures, node cards, and doorbell. |
| `internal/honcho` | Honcho HTTP client used only when `--legacy-honcho` is explicitly enabled (direct or tunneled over `GE2E` v1); `honchotest` is an in-memory Honcho for tests. |
| `internal/e2ee` / `cmd/geminus-e2ee-proxy` | Zero-dependency RFC 8439 ChaCha20-Poly1305 + HKDF-SHA256 `GE2E` v1 HTTP envelope and loopback terminating proxy for legacy Honcho tunneling. |
| `internal/version` | The version string. |
| `internal/updates`, `internal/updates/server`, `internal/updates/build`, `cmd/geminus-latest-channel` | Signed on-demand OTA updates (manifest signing, release builds from git tags, atomic binary swap). |

Pure Go (`CGO_ENABLED=0`) across `darwin`, `linux`, and `windows` (`amd64`/`arm64`). `internal/p2pcrypto`, `internal/p2pwire`, `internal/e2ee`, and `internal/wire` use the Go standard library only; `go.mod` includes `tailscale.com` for LocalAPI inspection and opt-in `tsnet`, while `-tags notsnet` compiles without `tailscale.com/tsnet`.

## Decisions

**OS-managed system Tailscale (`mode=system`) is the default; embedded `tsnet` is an explicit opt-in.** Running `geminus PEER` or `geminised node` without transport flags uses OS-managed `tailscaled` (`mode=system`, fixed TCP port `8653`). Sharing the host daemon gives ~0ms warm WireGuard startup, supports unlimited concurrent `geminus` tabs and `geminised node` on one machine with zero `.state` lock contention, and avoids creating synthetic nodes or spinning in `NeedsLogin`. Embedded `tsnet` (`p2p.tailscale_mode: "tsnet"` or `--listen tailscale:mode=tsnet,...`) remains available as an explicit opt-in for rootless containers without `/dev/net/tun` or host `tailscaled`.

**Fail-closed routing with zero silent fallback.** Normal `geminus PEER`, bare `geminus`, `geminus persona`, and `/persona` never contact Honcho (`includeHoncho=false`), never dial Sibyl WSS relays (`relay`/`relay2`), never emit Nostr or Mozilla Push calls, and never downgrade Tier 2 (`tier: 2` / `.onion`) peers to Tailscale. If `<HERMES_HOME>/p2p/peers/<PEER>.pub.json` or local `identity.key` / `geminus_human.key` is missing, `geminus` exits 1 with `geminus p2p init` / `geminus p2p trust` instructions. Legacy `default_transport: "relay"` / flat `relay` / `transports.tailscale` (`mode: "tsnet"`) entries in `geminus.json` are ignored with a one-line notice unless explicitly invoked via `--transport <name>`, and `geminus p2p migrate-config [--dry-run|--apply]` cleans them up while preserving UI preferences and Tier 2 Tor peers. Legacy Honcho requires explicit `--legacy-honcho` (or `"transport": "legacy-honcho"`).

**Strict Tailscale interface binding and IP-literal dialing.** In `mode=system`, `geminised node` queries `TailscaleInspector.LocalBindIPs` and binds TCP `8653` strictly to the host's verified Tailscale IPv4 (`100.64.0.0/10`) and/or IPv6 (`fd7a:115c:a1e0::/48`) interface addresses—rejecting `0.0.0.0:8653`, `[::]:8653`, and LAN/WAN IPs with `ErrInvalidTransport` (explicit loopback `127.0.0.1` / `[::1]` is permitted for local loopback tests). On the client side, `ResolvePeer` preflights `tailscaled` within `3s` (failing fast on `NeedsLogin`, stopped daemon, expired local/peer key, or offline peer), resolves deterministically (`tailscale_node` override → IP literal / FQDN → unique MagicDNS short label → unique `HostName`, failing closed on duplicates), and dials the resolved Tailscale IP literal through `noDNSResolver`—emitting zero external DNS queries.

**Identity-only pairing on top of WireGuard (Layer 1 + Layer 2 + Layer 3).** Two commands (`geminus p2p init` and `geminus p2p trust <peer> <pub.json>`) plus remote `authorized_clients/` and `owner_pub` replace per-peer route JSON. Retaining pinned Layer 2 PQ `PeerPublic` (`Ed25519` + `X25519` + `ML-KEM-768`) and offline Layer 3 `geminus_human.key` remains mandatory: Tailscale WireGuard uses classical Curve25519 and trusts `controlplane.tailscale.com`, whereas Layers 2 and 3 protect recorded DERP/WAN traffic against quantum HNDL adversaries (A5), prevent control-plane or DERP MITM (A3), and enforce target-bound owner authority and sibling isolation (A4 / IF-7).

**Direct-vs-DERP path truth.** `TailscaleInspector` inspects LocalAPI `Status` plus a bounded `<=1.5s` `PingDisco` probe (falling back to `tailscale status --json` and `tailscale ping --c=1 --timeout=2s` under `-tags notsnet`). A path is classified `PathDirect` **only** when a non-empty direct UDP `ip:port` is confirmed with empty `PeerRelay`; Tailscale DERP and `PeerRelay` are classified `PathDERP` (`⚠ RELAYED via Tailscale DERP (<region>) — direct UDP P2P infeasible`); unavailable LocalAPI reports `PathUnknown` (`UNVERIFIED`). `p2pConnector` re-evaluates path truth on reconnect/switch and passively on every 30s encrypted `FrameKindCover` keepalive tick, emitting live transition notices and failing closed if `require_direct: true` is set.

**Stability, log hygiene, and mid-turn no-replay.**
- `mode=system` preflight fails closed in `3s` on `NeedsLogin` / `NeedsMachineAuth` (`run 'tailscale up'`).
- Opt-in `mode=tsnet` uses a single host-level directory (`<HERMES_HOME>/p2p/tsnet/host`, `0700`) and host-derived node name `geminus-<sanitized-os-hostname>`, bounds startup to `15s` (closing and releasing `.geminus-tsnet.lock` immediately on `NeedsLogin`/`NeedsMachineAuth` without `TS_AUTHKEY` or expired key), scrubs `https?://...` / `login.tailscale.com` URLs and `tskey-*` tokens in `tsnetUserLogf` with deduplication and a 5 distinct lines/minute cap, and restricts `geminus p2p tsnet-login` to interactive TTYs only.
- Connections pair `15s` OS TCP keepalive, `30s` Layer 2 cover keepalives, and a `5m` server idle timeout with 5 jittered reconnect attempts (`250ms..4s`)—aborting with zero retries on permanent errors (`ErrTailscaleUnavailable`, `ErrTailscaleNotLoggedIn`, `ErrTailscaleNeedsLogin`, `ErrTailscaleKeyExpired`, `ErrTailscalePeerNotFound`, `ErrTailscaleAmbiguousPeer`, `ErrTailscaleDirectRequired`, `ErrPeerUnauthorized`, `ErrTargetPeerMismatch`).
- Mid-turn drops after `PromptEnvelope` transmission never replay the in-flight prompt; only `ErrPromptNotSent` reconnects and sends once.

**Background OTA polling disabled by default.** P2P sessions set `auto_update_check: false` by default, emitting zero automatic HTTP requests to Sibyl on startup or idle tickers while keeping explicit `/update` and `geminus update` functional on demand (and disabled completely in Tier 2 Tor and `--p2p`).

**The prompt is passed word for word.** Whether a computer may run a prompt is decided by cryptographic signature verification bound to the target peer, not by wrapping prompt text in warnings. Agent output is printed verbatim with control characters stripped (`chat.Printer`).

**The agent program's own non-interactive mode.** The bridge runs one process per prompt in the mode each program provides (`claude -p --resume`, `codex exec resume`, `hermes chat --continue`, …) using the owner's interactive login shell `PATH` so the resolved binary matches an interactive terminal.

**Legacy Honcho mode (`--legacy-honcho`) decisions.** Only when `--legacy-honcho` is explicitly selected, Honcho serves as the central session/message store, an empty POST to Mozilla Push acts as a wake-up doorbell, and mid-turn steers use signed `SteerLabel` records.

## The bridge

In default P2P mode, `geminised node --bridge-cmd` spawns `plugin/geminish/cli.py p2p-exec` (`plugin/geminish/p2p_bridge.py`), a fail-closed JSONL stdio worker that independently verifies canonical Ed25519 owner signatures bound to `target_peer_pubkey` via `p2p_wire.verify_prompt_for_target`, rejects unsupported `tuning.mode` options before execution, persists `(target_peer, session_id, turn_nonce)` replay rejection, and streams local agent runtime deltas and final outputs back to `geminised` with zero Honcho, Sibyl relay, OTA, or push imports.

In explicit `--legacy-honcho` mode, the bridge lives in `geminish`'s resident poller (`bridge.py`), polling pending `kind: geminus` sessions and writing signed output pieces back to Honcho.

## Trust

Default P2P mode enforces three-layer trust separation:

1. **Layer 1 (Tailscale / WireGuard + least-privilege ACLs)**: Isolates `tcp/8653` inside the owner's tailnet and prevents LAN/WAN exposure. Recommended Tailscale ACL HuJSON policy (apply only with explicit owner approval):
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
   Owner laptops remain user-owned (`autogroup:owner`) with standard key expiry (e.g. 180 days) and expose zero listening ports; unattended agent hosts use `tag:geminus-node` so server keys do not expire unexpectedly and cannot initiate inbound connections back to owner laptops or sibling `:8653` nodes.
2. **Layer 2 (`internal/p2pcrypto`)**: Pairwise static `PeerPublic` pinning (`authorized_clients/*.pub.json`, `peers/*.pub.json`), Hybrid PQ `Noise_IK(X25519 + ML-KEM-768)` + epochal ML-KEM Double Ratchet, and `{256, 1024, 4096, k*4096}` bucket padding without outer cover flags. Prevents control-plane/DERP MITM (A3), quantum HNDL decryption (A5), and unauthorized sibling access.
3. **Layer 3 (`internal/p2pwire`, `p2p_bridge.py`)**: Canonical Ed25519 owner prompt signatures bound to `target_peer_pubkey` (`geminus_human.key`) and persistent replay rejection block cross-peer prompt redirection (A4 / IF-7).
4. **At-rest hygiene**: `0700` directories (`p2p`, `peers`, `authorized_clients`, `store`, `tsnet/host`) and `0600` private/config/store/lock files (`identity.key`, `geminus_human.key`, `geminus.json`, `geminus.json.bak`, `*.enc.jsonl`, `.geminus-tsnet.lock`) enforced via handle-level `f.Stat()` UID/mode checks on Unix and protected owner-only DACLs on Windows (`identity_windows.go`).

In deprecated `--legacy-honcho` mode, records are signed with the `geminise.json` shared group secret (or Ed25519 when `geminus_human.key` is configured with `human_auth: "ed25519_only"`).

## Updates

Releases are built and signed by `geminus-latest-channel` on `sibyl.haunted.fail/geminus/updates` (`GEMINUS_UPDATES_URL`).

- **On-demand in P2P mode**: Background startup and periodic OTA checks are **off by default** (`p2p.auto_update_check: false`). Users invoke `geminus update` or `/update` manually when desired (disabled completely in Tier 2 Tor and `--p2p`).
- **Signed requests and signed builds**: Requests are signed with the `geminise.json` group secret; manifests are signed by sibyl's release-only Ed25519 key (`internal/updates/key.go`). Sibyl builds only tagged releases (`vX.Y.Z`) with `GOTOOLCHAIN=local` and `GOPROXY=off`.
- **Atomic replacement**: Downloads are verified for signature, strictly newer version, size, and SHA-256 before atomic rename beside the running binary (`geminus.exe.old` cleanup on Windows).

## What goes on the screen

Agent output is printed as it arrives. Nothing from outside can control the terminal: `chat.Printer` strips control characters and bidirectional overrides from everything it prints, keeping only the few colour codes `geminus` writes itself, and values shown inside a line are flattened to one line.

On a terminal, the bottom rows form a live region (`frame.go`, `live.go`, `editor.go`, `keys.go`, `width.go`, `tty_*.go`, `rich.go`, `p2p_rich.go`, `p2p_tui_commands.go`) showing the prompt box, path truth subtitle (`DIRECT P2P`, `⚠ RELAYED via Tailscale DERP`, or `UNVERIFIED`), active turn status, and hints. Three goroutines touch the live region under one lock. When stdin or stdout is not a terminal, `geminus` runs line by line and echoes piped lines.

## Tests

| Level | What runs | What it shows |
|---|---|---|
| `internal/p2pcrypto`, `internal/p2pwire` | PQ `Noise_IK` handshake/ratchet, target-bound Layer 3 wire/store, `0600`/Windows-ACL hygiene | PFS/1-RTT PCS healing, bucket padding without outer cover flags, randomized BTP intro slots, fail-closed policy, A4 non-redirect |
| `internal/p2p` | Tailscale `mode=system` fake LocalAPI tests, hardened `tsnet` tests, multi-listener, CLI setup/node/dial, relays, UDP Silent Drop, Tor SOCKS5 | `PathDirect`/`PathDERP`/`PathUnknown`, `require_direct`, `0.0.0.0:8653` bind rejection, `NeedsLogin` fail-fast, 10k-line auth-URL/token redaction + 5-line/min cap, `p2p init`/`trust`/`migrate-config`/TTY-only `tsnet-login` |
| `internal/profile` | Zero-config `<peer>.pub.json` discovery, route synthesis, config migration | Identity-only discovery, legacy `relay`/`tsnet` non-selection with notice, Tier 2 Tor preservation, `0600` `.bak` migration |
| `internal/chat` | Tailscale-default peer router, reconnect/path-transition monitor, TUI/live emulator (`vt_test.go`), legacy `--legacy-honcho` | Zero Honcho/relay/background-OTA requests by default, path transitions, mid-turn no-replay, AST zero-Honcho/OTA import boundary |
| `test` | Compiled `geminus` / `geminised` E2E (`p2p_binary_test.go`, `p2p_tailscale_cli_test.go`, `updates_test.go`, legacy Honcho bridge tests) | Loopback `tailscale-system` PQ turns, negative auth/redirect rejections, `p2p init`/`trust`/`migrate-config`/non-TTY `tsnet-login`, UDP/relay/Tor guardrails; default tests exercise Tailscale fail-closed behaviour while legacy Honcho and relay E2E tests explicitly opt in (`--legacy-honcho` / `--transport relay`) |
| `geminish` Python tests | `plugin/geminish/tests` & `plugin/tests` | Fail-closed `p2p_bridge.py` (`cli.py p2p-exec`) target-bound Ed25519 verification, replay rejection, `tuning.mode` checks, and legacy Honcho bridge |
| `go run ./cmd/geminus verify` | Built-in 6-check self-verify | PQ handshake, Double Ratchet PQ PCS, A4 non-redirect, replay rejection, UDP Silent Drop, bucket alignment |

**Verification boundaries**: Offline regression gates pass in this working tree: `go vet ./...`, full `go test -race -count=1 ./...`, `CGO_ENABLED=0 go test -tags notsnet -count=1 ./...`, the Python suites (60 unittest, 116 offline pytest), `go run ./cmd/geminus verify` (6/6 PASS), the 6-target `CGO_ENABLED=0` cross-build, Lean 4, ProVerif (5/5 true), and `git diff --check` all exited 0 using fake `TailscaleInspector` instances and loopback sockets. Live multi-host OS `tailscaled` NAT/DERP interoperability (`t7`) and live Windows runtime execution (Windows Named Pipe Tailscale, live kernel DACL creation, and Windows `/update` binary replacement; cross-compiled and statically audited only) were not performed.
