# geminus protocol

How `geminus` (the client) and remote agent nodes talk.

- **Default P2P protocol (Tailscale Layer 1 + PQ Layer 2 + Ed25519 Layer 3)**: `geminus PEER` connects over OS-managed Tailscale (`mode=system`, TCP port `8653`) carrying length-prefixed Layer 2 Hybrid PQ `Noise_IK(X25519 + ML-KEM-768)` + Double Ratchet frames and Layer 3 target-bound Ed25519 envelopes directly to `geminised node` and `plugin/geminish/cli.py p2p-exec`. Zero Honcho, Sibyl relay, Mozilla Push, or external DNS requests are made. See [Default P2P Protocol](#default-p2p-protocol-tailscale-layer-1--pq-layer-2--ed25519-layer-3) and [docs/p2p-privacy-spec.md](p2p-privacy-spec.md).
- **On-demand releases**: `geminus update` / `/update` fetches signed builds from `geminus-latest-channel` only when invoked (background OTA polling is off by default in P2P sessions). See [Releases](#releases).
- **Deprecated central Honcho protocol (`--legacy-honcho`)**: used only when explicitly opted into (scheduled EOL in `v1.0.0`). See [Legacy Honcho Protocol (`--legacy-honcho`, deprecated)](#legacy-honcho-protocol---legacy-honcho-deprecated).

## Default P2P Protocol (Tailscale Layer 1 + PQ Layer 2 + Ed25519 Layer 3)

### Layer composition & framing

1. **Layer 1 (`internal/p2p`)**: Pluggable outer `FrameConn` bearer. Default `geminus PEER` and `geminised node` use `tailscale` (`mode=system`, TCP port `8653`) with length-prefixed stream framing (`WrapNamedStreamFrameConn`). Layer 1 provides authenticated tailnet mesh routing, NAT traversal / DERP TCP-443 fallback, and outer Curve25519 WireGuard transport.
2. **Layer 2 (`internal/p2pcrypto`)**: Pairwise static `PeerPublic` pinning (`Ed25519` + `X25519` + `ML-KEM-768`), Hybrid PQ `Noise_IK(X25519 + ML-KEM-768)` handshake, Signal-style Double Ratchet with epochal `ML-KEM-768` re-encapsulation (1-RTT full PCS healing), strict `{256, 1024, 4096, k*4096}` bucket padding (inner encrypted `FrameKindData` / `FrameKindCover`), and `40–80ms` stream coalescing. Protects against quantum HNDL (A5), compromised Tailscale control-plane/DERP nodes (A3), and unauthorized tailnet siblings.
3. **Layer 3 (`internal/p2pwire`, `plugin/geminish/p2p_wire.py`, `p2p_bridge.py`)**: Transport-neutral canonical JSON `PromptEnvelope`, `AskPayload`, `Delta`, and `Output` records signed by the offline Ed25519 owner seed (`geminus_human.key`) bound explicitly to `target_peer_pubkey` (blocking A4 cross-peer redirection), with persistent `(target_peer, session_id, turn_nonce)` replay rejection and `0700`/`0600` (or Windows owner-only DACL) key and `LocalStore` hygiene.

### Tailscale Layer 1 (`mode=system` default & `mode=tsnet` opt-in)

- **Listener bind guard (`mode=system`)**: When `geminised node` / `geminus p2p node` runs with `--tier 1` (default) and no explicit `--listen`/`--udp-listen`/`--tcp-listen`/`--relay` flag, it listens on `tailscale` `mode=system`, addr `:8653`. `TailscaleInspector.LocalBindIPs` queries local `tailscaled` and binds strictly to the host's verified Tailscale IPv4 (`100.64.0.0/10`) and/or IPv6 (`fd7a:115c:a1e0::/48`) interface addresses (`READY TAILSCALE-SYSTEM <ip>:8653`). Wildcard binds (`0.0.0.0`, `::`) and non-Tailscale LAN/WAN bind IPs are rejected with `ErrInvalidTransport`; explicit loopback IP literals (`127.0.0.1:<port>`, `[::1]:<port>`) are allowed for local tests.
- **Preflight & deterministic peer resolution (`mode=system`)**:
  - `TailscaleInspector.ResolvePeer` queries local `tailscaled` (`3s` preflight timeout). In standard builds it uses `tailscale.com/client/local` (`&local.Client{}`); in `-tags notsnet` builds it runs `tailscale status --json` and `tailscale ping --c=1 --timeout=2s`.
  - Fails closed immediately on `BackendState != "Running"` (`ErrTailscaleNeedsLogin` for `NeedsLogin`/`NeedsMachineAuth`, `ErrTailscaleUnavailable` otherwise), expired local or peer keys (`ErrTailscaleKeyExpired`), or offline peers (`ErrTailscalePeerOffline`). Emits a warning on connect if the local node key expires within 7 days.
  - Peer lookup order: (1) explicit `tailscale_node` override or Tailscale IP literal / full MagicDNS FQDN, (2) unique case-insensitive MagicDNS first label (`mirai.tailnet.ts.net.` → `mirai`), (3) unique case-insensitive `HostName` (duplicate `HostName` without a unique MagicDNS match fails closed with `ErrTailscaleAmbiguousPeer`).
  - Dials `net.JoinHostPort(ip, "8653")` directly by Tailscale IP literal (preferring `100.64.0.0/10`, then `fd7a:115c:a1e0::/48`) using `noDNSResolver` (zero external DNS queries) and `15s` OS TCP keepalive.
- **Hardened opt-in `tsnet` (`mode=tsnet`)**: Enabled only via `p2p.tailscale_mode: "tsnet"` or `--listen tailscale:mode=tsnet,...` (disabled under `-tags notsnet`):
  - Single host-level state directory `<HERMES_HOME>/p2p/tsnet/host` (`0700` dir, `0600` `.geminus-tsnet.lock` and state files; fallback `os.UserConfigDir()/geminus/tsnet/host` if `HERMES_HOME` cannot be resolved) and node name `geminus-<sanitized-os-hostname>`.
  - Non-interactive `Dial`/`Listen` bound startup to `15s` and abort immediately with `ErrTailscaleNeedsLogin` (closing the server and releasing `.geminus-tsnet.lock`) on `NeedsLogin`/`NeedsMachineAuth` when `TS_AUTHKEY` (or `auth_key_env`) is unset, or on expired node keys.
  - `tsnetUserLogf` redacts every `http(s)://...` URL and `login.tailscale.com` path (`[REDACTED-TAILSCALE-AUTH-URL]`) plus `tskey-*` secrets (`[REDACTED-TSKEY]`), deduplicates lines, and caps output at 5 distinct lines per minute.
  - Interactive login is isolated to `geminus p2p tsnet-login`, which refuses to run unless both `stdin` and `stdout` are interactive TTYs.

### Direct-vs-DERP path truth & `require_direct`

`TailscaleInspector.InspectPeerPath` classifies every Tailscale connection into `PathDirect`, `PathDERP`, or `PathUnknown`:

| Classification | Condition | Banner / `/status` / `/proof` output |
|---|---|---|
| `PathDirect` | LocalAPI `Status.Peer[k].CurAddr` or bounded `<=1.5s` `PingDisco` `Endpoint` confirms a non-empty UDP `ip:port` and `PeerRelay == ""` | Banner: `◆ P2P DIRECT P2P · tailscale-system (direct <ip:port>, <rtt>) · Noise_IK(X25519+ML-KEM-768)` / `◆ DIRECT P2P (<ip:port>, <rtt>)`; `/status`: `path=direct endpoint=<ip:port> rtt=<rtt> derp=none`; `/proof`: `network_path: DIRECT P2P (verified via Tailscale LocalAPI + Disco)` + `ts_nodes` + `ts_endpoint` |
| `PathDERP` | `DERPRegionID != 0`, `DERPRegionCode != ""`, `CurAddr == ""` with `Relay != ""`, or `PeerRelay != ""` | Banner: `⚠ P2P RELAYED via Tailscale DERP (<region>, <rtt>) — direct UDP P2P infeasible on this network; E2EE protected by WireGuard + PQ Noise_IK`; `/status`: `path=relayed(tailscale-derp:<region>) endpoint=none rtt=<rtt> direct_infeasible="..."`; `/proof`: `network_path: RELAYED via Tailscale DERP (NOT direct P2P — direct UDP path infeasible)` + `ts_derp` / `ts_peer_relay` + `infeasible` |
| `PathUnknown` | LocalAPI unavailable or target IP absent from netmap (e.g. raw loopback) | Banner: `⚠ P2P path UNVERIFIED (Tailscale LocalAPI unavailable for target; direct P2P not claimed)`; `/status`: `path=unknown(unverified) endpoint=none`; `/proof`: `network_path: UNVERIFIED (Tailscale LocalAPI unavailable for target; direct P2P not claimed)` |

Every `/proof` report also appends `sibyl_relay:   not used (honcho=disabled · background_ota=disabled)`.

- **Path re-evaluation**: `p2pConnector` runs active `InspectPeerPath` (with `<=1.5s` Disco probe) after initial dial, `/reconnect`, and `/transport` switches, and passive `InspectPeerPathStatusOnly` on each `30s` `FrameKindCover` keepalive tick as well as `/status` and `/proof`. Transitions emit timestamped notices (`◆ [HH:MM:SS] Tailscale path upgraded: ...` or `⚠ [HH:MM:SS] Tailscale path degraded: ...`).
- **`require_direct: true`**: Enforced fail-closed (`ErrFailClosed` + `ErrTailscaleDirectRequired`) on dial, reconnect, transport switch, and keepalive recheck whenever `Kind != PathDirect`.

### Keepalive, reconnect backoff, and mid-turn no-replay

- **Keepalive & idle timeouts**: `15s` OS TCP keepalive + `30s` Layer 2 encrypted `FrameKindCover` keepalive + `5m` server idle read timeout (`RecvEncryptedWithIdleTimeout`).
- **Bounded reconnect**: Transient bearer drops retry up to `5` attempts with jittered exponential backoff (`250ms`..`4s`). Non-transient errors (`ErrTailscaleUnavailable`, `ErrTailscaleNotLoggedIn`, `ErrTailscaleNeedsLogin`, `ErrTailscaleKeyExpired`, `ErrTailscalePeerNotFound`, `ErrTailscaleAmbiguousPeer`, `ErrTailscaleDirectRequired`, `ErrPeerUnauthorized`, `ErrInvalidTransport`, `ErrTargetPeerMismatch`) abort immediately with zero retries.
- **Mid-turn no-replay**: Pre-send socket failures (`ErrPromptNotSent`) reconnect and transmit the prompt once. Drops after `PromptEnvelope` transmission never replay the in-flight prompt; the connector reconnects only for subsequent turns.

### Local identity layout, config schema & fail-closed migration

Default paths under `<HERMES_HOME>` (`~/.hermes` on Unix; `%LOCALAPPDATA%\hermes` or `%USERPROFILE%\.hermes` on Windows):

| Path | Mode | Purpose |
|---|---|---|
| `p2p/` (`peers/`, `authorized_clients/`, `tsnet/host/`) | `0700` | Pairwise identity, trust, and opt-in `tsnet` directories |
| `p2p/identity.key` | `0600` | Local static P2P identity (`Ed25519` + `X25519` + `ML-KEM-768`) |
| `p2p/identity.pub.json` | `0644` | Public `PeerPublic` bundle shared out of band |
| `geminus_human.key` | `0600` | Offline owner Ed25519 signing seed (`p2p/owner.key` fallback) |
| `p2p/peers/<peer>.pub.json` | `0644` | Trusted remote peer `PeerPublic` pinned via `geminus p2p trust` |
| `p2p/authorized_clients/<client>.pub.json` | `0644` | Client `PeerPublic` bundles allowlisted by `geminised node` |
| `p2p/owner.pub` (or `geminise.json` `human_pubkeys`) | `0644` / `0600` | Authorized 64-hex Ed25519 owner public keys on `geminised node` |
| `geminus.json` (`geminus.json.bak`) | `0600` | Optional local preferences (`p2p.default_peer`, `p2p.tailscale_mode`, `p2p.require_direct`, `p2p.auto_update_check`, `p2p.peers.<name>.tailscale_node`, UI preferences) |

- **Zero-config discovery & default route synthesis (`internal/profile`)**: Peers are discovered automatically from `p2p/peers/<name>.pub.json` alongside `geminus.json` `p2p.peers` and `p2p/routes/<name>.json`. Tier 1 peers synthesise `tailscale` (`mode=system`, `<TailscaleNode or peer>:8653`) and ignore legacy `default_transport: "relay"|"relay2"|"nostr"|"udp"`, flat `relay`/`hop1`/`hop2`/`udp`, and per-peer `transports.tailscale` `mode: "tsnet"` settings, emitting a one-line notice.
- **Tier 2 Tor non-downgrade**: Any peer with `tier: 2`, `onion`, `tor_socks5`, or `default_transport: "tor"` remains strictly on `tor` (`ModeP2PPrivacyTier2`) and is never downgraded to Tailscale.
- **Migration**: `geminus p2p migrate-config [--dry-run|--apply]` strips deprecated relay/hop/slot/default_transport/per-peer-tsnet fields into minimal config, preserves UI preferences and Tier 2 Tor peers, and saves a `0600` `geminus.json.bak` before atomic `0600` write.

### Pluggable Layer 1 bearers & session switching

Layer 1 bearers implement `FrameConn` (`internal/p2p/bearer.go`) and register with `internal/p2p`'s `Registry` (`tailscale`, `udp`, `relay`, `relay2`, `nostr`, `tor`). Layer 2 and Layer 3 remain identical across all bearers.

- **`tailscale`**: Default `mode=system` (`:8653`) and explicit opt-in `mode=tsnet`.
- **`udp`**: Direct UDP with BTP rotating demux tags and Silent Drop.
- **`relay` / `relay2`**: 1-hop or 2-hop zero-ID stateless blind WSS relays (`/v1/events`, 32-byte unidirectional slots).
- **`nostr`**: Serverless NIP-01 ephemeral events (`kind: 21077`) over WSS relays with fresh ephemeral Schnorr keys and <= 8,192-byte chunking.
- **`tor`**: Tier 2 SOCKS5 (`ATYP=0x03` remote DNS) to 56-char base32 `.onion:<port>` hidden services.
- **Explicit switching**: Clients select an explicit bearer with `--transport <name>` or switch mid-session with `/transport [name]` (`OperatorSwitch` with fresh `Noise_IK` handshake preserving `sessionID`, failing closed on error and forbidding Tier 2 -> Tier 1 downgrade). `geminised node` accepts repeatable `--listen <driver>:k=v,...` specs to serve multiple bearers concurrently into one shared worker pool and `LocalStore` (multiple `tsnet` listeners require distinct `state_dir` values).

## Legacy Honcho Protocol (`--legacy-honcho`, deprecated)

Only when explicitly invoked with `--legacy-honcho` (or `"transport": "legacy-honcho"` in `geminus.json`), `geminus` and `geminish`'s resident poller (`bridge.py`) communicate through Honcho. Neither side listens on a port in that mode.

geminus and geminish share a Honcho workspace in legacy mode. A record belongs to geminus when its metadata says so (below); geminish's mail (`kind: geminise` sessions, `geminise` message metadata) is never read as a geminus record, and the reverse.

## Where things live

| Thing | Honcho object | Written by |
|---|---|---|
| Personas | Workspace peers that the local `geminise.json` lists as `agent` | (existing) |
| What a computer can run | That peer's metadata, key `geminus_node` | The bridge there |
| A conversation | One session, metadata `kind: geminus` | geminus creates it; both write messages |
| What the person said | A message by the human peer; the content is the prompt, verbatim | geminus |
| What the agent answered | Messages by the persona peer; the content is the output, verbatim | The bridge |
| How far a prompt got | The prompt message's metadata, fields `state` and optional `delivery` | The bridge |
| The person's defaults | The human peer's metadata, key `geminus` | geminus |

geminus reads two existing files and writes neither: the Hermes profile's `honcho.json` (Honcho address, workspace, token, this computer's agent, the human's peer name) and `geminise.json` (members and the signing secret).

## Signatures

Honcho has one workspace token and does not prove who wrote a message, so every record that causes an action or is shown as an agent's words is signed with the secret in `geminise.json`:

```
sig = hex( HMAC-SHA256( secret, SHA256(content) || SHA256(label) || decimal(ts) ) )
```

`ts` is the Unix time of signing. The label names the kind of record and what it is bound to, so a signature made for one purpose never verifies for another. No geminish record uses a label that starts with `geminus-`.

### Asymmetric human signing (Ed25519)

To separate human prompt authority from the shared group secret (so a compromised peer computer cannot forge human prompts), the owner may generate an Ed25519 key on their own computer (`geminus keygen` writes `<HERMES_HOME>/geminus_human.key` mode `0600`) and distribute only the 64-hex public key in every bridge's `geminise.json`:

```json
{
  "human_pubkeys": {"h1karu": "<64-hex-ed25519-pubkey>"},
  "geminus": {"human_auth": "ed25519_only"}
}
```

When `<HERMES_HOME>/geminus_human.key` is present, geminus signs human-authored records (prompts, session descriptions, and defaults) with Ed25519 and sets `"sig_alg": "ed25519"`:

```
sig = hex( Ed25519.Sign( human_priv, "geminus-ed25519:" || SHA256(content) || SHA256(label) || decimal(ts) ) )
```

Bridges support `"human_auth": "dual"` (default during migration: verifies Ed25519 when `sig_alg == "ed25519"` and still accepts legacy HMAC) and `"ed25519_only"` (refuses all HMAC-signed prompts).

| Record | content | label |
|---|---|---|
| Prompt | the message content | `geminus-prompt:<session>:<persona>:<harness>:<human>:<nonce>:<H(cwd)>[:<H(model)>:<H(effort)>[:<H(mode)>]]` |
| Steer | the message content | `<Prompt label>:steer:<H(target_nonce)>` |
| Output | the message content | `geminus-output:<session>:<turn>:<seq>:<final 0 or 1>:<ok 0 or 1>:<H(native)>` |
| Node card | harness IDs joined with `,` | `geminus-node:<peer>` |
| Node card options | one entry per harness, joined with `,`; an entry is the ID and its options joined with `:` (`claude:model:effort,opencode:model`) | `geminus-node-options:<peer>` |
| Node card directory | the directory | `geminus-node-cwd:<peer>` |
| Node card capabilities | `v<proto>:<bridge_version>:<sorted unique capabilities joined with ,>` | `geminus-node-caps:<peer>` |
| Session | the title | `geminus-session:<session>:<persona>:<harness>:<human>:<H(cwd)>[:<H(model)>:<H(effort)>[:<H(mode)>]]`, with `ts` = `updated` |
| Defaults | the defaults as JSON text | `geminus-defaults:<human>` |

`H(x)` is the hex SHA-256 of `x`, used for free-form values so that they cannot run into the fields beside them.

The outer bracketed tuning part is present when `model`, `effort`, or `mode` is set (always carrying `<H(model)>:<H(effort)>`, plus `:<H(mode)>` when `mode` is non-empty), and absent when all three are empty. A record without settings is therefore signed exactly as it was before settings existed (geminish 0.5), and geminus and bridges of different ages keep working together for such records. The two forms cannot be confused: adding a setting to a record signed without one, or removing the settings from one signed with them, changes the label, so the signature no longer verifies.

`SteerLabel` extends `PromptLabel` with `:steer:<H(target_nonce)>`. Because every optional tuning segment in `PromptLabel` is a 64-character lowercase hex SHA-256 digest and the literal segment `steer` is five characters containing non-hex letters (`s`, `t`, `r`), the two label sets are strictly disjoint for all inputs: stripping `"steer"` from a signed steer's metadata makes a verifier check `PromptLabel` and fail signature verification, while adding `"steer"` to an ordinary signed prompt makes `SteerLabel` fail in reverse.

What a signature covers decides what cannot be changed behind the signer's back. A prompt is bound to the directory it runs in, because session metadata, where the directory is written, can be rewritten by anyone holding the Honcho token. It is bound to the model and effort it carries for the same reason. An output piece is bound to the agent program's session ID it reports, because the bridge continues that session on the next prompt.

## Session

```
id        geminus-<persona>-<YYYYMMDD>-<6 hex>
peers     the human and the persona, neither observed (a conversation is not memory)
metadata  {"kind": "geminus",
           "geminus": {"v": 1, "human": "h1karu", "persona": "mirai", "harness": "claude",
                       "cwd": "/home/me/project", "model": "opus", "effort": "high",
                       "title": "first words of the first prompt",
                       "pending": true, "updated": 1795083503, "sig": "…"}}
```

`harness` and `cwd` are fixed when the session is created: a conversation belongs to one agent program in one directory. Until then the owner can name any directory (`/cwd`, `/new DIR`, `--cwd` in geminus); geminus does not check it, because only that computer knows what is there. `!cd DIR` in geminus names one relative to the directory chosen so far: geminus joins the two as text and, when the node card says which directory the bridge starts in, sends the full path, since the bridge reads a relative `cwd` from its own default and not from an earlier choice.

The bridge reads `cwd` the way its owner would type it on that computer: `~` is their home directory, a relative path starts at the bridge's default directory, and an empty `cwd` is the default directory itself. A directory that does not exist fails the prompt with a message naming it and the prompt's `detail` set to `the working directory does not exist`; geminus reads that detail to let go of a conversation in which no agent has answered yet. The directory becomes the working directory of the agent program's process and is never put on a command line. What is signed is the text as typed, not what it resolves to.

`model` and `effort` are the owner's settings for this conversation (`/model`, `/effort` in geminus); either is left out when not set. They are kept here only so that geminus gets them back when the conversation is reopened, from any computer. The bridge does not read them from the session: each prompt carries its own.

`sig` signs the description: persona, harness, human, `cwd`, `model`, `effort`, title and `updated`, bound to the session ID. geminus treats a session as one of the owner's conversations only if it verifies; a session anyone else created, or whose description was changed, is counted and ignored, never listed or reopened. `pending` is outside the signature, because the bridge flips it and it only causes a read.

`updated` is when the last prompt was written; geminus sorts conversations by it, because Honcho records only when a session was created.

`pending` is how the bridge finds work with one request: it lists sessions with `kind: geminus`, its own `persona` and `pending: true`. geminus sets it after writing a prompt. The bridge clears it first and reads the messages afterwards, so a prompt written in between is still seen.

## Prompt

A message with `peer_id` = the human and the prompt as its content, nothing added.

```
metadata  {"geminus": {"v": 1, "role": "prompt", "nonce": "<uuid>", "ts": 1795083503, "sig": "…",
                       "state": "queued", "model": "opus", "effort": "high"}}
```

`model` and `effort` are optional and apply to this run only. A value is a bare name: a model matches `[A-Za-z0-9][A-Za-z0-9._:/@#\[\]+-]{0,127}`, an effort `[A-Za-z0-9][A-Za-z0-9_-]{0,31}`. geminus does not send anything else and the bridge refuses anything else, because the value becomes an argument of the agent program.

The bridge runs a prompt once, when all of these hold: the session is its own; the author is a member listed as `human`; the signature verifies for the session's persona, harness and `cwd` as its metadata states them now and for the `model` and `effort` in the prompt's own metadata; `ts` is at most 7 days old and not more than 5 minutes ahead; and it has not handled that `nonce` before (it remembers handled nonces locally). It then moves `state` through `running` to `done`, `failed` or `refused`, adding `detail` when there is something to say. Anything else is left alone.

Prompts of one session run one at a time, in the order Honcho stored them, unless a prompt is a steer delivered into the currently running turn.

### Steering a running turn

When a turn of the open conversation is already in `state: "running"` (when earlier prompts are still awaited, geminus polls Honcho once before sending so its view of the active turn is current), a line the owner types is sent as a `role: "prompt"` message carrying a fresh `nonce` of its own and `"steer": "<target_nonce>"`:

```
metadata  {"geminus": {"v": 1, "role": "prompt", "nonce": "<32-hex>", "steer": "<target_turn_nonce>",
                       "ts": 1795083512, "sig": "…", "sig_alg": "ed25519",
                       "state": "queued", "model": "opus", "effort": "high", "mode": "accept-edits"}}
```

- **How a steer is distinguished:** An ordinary prompt omits `"steer"` (or leaves it `""`) and is signed under `PromptLabel`. A steer sets `"steer"` to the `nonce` of the running turn it targets (`1..128` printable ASCII bytes `0x21..0x7e`, no whitespace or control characters, and `steer != nonce`) and is signed under `SteerLabel` (`<PromptLabel>:steer:<H(steer)>`).
- **Target binding and verification:** A bridge accepts a steer only when all ordinary prompt checks pass (session ownership, active `human` author, `SteerLabel` signature under HMAC or Ed25519 per `human_auth`, `ts` within 7 days past / 300 seconds future, and `nonce` not yet marked seen) **and** `"steer"` matches either the session's currently active turn in memory or an earlier verified, non-refused prompt by the same human author in that session. A steer whose `"steer"` target does not exist in the conversation (or was `refused`), or whose `"steer"` field was stripped or altered in Honcho, is marked `state: "refused"` and is never executed as a fresh unbound prompt.
- **In-flight adjudication, `state`, and `delivery`:** When `session.pending` becomes `true` while a worker is already running a turn for that session, the bridge runs a concurrent intake pass against the active turn rather than waiting for the turn to exit:
  - `state: "steered"`, `delivery: "steered"` — the target turn (`nonce == steer`) is still active and its program's mid-turn steer channel accepted the text. Under the active-turn lock, the bridge commits `geminus:<nonce>` in `seen` together with `geminus_steered:<nonce>` in `meta` in a single SQLite transaction (so crash recovery restores `state: "steered"` if the process exits before updating Honcho) and writes `state: "steered"`, `delivery: "steered"`. No `role: "output"` is posted for the steer's message ID; output continues under the target turn's message ID. To geminus, `state: "steered"` is terminal: it prints `↳ steered into turn N`, updates the utterance header to `steered turn N`, restores the sticky header to the active turn's prompt, and stops waiting on the steer message ID.
  - `delivery: "queued"` (with `state: "queued"`, then `"running"`, then `"done"` or `"failed"`) — fallback promotion when the steer was provably not delivered into the active turn: the active program cannot steer mid-turn (`steer=false`, `detail: "one-shot mode; cannot steer"`), the target turn ended before dispatch or the gateway confirmed non-delivery via `delivered: false` (`detail: "turn ended before steer"` / `"active turn rejected steer"`), or the verified target turn already finished before intake (`detail: "turn already ended"`). During intake the bridge leaves `geminus:<nonce>` unseen so the session worker promotes and runs the record **at most once** as the next turn in Honcho storage order, marking `geminus:<nonce>` seen at turn start and preserving `delivery: "queued"` across `running` and terminal `done`/`failed`. To geminus, `delivery: "queued"` immediately switches the utterance header to `queued after turn N`, reconciles turn numbers in Honcho storage order, prints `! queued after turn N (<detail>)`, and changes the activity line from `steering turn N` to `K queued after this turn`.
  - `state: "failed"` (without `delivery: "queued"`) — unpromotable delivery failure when the mid-turn RPC rejects a steer without confirming `delivered: false` or times out after dispatch without a flushed acknowledgement, leaving delivery ambiguous. To prevent duplicate submission, the bridge commits `geminus:<nonce>` seen with `geminus_steer_failed:<nonce>` in one transaction and writes `state: "failed"` with `detail`; geminus updates the header to `failed steer for turn N` and prints `✗ <persona>: <detail>`.
  - `state: "refused"` — terminal refusal (`detail` states why). Never executed; geminus prints `✗ <persona> refused the steer: <detail>`.
- **Turn-end race safety:** Handler invalidation (`set_deliver(None)` / `close()`) uses an in-memory lock separate from the RPC delivery lock and bounds delivery by the turn deadline, and the finishing turn closes the active-turn handle and joins any in-flight intake worker before returning to the sequential turn loop. A steer racing turn completion is therefore delivered live (`state: "steered"`), failed without promotion if post-dispatch outcome is unknown (`state: "failed"`), or left unseen with `delivery: "queued"` and run once as the next turn — never executed twice and never dropped.

### Version compatibility for steers

- **New client against an older bridge (pre-steer):** The client posts `role: "prompt"` with `"steer"` signed under `SteerLabel` and sets `pending: true`. When the older bridge evaluates the message (after its current turn ends), it verifies against plain `PromptLabel`, fails signature verification, and writes `state: "refused"`, `detail: "the signature does not verify"`. The line is neither dropped silently nor executed silently as an unbound prompt; when the peer's node card lacks `"steer"`, geminus adds a hint explaining that the bridge runs an older geminish without steer support.
- **Older client against a newer bridge:** An older client sends ordinary `role: "prompt"` records without `"steer"` signed under `PromptLabel`. In-flight intake leaves plain prompts queued without setting `delivery`, and the session worker runs them one after another as before.
- **Older client reading a conversation with steers:** An older client checks every `role: "prompt"` against `PromptLabel`, so a `SteerLabel`-signed steer triggers its standard unsigned-message warning rather than disappearing silently, while every bridge-signed `role: "output"` (from both steered turns and promoted `delivery: "queued"` turns) still verifies under `OutputLabel` and renders normally.

## Output

Messages with `peer_id` = the persona. The content is what the agent program printed, cut into pieces of at most 6,000 characters.

```
metadata  {"geminus": {"v": 1, "role": "output", "turn": "<id of the prompt message>", "seq": 1,
                       "final": false, "ok": true, "native": "<the agent program's own session id>",
                       "ts": 1795083520, "sig": "…"}}
```

`seq` counts from 1 within a turn. The last piece has `final: true`; `ok: false` on it means the turn failed and the content says why. Pieces are written as output arrives, at most every two seconds. geminus shows a piece only if its signature verifies.

`native` is the session ID inside the agent program. The bridge reads it back from the newest output of the session that carries its own valid signature, to continue the same conversation there, so it keeps no table of its own; a person at that computer can open the same conversation with the program's own resume command.

## Node card

```
peer metadata  {"geminus_node": {"v": 1, "harnesses": [{"id": "hermes", "name": "Hermes Agent",
                                                         "options": ["model", "effort", "mode"],
                                                         "steer": true},
                                                        {"id": "claude", "name": "Claude Code",
                                                         "options": ["model", "effort", "mode"]}, …],
                                 "cwd": "/home/me", "ts": 1795083000,
                                 "sig": "…", "options_sig": "…", "cwd_sig": "…",
                                 "proto": 1, "bridge_version": "0.12.2",
                                 "capabilities": ["ask_question", "ed25519", "model_menu",
                                                  "multi_pubkey", "provider_model",
                                                  "steer", "steer:hermes"],
                                 "caps_sig": "…"}}
```

The bridge publishes it when it starts and every five minutes, listing the agent programs found on that computer's `PATH` at that moment. geminus offers exactly these, and shows the card's age as "last seen".

`options` names the settings the bridge can pass to that program for one run. geminus accepts `/model` or `/effort` only for a program that lists it. IDs and options contain neither `:` nor `,`.

`sig` covers the harness IDs, as it has from the start, and `options_sig` the IDs with their options. A geminus older than options verifies `sig` and ignores the rest; a card from a bridge older than options has no `options_sig`, and geminus then offers its programs without settings. Options whose signature does not verify are treated the same way: not there.

`cwd` is the bridge's default directory: where a prompt runs when its conversation names none. geminus only shows it, under the prompt box, and `cwd_sig` signs it so that what is shown is what that computer said. A card without it, or with one that does not verify, is read as before and geminus then says "default directory" without a path.

`proto`, `bridge_version`, and `capabilities` declare the bridge's wire protocol version and supported extensions, authenticated by `caps_sig` (`geminus-node-caps:<peer>` over `v<proto>:<bridge_version>:<sorted unique capabilities joined with ,>`). `"steer"` declares that the bridge implements `SteerLabel` verification, in-flight intake, `state: "steered"`, and `delivery: "queued"`; `"steer:<id>"` declares that program `<id>` on this host can accept a live steer mid-turn (also mirrored as `"steer": true` on that entry for readability). geminus sets a program's `Steer` capability strictly from a verified `caps_sig` containing `"steer:<id>"`: if `caps_sig` is missing or fails verification, or omits `"steer:<id>"`, any `"steer": true` field in JSON is ignored and cleared to `false`.

## Defaults

```
human peer metadata  {"geminus": {"v": 1, "data": "<the defaults as JSON text>", "ts": 1795083000, "sig": "…"}}

the defaults         {"v": 1, "persona": "mirai",
                      "personas": {"mirai": {"harness": "claude", "cwd": "/home/me/project"}}}
```

Signed, because they choose which computer, program and directory the owner's next prompt goes to. geminus ignores defaults that do not verify and asks instead.

The signature does not prove the defaults are the newest. Someone holding the Honcho token can put back an older copy the owner once signed. Detecting that would need a record on the owner's computer, and geminus keeps none; instead `/default` shows when the defaults were saved, and the persona, harness and directory in effect are on screen before anything is sent.

## What geminus shows

geminus shows a prompt as the owner's, and an output as the agent's, only if its signature verifies; anything else in the conversation is counted and named as unsigned, never displayed. It does not reopen a conversation in which no prompt verifies against the harness and directory in the session's metadata: that means the metadata was changed after the prompts were signed.

## Doorbell

After writing a prompt, geminus rings the persona's geminish doorbell: an empty HTTPS POST to the Mozilla push endpoint the persona published and signed in its peer metadata (`geminise_push`). The ring carries nothing. The bridge reads Honcho when it rings, and on its timer otherwise.

## Running a prompt

The bridge hands the prompt to the agent program's own non-interactive, session-continuing mode. A model or effort the prompt carries is given to the program for that conversation only, in the way the program provides (table below): as an option of the run, or, where the program refuses such options on a session that exists, as a line sent in the session before the prompt. With none set, nothing is passed and the program's own default applies. The bridge never writes a program's configuration, so nothing set in geminus reaches the program's default or its other sessions. A prompt that sets something the program has no way to take fails without running.

It passes no option that loosens permissions unless the computer's `geminise.json` says so (`"geminus": {"args": {"claude": ["--permission-mode", "acceptEdits"]}}`). `"geminus": false` there turns the bridge off; `"geminus": {"cwd": …, "timeout": …}` set the default directory and how long one prompt may run (default one hour).

Programs are found and started in the environment of the computer's owner, read from their interactive login shell, so the copy that runs is the one the owner gets by typing its name.

| Harness | First prompt | Later prompts | Output read as |
|---|---|---|---|
| `hermes` | `hermes chat --format stream-json --continue <session> --create-if-missing --source tool --query-file -` (falls back to `-Q` in place of `--format stream-json` if unsupported) | same | JSON lines (`system`, `text`, `result`), or text with `-Q` |
| `claude` | `claude -p --session-id <uuid>` (prompt on stdin; or `--output-format stream-json` / `Resident` JSONL stdio) | `claude -p --resume <uuid>` | JSON lines or text |
| `codex` | `codex exec --json --skip-git-repo-check -` | `codex exec resume <id> --json --skip-git-repo-check -` | JSON lines: `thread.started`, `agent_message` |
| `grok` | `grok -p <prompt> --output-format json` | `… -r <id>` | one JSON object: `text`, `sessionId` |
| `pi` | `pi -p --session-id <session> <prompt>` | same | text |
| `opencode` | `opencode run -s <session> <prompt>` | same | text |

For `claude` the UUID is derived from the Honcho session ID, so it is the same on every turn without being stored.

| Program | Mid-turn steering (`steer:<id>`) | How mid-turn steers are handled |
|---|---|---|
| `hermes` | Yes, when `hermes chat --help` supports `stream-json` and `hermes_cli/gateway*.py` exposes `session.steer` (`probe_hermes_steer`) | Run without `-Q`; once the initial `{"type": "system", "session_id": "…"}` event arrives, the bridge invokes `session.steer` against the active gateway session (`state: "steered"`, `delivery: "steered"`). Legacy binaries without `stream-json` + `session.steer` omit `"steer:hermes"` and queue visibly. |
| `claude` | No (`steer=false`) | `-p` (and `Resident` `-p --input-format stream-json`) processes one user turn per terminal `result` without a mid-turn steer frame; steers are marked `delivery: "queued"` and run once as the next turn. |
| `codex` | No (`steer=false`) | `codex exec … -` reads `stdin` to EOF before starting the turn; steers are marked `delivery: "queued"` and run once as the next turn. |
| `grok` | No (`steer=false`) | One-shot `-p <prompt>` (`stdin` is `/dev/null`); steers are marked `delivery: "queued"` and run once as the next turn. |
| `pi` | No (`steer=false`) | One-shot `-p … <prompt>` (`stdin` is `/dev/null`); steers are marked `delivery: "queued"` and run once as the next turn. |
| `opencode` | No (`steer=false`) | One-shot `opencode run … <prompt>` (`stdin` is `/dev/null`); steers are marked `delivery: "queued"` and run once as the next turn. |

A program that cannot steer never causes a typed line to fail or be dropped: the bridge records `delivery: "queued"` (`detail: "one-shot mode; cannot steer"`), geminus announces that the line was queued after the active turn rather than steered, and the session worker runs it once when the active turn finishes.

| Harness | Model | Effort |
|---|---|---|
| `hermes` | the line `/model <model>` in the session | the line `/reasoning <level>`; `/reasoning reset` to go back |
| `claude` | `--model <model>` | `--effort <level>` |
| `codex` | `-m <model>` | `-c model_reasoning_effort="<level>"` |
| `grok` | `-m <model>` | `--reasoning-effort <level>` |
| `pi` | `--model <model>` | `--thinking <level>` |
| `opencode` | `-m <provider/model#variant>` | none; the variant is part of the model name |

Options go before the positional arguments. Which names and levels exist is the program's business: geminus passes the value through and the program's own error comes back.

Hermes fixes model and reasoning when a session is created and rejects them as options on every later run, but its `/model` and `/reasoning` commands change them for that session only. The bridge sends the line as a turn of its own before every prompt that carries the setting (Hermes keeps it in the memory of its gateway process, which may have restarted), and `/reasoning reset` before a prompt without an effort once the conversation has had one. What Hermes answers to the line is written to the conversation when the setting differs from the previous prompt's, so a model name Hermes does not know is seen at once; Hermes reports that in words with a zero exit status, so the bridge cannot tell and runs the prompt. Hermes has no line that returns a session to its default model: after a model was set, a prompt without one fails and says so.

## Releases

geminus updates itself from one server (`cmd/geminus-latest-channel`), which builds each release from the source, signs it and hands it out. Base address: `https://sibyl.haunted.fail/geminus/updates`, or `GEMINUS_UPDATES_URL`.

In default P2P sessions, automatic startup and periodic background OTA polling are **disabled by default** (`p2p.auto_update_check: false`). Updates are fetched only when the user explicitly runs `geminus update` or `/update` (Tier 1 only unless `--no-ota` is passed; completely disabled in Tier 2 Tor and `--p2p`).

| Method and path | What it is |
|---|---|
| `GET <base>/latest` | The manifest of the newest release |
| `GET <base>/<version>` | The manifest of that release |
| `GET <base>/<version>/<target>` | The program for one target |
| `POST <base>/<version>` | Build the tag `v<version>` of the source, sign it and publish it |
| `GET <base>/<version>/build` | How that build is going |

`<version>` is `X.Y.Z`, digits only, without leading zeros. `<target>` is `<os>-<arch>` in Go's names, lower case (`windows-amd64`). No request has a body, and nothing can be uploaded.

A manifest:

```json
{"version": "0.5.0", "ts": 1795300000,
 "files": {"windows-amd64": {"sha256": "<64 hex digits>", "size": 7478784}},
 "sig": "<128 hex digits>"}
```

`sig` is an Ed25519 signature, in hex, over these lines joined with a newline (no newline at the end):

```
geminus-release
<version>
<ts>
<target> <sha256> <size>        one line per file, sorted by target
```

The private key is a file on the server's computer and exists nowhere else. Its public half is compiled into geminus (`internal/updates/key.go`), and the server links its own public key into every program it builds, so a released program trusts the key that signed it. This is the one signature in the protocol that the group secret cannot make.

A request is signed with the group secret as every other record is (see [Signatures](#signatures)): content empty, label `geminus-updates-request:<METHOD>:<path>:<sha256 of the body>`. It carries three headers: `Geminus-Time` (the `ts` it was signed with), `Geminus-Body-SHA256` (the hex SHA-256 of its body, that is, of nothing) and `Geminus-Signature`. `<path>` is the escaped path as sent, from the first slash. The server refuses a request without them (401), with a signature that does not verify (401), or signed more than 300 seconds from its own clock (401, and the text says the clocks differ).

The answer to `POST <base>/<version>` and to `GET <base>/<version>/build`:

```json
{"version": "0.5.0", "state": "building"}
```

`state` is `building`, `published`, or `failed` with `error` holding the end of what git or the compiler said. `POST` answers 202 when it started the build or the build is running, 200 when the release exists already, 409 when another release is being built or the version is not greater than the latest. A build that failed can be asked for again.

Rules the server keeps:

- A release is built here, from the tag `v<version>` (a tag, not a branch) of the one repository the server is set up with, with the Go toolchain installed here. The source cannot choose another toolchain or fetch a module, and nothing from it is run. A program that does not hold the server's public key is not released.
- One release is built at a time. A release is visible, and its programs can be fetched, once its manifest is written; nothing of a failed build is.
- A version must be greater than the latest. A published release never changes and is never built again.

Rules geminus keeps:

- It believes a manifest only if the signature verifies with the release key it was built with, and installs a file only if its size and SHA-256 are the ones the manifest names.
- It moves only to a version greater than its own. A program whose version is not a plain `X.Y.Z` counts as older than the release `X.Y.Z`; one that has no version at all takes any release.

## App-layer E2EE transport (`GE2E` v1)

When clients reach Honcho across an HTTPS reverse proxy or tunnel (such as Cloudflare Tunnel), TLS terminates at the edge. To conceal Honcho API paths, workspace/session/peer identifiers, Bearer tokens, prompts, and outputs from intermediate hops while keeping Honcho storage raw, clients may tunnel all Honcho HTTP calls through the loopback terminating proxy (`cmd/geminus-e2ee-proxy`).

Configuration (optional; when unset, clients speak directly to Honcho):

- `e2ee_url` at the top level of `geminise.json`, or `geminus.e2ee_url` (overrides top level), or `GEMINUS_E2EE_URL` (overrides both). Must be `https://` or loopback `http://`.

Wire format (`POST <e2ee_url>`, `Content-Type: application/octet-stream`, no outer `Authorization` header):

```
header[0:4]   = "GE2E"
header[4]     = 0x01                       (version)
header[5]     = 0x01 (request) | 0x02 (response)
header[6:14]  = int64 big-endian Unix seconds (ts)
header[14:38] = 24-byte random salt
body[38:]     = ChaCha20-Poly1305(key, nonce, plaintext_json, aad=header[0:38])
```

- Key derivation (HKDF-SHA256, RFC 5869) from the `geminise.json` group secret and per-request 24-byte `salt`:
  - `prk = HKDF-Extract(salt, secret)`
  - Request key/nonce: `HKDF-Expand(prk, "geminus-e2ee-v1:req", 32)` and `"geminus-e2ee-v1:req-nonce"` (12 bytes)
  - Response key/nonce: `HKDF-Expand(prk, "geminus-e2ee-v1:res", 32)` and `"geminus-e2ee-v1:res-nonce"` (12 bytes)
- AEAD: RFC 8439 ChaCha20-Poly1305, implemented with zero external dependencies in both Go (`internal/e2ee`) and Python (`plugin/geminish/e2ee.py`).
- Inner JSON: requests carry `m` (method), `p` (path), optional `q` (query), `h` (headers), `b` (base64 body), and `pad`; responses carry `s` (status), `h`, `b`, and `pad`. `pad` rounds inner JSON length up to coarse buckets (powers of two 512B..32KiB, 4KiB steps above 32KiB).
- Proxy defenses: rejects `|now - ts| > 300s`, rejects replayed `salt` values within a 600s window, allows only `/v3/...` and `/health` without traversal, strips hop-by-hop headers, and forwards the decrypted raw HTTP request to loopback Honcho. Clients verify that the decrypted response's `(ts, salt)` match the originating request.

### Ephemeral real-time streaming (`GE2E` v1)

When `e2ee_url` is configured, `geminus-e2ee-proxy` also serves an in-memory, ephemeral pub/sub broker on the same `POST <e2ee_url>` endpoint so bridges can stream token deltas and tool progress in real time without storing intermediate chunks in Honcho:

- `POST /_stream/publish` (inner `DirRequest = 1`): accepts `{"events": [StreamEvent, ...]}`. Every `StreamEvent` carries a bridge HMAC-SHA256 signature (`HMAC-SHA256(secret, SHA256(text) || SHA256(label) || decimal(ts))`, `label = geminus-stream:<session>:<turn>:<seq>:<kind>:<H(tool)>:<H(detail)>:<int(ok)>`), which the proxy and client both verify.
- `GET /_stream/subscribe?session=<sid>&after=<id>` (inner `DirRequest = 1`): returns `Content-Type: text/event-stream` with periodic `: ping` keepalives and encrypted `data: <base64(chunk)>` lines using `DirStreamChunk = 3`:
  - `header[0:38]` = standard GE2E header (`dir = 0x03`, `ts` and `salt` copied from the subscribe request)
  - `header[38:46]` = `uint64` big-endian monotonic `chunk_seq` (starting at 1)
  - Key/nonce derived via HKDF-SHA256 (`"geminus-e2ee-v1:stream"` / `"geminus-e2ee-v1:stream-nonce"` with `chunk_seq` XORed into the last 8 bytes of the 12-byte nonce); AAD = `header[0:46]`.
- `/_stream/*` traffic is strictly ephemeral (bounded in-memory ring buffer, never written to Honcho or disk). At turn end, the bridge still writes the authoritative signed `output` (`final=true`) message to Honcho, and `geminus` reconciles against already-streamed tokens without duplicating text. Older proxies or hosts without `e2ee_url` fall back seamlessly to Honcho polling.
