<p align="center">
  <img src="assets/logo/geminus-512.png" alt="geminus" width="240">
</p>

<h1 align="center">geminus</h1>

geminus is a terminal client for talking to the agents on your other computers over end-to-end encrypted, post-quantum Tailscale P2P.

You pick a **peer** (another computer running `geminised` with `geminish`'s P2P bridge) and an agent **harness** (`hermes`, `claude`, `codex`, `grok`, `pi`, `opencode`) and type. Every prompt is signed locally with your offline Ed25519 owner key, encrypted inside Hybrid PQ `Noise_IK(X25519 + ML-KEM-768)` + Double Ratchet frames, and sent over your OS-managed Tailscale network (`mode=system`, TCP port `8653`) directly to the target computer.

```
$ geminus mirai
◆ P2P tier1 · tailscale-system · DIRECT P2P (203.0.113.14:41641, 4.2ms) · honcho=disabled
mirai · hermes ❯ run the tests and fix what fails
```

Four properties define it:

- **Tailscale P2P by default, fail-closed.** `geminus PEER` connects via OS-managed Tailscale (`mode=system`, TCP `8653`) with zero P2P CLI flags and zero per-peer transport config. Missing peer trust keys or an unauthenticated/stopped Tailscale daemon fail closed immediately—never falling back silently to Honcho, Sibyl relays, Nostr, Mozilla Push, or plaintext.
- **Identity-only pairing on top of WireGuard.** Each computer pins only cryptographic peer keys (`<HERMES_HOME>/p2p/peers/<peer>.pub.json` and `authorized_clients/<client>.pub.json`) plus your offline owner Ed25519 key (`geminus_human.key`). Layer 2 PQ `Noise_IK` and Layer 3 target-bound signatures remain mandatory over WireGuard.
- **Honest path truth.** `geminus` checks Tailscale's LocalAPI and Disco probes so direct UDP (`DIRECT P2P`) is never confused with Tailscale DERP relaying (`⚠ RELAYED via Tailscale DERP (<region>) — direct UDP P2P infeasible`).
- **Metadata minimisation & verbatim proxy screen.** Default P2P sessions emit zero Honcho, Sibyl relay, Mozilla Push, or external DNS requests, and disable background OTA update polling by default (`auto_update_check: false`). Prompts reach the agent program word for word, and sessions stay on that computer.

Legacy central Honcho mode remains available only via explicit `--legacy-honcho` (deprecated in `v0.8.0-beta`, scheduled EOL in `v1.0.0`).

## Parts

This repository is the monorepo for the runtime products in the family:

| Part | Where it lives | What it is |
|---|---|---|
| `geminus` | `cmd/geminus`, `internal/` | The terminal client (`CGO_ENABLED=0` static binary; uses `tailscale.com` in standard builds and compiles without `tailscale.com/tsnet` via `-tags notsnet`). |
| `geminish` | `plugin/geminish`, `plugin/install.py`, `deploy/` | The Hermes plugin, fail-closed P2P bridge (`cli.py p2p-exec` / `p2p_bridge.py`), and legacy Honcho resident poller (`bridge.py`). See [plugin/README.md](plugin/README.md). |
| `geminised` | `cmd/geminised`, `internal/p2p` | The standalone P2P node daemon (defaults to Tailscale `mode=system` on port `8653` bound strictly to Tailscale interface IPs) and optional blind relay / keygen CLI. |
| `geminus-latest-channel` | `cmd/geminus-latest-channel`, `deploy/` | The release server that builds, signs, and serves on-demand `geminus` and `geminish` updates. See [Updating](#updating). |

## Install

Requires Go (see `go.mod`) and OS Tailscale (`tailscaled` / Tailscale.app) signed into your tailnet on participating hosts for default `mode=system`.

```sh
go build -o geminus ./cmd/geminus
go build -o geminised ./cmd/geminised
```

To build without `tailscale.com/tsnet` (keeping `mode=system` functional via `tailscale status --json` and `tailscale ping`):

```sh
CGO_ENABLED=0 go build -tags notsnet -o geminus ./cmd/geminus
```

`bash scripts/crossbuild.sh` builds `darwin`, `linux`, and `windows` binaries for `amd64` and `arm64` into `dist/` with `CGO_ENABLED=0`.

`HERMES_HOME` moves `~/.hermes`. On Windows, without `HERMES_HOME`, files are read from `%LOCALAPPDATA%\hermes`, falling back to `%USERPROFILE%\.hermes`.

## Quick start (Tailscale P2P)

Assuming OS Tailscale is installed and signed in on both your laptop (`chrome`) and remote agent host (`mirai`):

1. **Initialise identities on both computers** (no network calls; creates `0700` directories and `0600` private keys without overwriting existing keys):

   On your laptop (`chrome`):
   ```sh
   geminus p2p init
   ```
   This creates `<HERMES_HOME>/p2p/identity.key` (`0600`), `<HERMES_HOME>/p2p/identity.pub.json` (`0644`), and `<HERMES_HOME>/geminus_human.key` (`0600`, your offline Ed25519 owner signing seed), and prints your `sha256:` peer fingerprint and `owner_pub` hex.

   On the remote host (`mirai`):
   ```sh
   geminised p2p init --no-owner-key
   ```

2. **Exchange and pin public keys with fingerprint verification**:

   On your laptop (`chrome`), trust `mirai`'s `identity.pub.json` (verify the printed `sha256:` fingerprint out of band):
   ```sh
   geminus p2p trust mirai /path/to/mirai-identity.pub.json
   ```
   This validates the JSON bundle and writes `<HERMES_HOME>/p2p/peers/mirai.pub.json`.

   On the remote host (`mirai`), allowlist `chrome` and record your `owner_pub`:
   - Copy `chrome`'s `identity.pub.json` to `<HERMES_HOME>/p2p/authorized_clients/chrome.pub.json`.
   - Put `chrome`'s 64-hex `owner_pub` in `<HERMES_HOME>/geminise.json` (`"human_pubkeys": {"owner": "<64-hex>"}`) or `<HERMES_HOME>/p2p/owner.pub`.

3. **Start the remote daemon** (no `--listen` or `--identity` flags needed):

   ```sh
   geminised node --bridge-cmd "python3 /path/to/plugin/geminish/cli.py p2p-exec"
   ```
   `geminised node` queries local `tailscaled`, binds TCP `8653` strictly to `mirai`'s verified Tailscale interface IPs (`100.64.0.0/10` / `fd7a:115c:a1e0::/48`, never `0.0.0.0:8653`), and prints `READY TAILSCALE-SYSTEM <tailscale-ip>:8653`.

4. **Talk to your peer** (zero P2P flags, zero per-peer transport JSON):

   ```sh
   geminus mirai
   # or bare `geminus` to pick from trusted peers in <HERMES_HOME>/p2p/peers/*.pub.json
   ```

### Why keep cryptographic identity pinning on top of Tailscale?

Tailscale coordinates machine WireGuard keys using classical Curve25519 via `controlplane.tailscale.com`. Pinning Layer 2 `PeerPublic` (`Ed25519` + `X25519` + `ML-KEM-768`) and offline Layer 3 `geminus_human.key` (`Ed25519` bound to `target_peer_pubkey`) adds three properties Tailscale alone does not provide:

- **Post-quantum HNDL protection**: Layer 2 `Noise_IK(X25519 + ML-KEM-768)` + epochal ML-KEM Double Ratchet protects captured WireGuard/DERP traffic against harvest-now-decrypt-later adversaries.
- **Zero trust in Tailscale control plane or DERP relays**: a compromised coordination server or DERP relay cannot forge pinned `PeerPublic` keys or decrypt/inject Layer 2 frames.
- **Target-bound owner authority & sibling isolation**: another device on the same tailnet cannot connect to `geminised` unless its key is in `authorized_clients/`, and cannot execute or redirect prompts across peers without `geminus_human.key` signed for `target_peer_pubkey`.

## Migrating from legacy configs and explicit opt-ins

Existing installations with legacy Honcho or `geminus.json` relay/tsnet settings will **not** silently use the old Sibyl relay or Honcho:

- On normal `geminus PEER` runs, `geminus` ignores legacy `default_transport: "relay"|"relay2"|"nostr"|"udp"`, flat `relay`/`hop1`/`hop2`/`udp` fields, and per-peer `transports.tailscale` `mode: "tsnet"` entries, connects over default Tailscale `mode=system` (`<peer>:8653`), and prints a one-line notice.
- Clean up legacy boilerplate safely with:
  ```sh
  geminus p2p migrate-config --dry-run
  geminus p2p migrate-config --apply   # saves a 0600 geminus.json.bak backup first
  ```
- **Tier 2 Tor peers never downgrade**: any peer configured with `"tier": 2`, `"onion"`, `"tor_socks5"`, or `"default_transport": "tor"` stays strictly on Tor (`--p2p --p2p-tier 2` / `ModeP2PPrivacyTier2`) and is untouched by migration.
- **Explicit opt-ins**:
  - `--transport <name>` (or `/transport <name>` in-session) selects an explicitly configured transport route.
  - `--legacy-honcho` (or `--transport legacy-honcho`, or `"transport": "legacy-honcho"` in `geminus.json`) opts into deprecated central Honcho mode.
  - `--p2p --p2p-tier 2` runs strict anonymous Tor v3 `.onion` mode with zero OTA or clearnet calls.
  - Embedded `tsnet` is opt-in only (`"tailscale_mode": "tsnet"` in `geminus.json`, or `--listen tailscale:mode=tsnet,...`) for rootless environments without host `tailscaled`. It uses one host directory (`<HERMES_HOME>/p2p/tsnet/host`, `0700`), fails fast in `15s` on `NeedsLogin`, redacts auth URLs and `tskey-` tokens in logs (capped at 5 distinct lines/min), and requires an interactive TTY for `geminus p2p tsnet-login`.

### Minimal `<HERMES_HOME>/geminus.json` schema

With `<HERMES_HOME>/p2p/peers/<peer>.pub.json`, no `geminus.json` file is required at all. Optional preferences:

```json
{
  "channel": "latest",
  "p2p": {
    "default_peer": "mirai",
    "tailscale_mode": "system",
    "require_direct": false,
    "auto_update_check": false,
    "peers": {
      "mirai": {
        "tailscale_node": "mirai-workstation"
      }
    }
  }
}
```

- `tailscale_node`: optional override when the remote computer's Tailscale MagicDNS/HostName differs from its `geminus` peer name.
- `require_direct`: when `true`, fails closed unless Tailscale LocalAPI + Disco verify a direct UDP endpoint (`PathDirect`).
- `auto_update_check`: defaults to `false` (no automatic background OTA polling in P2P sessions).

## Path truth & restricted networks

`geminus` distinguishes verified direct UDP from Tailscale DERP relaying on connect, reconnect, `/status`, `/proof`, and `geminus verify`:

- **Direct UDP**: `◆ P2P DIRECT P2P · tailscale-system (direct <ip:port>, <rtt>) · Noise_IK(X25519+ML-KEM-768)`
- **DERP relay fallback** (e.g. outbound UDP blocked or symmetric NAT):
  `⚠ P2P RELAYED via Tailscale DERP (<region>, <rtt>) — direct UDP P2P infeasible on this network; E2EE protected by WireGuard + PQ Noise_IK`
- **Unverified** (e.g. LocalAPI unavailable or raw loopback): `⚠ P2P path UNVERIFIED (Tailscale LocalAPI unavailable for target; direct P2P not claimed)`
- **All outbound blocked** (captive portal, untrusted TLS proxy, offline): fails closed with an actionable `tailscaled` error and zero cloud/plaintext fallback.

Path status is re-evaluated on reconnect and passively every 30s on encrypted cover keepalives; transitions (`direct <-> DERP`) emit live notices and close fail-closed if `require_direct: true`.

See [docs/p2p-privacy-spec.md](docs/p2p-privacy-spec.md) for the tailnet ACL HuJSON template, observer metadata visibility matrix, restricted-network table, and P-CERT guarantees.

## Updating

Background update polling is **disabled by default** in P2P sessions (`auto_update_check: false`). You can check and install updates on demand at any time:

```sh
geminus update        # check and install the latest release on demand
```

Inside a Tier 1 P2P session (unless `--no-ota` was passed), `/update` checks and downloads the latest release from `https://sibyl.haunted.fail/geminus/updates` (`GEMINUS_UPDATES_URL` overrides the address). Tier 2 Tor and strict `--p2p` sessions disable `/update` completely.

Every OTA request is signed with the `geminise.json` group secret, and every release manifest is signed with sibyl's release-only Ed25519 key; `geminus` replaces itself atomically by rename only when the signature, version order, size, and SHA-256 all verify.

Releasing a version, on a computer of the group with the repository:

```sh
bash scripts/release.sh 0.5.0     # tests, tags v0.5.0, pushes, builds/signs on sibyl, and publishes GitHub Release
```

`deploy/README.md` describes the sibyl update server setup.

## Personas and harnesses

A **peer** (or **persona** in `--legacy-honcho`) is a remote computer whose `PeerPublic` bundle is pinned in `<HERMES_HOME>/p2p/peers/<name>.pub.json` (or `geminus.json`). `geminus persona` lists discovered peers annotated with live Tailscale reachability (`DIRECT P2P` / `RELAYED via Tailscale DERP` / `tailscale offline`) without contacting Honcho.

A **harness** (`--harness`, `/harness`, or `/runtime`) is the agent program launched by `cli.py p2p-exec` on the remote computer in its owner's interactive login shell environment:

| Harness | Mode | Notes |
|---|---|---|
| `hermes` | `hermes chat --format stream-json --continue <session> --create-if-missing` (or `-Q`) | Supports `/model` and `/effort` per conversation |
| `claude` | `claude -p --session-id` / `--resume` | Supports `--model`, `--effort`, and permission `--mode` |
| `codex` | `codex exec --json` / `codex exec resume` | Supports `--model`, `--effort`, and sandbox `--mode` |
| `grok` | `grok -p … --output-format json` / `-r` | Supports `--model` and `--effort` |
| `pi` | `pi -p --session-id` | Supports `--model` and `--effort` |
| `opencode` | `opencode run -s` | Supports `--model` (`provider/model#variant`) |

Unsupported `tuning.mode` combinations are rejected fail-closed before execution.

## Conversations and screen

In P2P mode, prompts stream directly over the encrypted Layer 2 session to `geminised` and `p2p_bridge.py`. If the bearer drops before a prompt leaves the socket (`ErrPromptNotSent`), `geminus` reconnects (up to 5 jittered attempts, `250ms..4s`) and sends once; if the socket drops mid-turn after transmission, `geminus` never replays the prompt and reconnects cleanly for the next turn. Optional encrypted transcript persistence is stored locally under `0700`/`0600` ChaCha20-Poly1305 `LocalStore` when `store_dir` is configured.

| Key | |
|---|---|
| Enter | Send. |
| Alt+Enter, Shift+Enter, Ctrl-J, or `\` before Enter | New line. Pasted text keeps its line breaks. |
| Tab | Complete a geminus command; typing `/` lists them. |
| ↑ ↓ | Move between lines; from the first or last line, earlier and later prompts of this run. |
| Ctrl-A Ctrl-E Ctrl-U Ctrl-K Ctrl-W, Alt+← → | Line editing. |
| Ctrl-C | Clear the box; cancel a question; on an empty box, twice to quit. Ctrl-D on an empty box quits. |

When `geminus` is not on a terminal (piped input, `TERM=dumb`), it runs line by line. `GEMINUS_SPLASH=off` disables the mascot; `GEMINUS_SPLASH=full` (or `spin|rain|glitch|print|gather|static|ripple`) plays the opening animation; `NO_COLOR` disables colour.

## Commands

Inside `geminus`, a line starting with `/` is a command (`//help` sends `/help` to the agent):

| Command | Effect |
|---|---|
| `/persona [NAME]` | List peers or switch peer. |
| `/harness [ID]` / `/runtime [ID]` | Select the agent harness on the peer. |
| `/transport [NAME]` | Show or switch active P2P transport (fresh `Noise_IK` handshake, preserving `sessionID`; Tier 2 cannot downgrade). |
| `/reconnect` | Re-dial the bearer, run a fresh `Noise_IK` handshake, and re-verify path truth. |
| `/proof` | Print live cryptographic session proof and authoritative `network_path` (`DIRECT P2P` / `RELAYED via Tailscale DERP` / `UNVERIFIED`). |
| `/status` | Show peer, transport, `path=...`, endpoint/DERP, session ID, reconnect count, `honcho=disabled`, and OTA state. |
| `/cwd [DIR]`, `!cd [DIR]`, `!pwd` | Show or change the working directory sent with subsequent prompts. |
| `/new [ID]` | Start a new P2P session ID. |
| `/model [NAME\|reset]` | Set or reset model override for subsequent turns. |
| `/effort [LEVEL\|reset]` | Set or reset reasoning effort for subsequent turns. |
| `/mode [MODE]` | Set permission mode (`auto`, `read-only`, `accept-edits`, `bypass`, `manual`). |
| `/update [CMD]` | Run on-demand OTA check/install (`status`, `channel`, `pin`, `unpin`, `versions`, `auto`). Disabled in Tier 2 and `--p2p`. |
| `/post-human [on\|off]`, `/clawd [on\|off]` | Toggle Post-Human (Helix) editing or Clawd visual skin. |
| `/help`, `/quit` | Show help or close the session. |

Legacy Honcho-only commands (`/sessions`, `/resume`, `/default`) require `--legacy-honcho`.

## Command line

```
geminus                          pick a trusted P2P peer (or connect to default/sole peer)
geminus NAME [HARNESS]           talk to NAME over Tailscale P2P (fail-closed)
geminus verify                   run out-of-the-box P2P cryptographic & path checks
geminus persona                  list trusted P2P peers (with Tailscale reachability) and exit
geminus persona NAME             talk to NAME over Tailscale P2P (fail-closed)
geminus p2p <SUBCMD>             init | trust | migrate-config | tsnet-login | keygen | owner-keygen | relay | node | dial | verify
geminus update [FLAGS]           check and install an OTA update on demand
geminus channel [CMD]            show/switch OTA channel or pin/unpin version
geminus keygen                   generate an Ed25519 human signing key (<HERMES_HOME>/geminus_human.key)
geminus version | help
```

Key flags:
- `--harness ID`, `--cwd DIR`, `--clawd`, `--no-clawd`, `--notify MODE`, `--no-notify`, `--no-ota`
- `--transport NAME` (explicitly select a named transport route or `legacy-honcho`)
- `--legacy-honcho` (deprecated central Honcho mode; required for `--continue`/`-c` and `--resume ID`)
- `--p2p` (explicit-flag fail-closed P2P mode with zero OTA; supports `--p2p-tier 1|2`, `--p2p-tor-socks5`, `--p2p-onion`, etc.)

`geminus NAME` exits with status 1 on fail-closed errors; bad CLI usage exits with 2.

## Trust

- **Default P2P (Layer 1 + Layer 2 + Layer 3)**: Every connection mutually authenticates pinned `PeerPublic` keys inside Hybrid PQ `Noise_IK(X25519 + ML-KEM-768)` + Double Ratchet with epochal ML-KEM re-encapsulation, and every prompt carries an Ed25519 owner signature bound to `target_peer_pubkey` verified by both `geminised` and `p2p_bridge.py` with persistent `(target_peer, session_id, turn_nonce)` replay rejection.
- **Legacy `--legacy-honcho` mode**: Honcho uses a shared workspace token, so records are HMAC-signed with the `geminise.json` group secret (or Ed25519 when `geminus_human.key` and `human_pubkeys` are configured). Any member computer holding the shared group secret can issue HMAC prompts in that legacy mode.

## Limits

- **Tier 1 Tailscale is not Tor anonymity.** Default Tailscale mode is P-CERT Tier 1 (`P-CERT-Core`) authenticated P2P: it does not hide tailnet participation from Tailscale's control plane or public IP addresses from the authenticated peer or a Global Passive Adversary. Use `--p2p --p2p-tier 2` (Tor v3 `.onion`) when IP anonymity is required.
- **Verification status & live boundaries.** Offline regression gates pass in this working tree: `go vet ./...`, full `go test -race -count=1 ./...`, `CGO_ENABLED=0 go test -tags notsnet -count=1 ./...`, Python suites (60 unittest, 116 offline pytest), `geminus verify` (6/6 PASS), the 6-target `CGO_ENABLED=0` cross-build, Lean 4, ProVerif (5/5 true), and `git diff --check` all exited 0. Live multi-host OS `tailscaled` NAT/DERP validation (`t7`) and live Windows runtime execution (including Windows DACL / Named Pipe Tailscale and `/update` binary replacement) were not performed.
- **Non-interactive harness permissions.** A harness's interactive permission prompt cannot be answered from `geminus` unless handled via `ask_question` or explicit `--mode`.
- **Plain-text terminal safety.** Control characters and bidirectional overrides are stripped from remote output so replies cannot hijack the terminal.

## Develop

```sh
go build ./...
go vet ./...
go test -race -count=1 ./...
CGO_ENABLED=0 go test -tags notsnet -count=1 ./...
go run ./cmd/geminus verify
python3 -m unittest discover -s plugin/geminish/tests -v
GEMINISE_CONFIG=/nonexistent pytest -p no:cacheprovider plugin/tests -q
bash scripts/crossbuild.sh
```

See [docs/architecture.md](docs/architecture.md), [docs/protocol.md](docs/protocol.md), and [docs/p2p-privacy-spec.md](docs/p2p-privacy-spec.md) for full specifications.
