"""The geminus bridge: run what the owner typed in geminus on this computer's agent programs.

geminus is a different product from geminise mail. It shares only the Honcho workspace and
this resident poller. A geminus record is told apart by its metadata (``kind: geminus`` on a
session, a ``geminus`` key on a message) and never enters the mail path: no wake policy, no
preamble, no inbox. The owner's prompt is handed to the agent program word for word, and what
the program prints is written back word for word.

The wire format is specified in the geminus repository, docs/protocol.md.
"""
from __future__ import annotations

import codecs
from dataclasses import dataclass, field, replace
import hashlib
import inspect
import json
import logging
import os
from pathlib import Path
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid

from .ed25519_verify import verify_human_ed25519
from .hermes_steer import SteerOutcome, deliver_hermes_steer, probe_hermes_steer, steer_hermes_session
from .mailbox import MailboxError, sign, verify
from .stream_decode import (
    StreamPiece,
    decode_claude_stream,
    decode_codex_stream,
    decode_hermes_stream,
    probe_stream_json,
)
from .stream_pub import StreamPublisher

log = logging.getLogger("geminish.bridge")

KIND = "geminus"                 # session metadata "kind", and the metadata key on messages
NODE_KEY = "geminus_node"        # key in this peer's Honcho metadata
MAX_AGE = 7 * 86400              # seconds a signed prompt stays runnable
CLOCK_SKEW = 300
PIECE_CHARS = 6000               # under Honcho's 25,000-byte cap even at 4 bytes a character
FLUSH_SECONDS = 2.0
CARD_SECONDS = 300.0
DEFAULT_TIMEOUT = 3600
PAGE = 50
MAX_PAGES = 20
STDERR_TAIL = 600
SESSION_LOCK_MARKERS = ("SESSION_NOT_OWNED", "MAX_CONCURRENT_SESSIONS")
SESSION_LOCK_RETRY_DELAYS = (2.0, 4.0, 8.0, 16.0, 30.0)
_RUNNING_SESSIONS_META = "geminus_running_sessions"


def _is_session_lock_error(detail: str) -> bool:
    """Whether ``detail`` indicates a transient Hermes session lock refusal."""
    upper = (detail or "").upper()
    return any(marker in upper for marker in SESSION_LOCK_MARKERS)


# ----- signatures ------------------------------------------------------------------

PRESENCE_KEY = "geminus_presence"
PRESENCE_FRESH = 60.0
VALID_MODES = ("", "auto", "read-only", "accept-edits", "bypass", "manual")


def _digest(value: str) -> str:
    """A free-form value inside a label: hashed, so it cannot run into the fields around it."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def prompt_label(session: str, persona: str, harness: str, human: str, nonce: str, cwd: str,
                 model: str = "", effort: str = "", mode: str = "") -> str:
    """Binds a prompt to its conversation, target, author, directory, and optional model/effort/mode."""
    label = f"geminus-prompt:{session}:{persona}:{harness}:{human}:{nonce}:{_digest(cwd)}"
    if model or effort or mode:
        label += f":{_digest(model)}:{_digest(effort)}"
        if mode:
            label += f":{_digest(mode)}"
    return label


def steer_label(session: str, persona: str, program: str, human: str, nonce: str, target_nonce: str,
                cwd: str, model: str = "", effort: str = "", mode: str = "") -> str:
    """Binds a steer prompt to everything ``prompt_label`` covers plus ``target_nonce``."""
    return prompt_label(session, persona, program, human, nonce, cwd, model, effort, mode) + f":steer:{_digest(target_nonce)}"


def valid_steer_target(value: object) -> bool:
    """Whether ``value`` is a well-formed target turn nonce (1..128 printable ASCII chars)."""
    if not isinstance(value, str) or not value or len(value) > 128:
        return False
    return all(0x20 < ord(ch) < 0x7F for ch in value)


def output_label(session: str, turn: str, seq: int, final: bool, ok: bool, native: str) -> str:
    """Binds a piece of output to its turn, position and the agent program's session id."""
    return f"geminus-output:{session}:{turn}:{seq}:{int(final)}:{int(ok)}:{_digest(native)}"


def questions_digest(questions: list[dict] | None) -> str:
    """Deterministic SHA-256 hex digest over structured AskQuestion items matching Go wire.QuestionsDigest."""
    if not questions:
        return ""
    lines: list[str] = []
    for q in questions:
        qid = str(q.get("id") or "")
        header = str(q.get("header") or "")
        qtext = str(q.get("question") or "")
        multi = 1 if q.get("multi_select") else 0
        other = 1 if q.get("allow_other") else 0
        opts = []
        for o in q.get("options") or ():
            if isinstance(o, dict):
                opts.append(f"{_digest(str(o.get('label') or ''))}:{_digest(str(o.get('description') or ''))}")
        lines.append(f"{_digest(qid)}|{_digest(header)}|{_digest(qtext)}|{multi}|{other}|{','.join(opts)}")
    return _digest("\n".join(lines))


def ask_label(session: str, turn: str, request: str, question: str, choices: str) -> str:
    return f"geminus-ask:{session}:{turn}:{request}:{_digest(question)}:{_digest(choices)}"


def ask_question_label(session: str, turn: str, request: str, question: str, choices: str,
                       ask_kind: str = "", q_digest: str = "") -> str:
    base = ask_label(session, turn, request, question, choices)
    if not ask_kind and not q_digest:
        return base
    return f"{base}:{_digest(ask_kind)}:{_digest(q_digest)}"


def answer_label(session: str, turn: str, request: str, human: str) -> str:
    return f"geminus-answer:{session}:{turn}:{request}:{human}"


def state_label(session: str, turn: str, phase: str) -> str:
    return f"geminus-state:{session}:{turn}:{phase}"


def presence_label(human: str, session: str) -> str:
    return f"geminus-presence:{human}:{session}"


def node_label(peer: str) -> str:
    return f"geminus-node:{peer}"


def options_label(peer: str) -> str:
    return f"geminus-node-options:{peer}"


def cwd_label(peer: str) -> str:
    return f"geminus-node-cwd:{peer}"


# ----- agent programs --------------------------------------------------------------

# A model or effort the owner set in geminus becomes an argument of the agent program, so it is
# only accepted in a form that no program can read as an option, a second argument, or (for the
# one that takes it inside a config value) as anything but a bare word.
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@#\[\]+-]{0,127}\Z")
_EFFORT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}\Z")


def valid_setting(kind: str, value: object) -> bool:
    """Whether value may be passed on as a model, an effort, or a mode. The empty string means "not set"."""
    if not isinstance(value, str):
        return False
    if kind == "mode":
        return value in VALID_MODES
    return value == "" or bool((_MODEL if kind == "model" else _EFFORT).match(value))


class CannotGoBack(Exception):
    """The program cannot return this setting to its own default inside a session."""


def split_hermes_provider(value: str, providers) -> tuple[str, str]:
    """Split ``provider:model`` when the prefix matches a known Hermes provider slug.

    Checking against known provider slugs avoids misreading model tags that contain colons
    (such as ``llama3:8b`` or ``model:free``). Longer slugs match first so ``custom:near-ai:m``
    splits as ``("custom:near-ai", "m")`` rather than ``("custom", "near-ai:m")``.
    """
    if not value or ":" not in value or not providers:
        return "", value
    for slug in sorted((str(p) for p in providers if p), key=len, reverse=True):
        prefix = slug + ":"
        if value.startswith(prefix) and len(value) > len(prefix):
            return slug, value[len(prefix):]
    return "", value


@dataclass(frozen=True)
class Harness:
    """One agent program and how to give it a prompt in its own non-interactive mode."""
    id: str
    name: str
    binary: str
    output: str = "text"   # how stdout is read: text, codex (JSON lines) or grok (one JSON object)
    # How a model and an effort are passed for one run; "{}" stands for the value. Empty means the
    # program has no such option. Nothing here writes the program's own configuration.
    model: tuple = ()
    effort: tuple = ()
    mode: tuple = ()
    # For a program that takes a setting inside the session instead: (setting, the line that sets
    # it, the line that goes back to the program's own or "" if it has none). The line is sent as a
    # turn of its own before the prompt and must change that session only.
    inline: tuple = ()
    # Whether the bridge has a mid-turn steering channel for an active turn of this program.
    steer: bool = False

    @property
    def options(self) -> tuple:
        """The settings geminus may pass to this program."""
        said = {name for name, _, _ in self.inline}
        tuned = tuple(name for name, how in (("model", self.model), ("effort", self.effort)) if how or name in said)
        return tuned + (("mode",) if self.mode else ())

    def mode_args(self, level: str) -> list[str]:
        norm = (level or "").strip().lower()
        if norm in ("", "auto"):
            return []
        for name, args in self.mode:
            if name == norm:
                return list(args)
        return []

    def preludes(self, asked: dict, ever: dict, *, hermes_providers=()) -> list:
        """The lines to send in the session before a prompt: (setting, line). ``asked`` is what the
        prompt carries; ``ever`` says which settings an earlier prompt of the conversation carried.

        A value is said before every prompt that carries it, since the program may have forgotten
        (Hermes keeps it in the memory of its gateway process). Once a conversation has had a
        value, a prompt without one says the line that goes back. Raises CannotGoBack if the
        program has no such line."""
        lines = []
        for name, set_line, reset_line in self.inline:
            if asked.get(name):
                val = asked[name]
                if self.id == "hermes" and name == "model":
                    prov, mod = split_hermes_provider(val, hermes_providers)
                    if prov:
                        lines.append((name, f"/model {mod} --provider {prov}"))
                        continue
                lines.append((name, set_line.replace("{}", val)))
            elif ever.get(name):
                if not reset_line:
                    raise CannotGoBack(name)
                lines.append((name, reset_line))
        return lines

    def tuning(self, model: str, effort: str) -> list[str]:
        """The arguments that select model and effort for one run. Unset values add nothing, so
        the program's own default applies."""
        args: list[str] = []
        for value, how in ((model, self.model), (effort, self.effort)):
            if value and how:
                args += [part.replace("{}", value) for part in how]
        return args

    def command(self, session: str, native: str | None, prompt: str, tune=(),
                stream_json: bool = False) -> tuple[list[str], str | None]:
        """(arguments after the program, text for stdin or None). ``native`` is the program's own
        session id from an earlier turn of this conversation, if there was one. ``tune`` is what
        ``tuning`` returned; it goes before anything positional."""
        if self.id == "hermes":
            if stream_json:
                return ["chat", *tune, "--format", "stream-json", "--continue", session,
                        "--create-if-missing", "--source", "tool", "--query-file", "-"], prompt
            return ["chat", *tune, "-Q", "--continue", session, "--create-if-missing", "--source", "tool",
                    "--query-file", "-"], prompt
        if self.id == "claude":
            # Claude Code takes the id of a new session from the caller, so it is derived from the
            # Honcho session and is the same on every turn without being stored anywhere.
            own = str(uuid.uuid5(uuid.NAMESPACE_URL, "geminus:" + session))
            if stream_json:
                return ["-p", *tune, "--output-format", "stream-json", "--verbose",
                        "--include-partial-messages", "--resume" if native else "--session-id", own], prompt
            return ["-p", *tune, "--resume" if native else "--session-id", own], prompt
        if self.id == "codex":
            head = ["exec", "resume", native] if native else ["exec"]
            return [*head, *tune, "--json", "--skip-git-repo-check", "-"], prompt
        if self.id == "grok":
            return [*tune, "-p", prompt, "--output-format", "json", *(["-r", native] if native else [])], None
        if self.id == "pi":
            return ["-p", *tune, "--session-id", session, prompt], None
        if self.id == "opencode":
            return ["run", *tune, "-s", session, prompt], None
        raise ValueError(f"no command for harness {self.id}")

    def native_id(self, session: str, reported: str | None) -> str:
        """The program's session id to remember after a turn."""
        if self.id == "claude":
            return str(uuid.uuid5(uuid.NAMESPACE_URL, "geminus:" + session))
        if self.output in ("codex", "grok"):
            return reported or ""
        return session


HARNESSES = (
    # Hermes fixes model and reasoning when a session is created and refuses them as options on
    # every later run; its own slash commands change them for that session only. When driven via
    # stream-json (without -Q) against a Hermes gateway with session.steer RPC, mid-turn steers
    # are delivered directly into the active turn.
    Harness("hermes", "Hermes Agent", "hermes",
            inline=(("model", "/model {}", ""), ("effort", "/reasoning {}", "/reasoning reset")),
            mode=(("bypass", ("--yolo",)),),
            steer=True),
    Harness("claude", "Claude Code", "claude", model=("--model", "{}"), effort=("--effort", "{}"),
            mode=(("read-only", ("--permission-mode", "plan")),
                  ("accept-edits", ("--permission-mode", "acceptEdits")),
                  ("bypass", ("--permission-mode", "bypassPermissions")),
                  ("manual", ("--permission-mode", "default"))),
            steer=False),
    Harness("codex", "Codex", "codex", output="codex", model=("-m", "{}"),
            effort=("-c", 'model_reasoning_effort="{}"'),
            mode=(("read-only", ("--sandbox", "read-only")),
                  ("accept-edits", ("--sandbox", "workspace-write")),
                  ("bypass", ("--dangerously-bypass-approvals-and-sandbox",))),
            steer=False),
    Harness("grok", "Grok", "grok", output="grok", model=("-m", "{}"), effort=("--reasoning-effort", "{}"),
            steer=False),
    Harness("pi", "pi", "pi", model=("--model", "{}"), effort=("--thinking", "{}"),
            steer=False),
    # OpenCode has no effort option; its model name can carry a variant (provider/model#variant).
    Harness("opencode", "OpenCode", "opencode", model=("-m", "{}"),
            steer=False),
)


# ----- the owner's environment -----------------------------------------------------

SHELL_ENV_SECONDS = 300.0
_MARK = "__geminus_env__"
_SH_LIKE = ("sh", "bash", "zsh", "dash", "ksh")
_shell_env: dict = {"at": 0.0, "env": None}
_shell_lock = threading.Lock()


def read_shell_env(environ=os.environ, run=subprocess.run) -> dict | None:
    """The environment of the owner's interactive login shell, or None if it cannot be read.

    The poller is a service: its PATH is short and none of the owner's profile has run. An agent
    program has to be found and started the way it is when the owner sits at this computer,
    or another copy of it (older, differently configured) is picked up instead."""
    if os.name != "posix":
        return None  # a Windows scheduled task already runs with the user's environment
    shell = environ.get("SHELL") or ""
    if not shell:
        try:
            import pwd
            shell = pwd.getpwuid(os.getuid()).pw_shell
        except (ImportError, KeyError):
            shell = ""
    if os.path.basename(shell) not in _SH_LIKE:
        return None
    try:
        done = run([shell, "-lic", f"printf '%s' {_MARK}; env -0; printf '%s' {_MARK}"],
                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    parts = (done.stdout or b"").split(_MARK.encode())
    if len(parts) < 3:
        return None
    env = {}
    for item in parts[1].split(b"\0"):
        key, sep, value = item.partition(b"=")
        if sep and key:
            env[key.decode("utf-8", "replace")] = value.decode("utf-8", "replace")
    for transient in ("PWD", "OLDPWD", "SHLVL", "_"):
        env.pop(transient, None)
    return env if env.get("PATH") else None


def shell_env(now: float | None = None) -> dict:
    """The owner's environment, re-read every few minutes; this process's own as a fallback."""
    now = time.monotonic() if now is None else now
    with _shell_lock:
        if _shell_env["env"] is None or now - _shell_env["at"] > SHELL_ENV_SECONDS:
            _shell_env["env"], _shell_env["at"] = read_shell_env() or dict(os.environ), now
        return dict(_shell_env["env"])


def _launch_env(environ: dict | None = None) -> dict:
    """Effective environment for capability probes and child launches."""
    base_env = dict(shell_env()) if environ is None else dict(environ)
    if environ is None and "HERMES_HOME" in os.environ:
        base_env["HERMES_HOME"] = os.environ["HERMES_HOME"]
    return base_env


def find_binary(name: str, cfg=None, env: dict | None = None) -> str:
    """The program the owner's shell would run for this name, or ""."""
    if name == "hermes" and cfg is not None and getattr(cfg, "hermes_bin", ""):
        return cfg.hermes_bin
    env = shell_env() if env is None else env
    return shutil.which(name, path=env.get("PATH", "")) or ""


def available(cfg=None, harnesses=HARNESSES, find=find_binary) -> list[tuple[Harness, str]]:
    """The agent programs installed on this computer right now, with their paths."""
    found = []
    for harness in harnesses:
        path = find(harness.binary, cfg)
        if path:
            found.append((harness, path))
    return found


# ----- model discovery for node cards ----------------------------------------------

MAX_ADVERTISED_MODELS = 400
MAX_CURRENT_PROVIDER_MODELS = 64
MAX_OTHER_PROVIDER_MODELS = 40
_MODELS_MARK = "__GEMINISH_MODELS__"
_HERMES_INVENTORY_SCRIPT = (
    "import json\n"
    "from hermes_cli.config import load_config\n"
    "from hermes_cli.inventory import load_picker_context, build_models_payload\n"
    "cfg = load_config()\n"
    "ctx = load_picker_context()\n"
    "payload = build_models_payload(ctx, probe_custom_providers=False, "
    "probe_current_custom_provider=False, for_picker=True)\n"
    "mcfg = cfg.get('model') if isinstance(cfg.get('model'), dict) else {}\n"
    "out = {\n"
    "  'default_provider': str(mcfg.get('provider') or ''),\n"
    "  'default_model': str(mcfg.get('default') or ''),\n"
    "  'providers': [{\n"
    "    'slug': str(p.get('slug') or ''),\n"
    "    'is_current': bool(p.get('is_current')),\n"
    "    'is_user_defined': bool(p.get('is_user_defined')),\n"
    "    'models': [str(m) for m in (p.get('models') or []) if isinstance(m, str)],\n"
    "    'aliases': [str(a) for a in (p.get('aliases') or []) if isinstance(a, str)],\n"
    "  } for p in (payload.get('providers') or []) if isinstance(p, dict)]\n"
    "}\n"
    f"print({_MODELS_MARK!r} + json.dumps(out, ensure_ascii=False))\n"
)


def _hermes_home_dir(environ: dict | None = None) -> Path:
    env = environ if environ is not None else os.environ
    raw = env.get("HERMES_HOME")
    if raw:
        return Path(os.path.expanduser(raw))
    return Path.home() / ".hermes"


def _hermes_agent_candidates(binary: str, hermes_home: Path) -> list[tuple[Path, Path]]:
    """Return candidate ``(python_exe, repo_root)`` pairs for Hermes's own runtime."""
    roots: list[Path] = [hermes_home / "hermes-agent"]
    if binary:
        try:
            resolved = Path(binary).resolve()
            for parent in resolved.parents:
                if (parent / "hermes_cli").is_dir():
                    roots.append(parent)
                    break
        except OSError:
            pass
    seen: set[Path] = set()
    pairs: list[tuple[Path, Path]] = []
    for root in roots:
        if root in seen or not (root / "hermes_cli").is_dir():
            continue
        seen.add(root)
        for rel in (Path("venv/bin/python"), Path("venv/bin/python3"), Path("venv/Scripts/python.exe")):
            py = root / rel
            if py.is_file():
                pairs.append((py, root))
                break
    return pairs


def _format_inventory_models(data: dict) -> tuple[list[str], set[str]]:
    """Order and bound models from Hermes's inventory payload into ``provider:model`` entries."""
    raw_providers = data.get("providers")
    if not isinstance(raw_providers, list):
        return [], set()
    default_provider = str(data.get("default_provider") or "").strip()
    default_model = str(data.get("default_model") or "").strip()
    providers_set: set[str] = set()
    if default_provider:
        providers_set.add(default_provider)

    # Order: current provider first, then user-defined providers, then other authenticated providers.
    ordered = sorted(
        (p for p in raw_providers if isinstance(p, dict) and p.get("slug")),
        key=lambda p: (0 if p.get("is_current") else (1 if p.get("is_user_defined") else 2)),
    )
    models: list[str] = []
    seen_models: set[str] = set()

    def push(slug: str, model: str) -> None:
        if len(models) >= MAX_ADVERTISED_MODELS:
            return
        entry = f"{slug}:{model}" if slug else model
        if entry in seen_models or not valid_setting("model", entry):
            return
        seen_models.add(entry)
        models.append(entry)

    for prov in ordered:
        slug = str(prov.get("slug") or "").strip()
        if not slug:
            continue
        providers_set.add(slug)
        for alias in prov.get("aliases") or ():
            if isinstance(alias, str) and alias.strip():
                providers_set.add(alias.strip())
        is_current = bool(prov.get("is_current")) or (default_provider and slug == default_provider)
        cap = MAX_CURRENT_PROVIDER_MODELS if is_current else MAX_OTHER_PROVIDER_MODELS
        added = 0
        if is_current and default_model:
            before = len(models)
            push(slug, default_model)
            if len(models) > before:
                added += 1
        for m in prov.get("models") or ():
            if added >= cap or len(models) >= MAX_ADVERTISED_MODELS:
                break
            if not isinstance(m, str) or not m.strip():
                continue
            before = len(models)
            push(slug, m.strip())
            if len(models) > before:
                added += 1
    return models, providers_set


def _discover_hermes_models_from_config(config_path: Path) -> tuple[list[str], set[str]]:
    """Lightweight stdlib-only fallback reader for ``~/.hermes/config.yaml``."""
    try:
        lines = config_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return [], set()

    default_provider = ""
    default_model = ""
    provider_models: dict[str, list[str]] = {}
    section = ""
    cur_prov = ""
    in_models = False
    models_indent = 0

    def unquote(s: str) -> str:
        s = s.strip()
        if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
            return s[1:-1].strip()
        return s

    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0:
            section = stripped.rstrip(":") if stripped.endswith(":") else ""
            cur_prov = ""
            in_models = False
            continue
        if section == "model" and indent == 2 and ":" in stripped:
            k, v = stripped.split(":", 1)
            k, v = k.strip(), unquote(v)
            if k == "provider":
                default_provider = v
            elif k == "default":
                default_model = v
        elif section == "providers":
            if indent == 2 and stripped.endswith(":"):
                cur_prov = unquote(stripped[:-1])
                provider_models.setdefault(cur_prov, [])
                in_models = False
            elif cur_prov and indent == 4 and ":" in stripped:
                k, v = stripped.split(":", 1)
                k, v = k.strip(), unquote(v)
                if k == "default_model" and v:
                    provider_models.setdefault(cur_prov, []).append(v)
                    in_models = False
                elif k == "models":
                    in_models = True
                    models_indent = indent
                else:
                    in_models = False
            elif cur_prov and in_models and indent > models_indent:
                if stripped.startswith("- "):
                    m = unquote(stripped[2:])
                    if m:
                        provider_models.setdefault(cur_prov, []).append(m)
                elif indent == models_indent + 2 and stripped.endswith(":"):
                    m = unquote(stripped[:-1])
                    if m:
                        provider_models.setdefault(cur_prov, []).append(m)
            elif indent <= models_indent:
                in_models = False

    payload = {
        "default_provider": default_provider,
        "default_model": default_model,
        "providers": [
            {
                "slug": slug,
                "is_current": slug == default_provider,
                "is_user_defined": True,
                "models": mods,
                "aliases": [],
            }
            for slug, mods in provider_models.items()
        ],
    }
    if default_provider and default_provider not in provider_models and default_model:
        payload["providers"].insert(0, {
            "slug": default_provider,
            "is_current": True,
            "is_user_defined": True,
            "models": [default_model],
            "aliases": [],
        })
    return _format_inventory_models(payload)


def discover_hermes_models(binary: str = "", environ: dict | None = None, *,
                           hermes_home: Path | None = None) -> tuple[list[str], set[str]]:
    """Discover active Hermes providers and models for the node card.

    Prefers Hermes's own ``hermes_cli.inventory.build_models_payload`` (offline, no network probes)
    so every authenticated provider and custom provider appears exactly as in Hermes's own ``/model``
    picker. Falls back to parsing ``config.yaml`` if Hermes's Python runtime is unavailable.
    """
    env = dict(shell_env() if environ is None else environ)
    home = hermes_home if hermes_home is not None else _hermes_home_dir(env)
    env.setdefault("HERMES_HOME", str(home))
    env["PYTHONIOENCODING"] = "utf-8"

    for py, root in _hermes_agent_candidates(binary, home):
        run_env = dict(env)
        existing_pp = run_env.get("PYTHONPATH", "")
        run_env["PYTHONPATH"] = str(root) + (os.pathsep + existing_pp if existing_pp else "")
        try:
            proc = subprocess.run(
                [str(py), "-c", _HERMES_INVENTORY_SCRIPT],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=run_env,
                timeout=8.0,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if proc.returncode != 0:
            continue
        for line in proc.stdout.splitlines():
            if line.startswith(_MODELS_MARK):
                try:
                    data = json.loads(line[len(_MODELS_MARK):])
                except ValueError:
                    break
                models, providers = _format_inventory_models(data)
                if models or providers:
                    return models, providers
                break

    return _discover_hermes_models_from_config(home / "config.yaml")


# ----- Honcho ----------------------------------------------------------------------

class Api:
    """The few Honcho calls the bridge makes, over the poller's own connection."""

    def __init__(self, mailbox):
        self._mailbox = mailbox

    def _call(self, method: str, path: str, body: object = None, *, write: bool = False):
        return self._mailbox.request(method, path, body, write=write)

    @staticmethod
    def _q(value: str) -> str:
        return urllib.parse.quote(value, safe="")

    def pending_sessions(self, persona: str) -> list[dict]:
        found: list[dict] = []
        for page in range(1, MAX_PAGES + 1):
            result = self._call("POST", f"/sessions/list?page={page}&size={PAGE}", {
                "filters": {"metadata": {"kind": KIND, KIND: {"persona": persona, "pending": True}}}})
            items = result.get("items") if isinstance(result, dict) else None
            if not isinstance(items, list):
                raise MailboxError("Honcho session list has no items")
            found += [item for item in items if isinstance(item, dict) and item.get("id")]
            if len(items) < PAGE:
                break
        return found

    def set_session_metadata(self, session: str, metadata: dict) -> None:
        self._call("PUT", f"/sessions/{self._q(session)}", {"metadata": metadata}, write=True)

    def messages(self, session: str) -> list[dict]:
        """Every message of the session, oldest first."""
        found: list[dict] = []
        for page in range(1, MAX_PAGES + 1):
            result = self._call("POST", f"/sessions/{self._q(session)}/messages/list?page={page}&size={PAGE}", {})
            items = result.get("items") if isinstance(result, dict) else None
            if not isinstance(items, list):
                raise MailboxError("Honcho message list has no items")
            found += [item for item in items if isinstance(item, dict)]
            if len(items) < PAGE:
                break
        return found

    def post(self, session: str, peer: str, content: str, metadata: dict) -> dict:
        stored = self._call("POST", f"/sessions/{self._q(session)}/messages", {
            "messages": [{"peer_id": peer, "content": content, "metadata": metadata}]}, write=True)
        if not isinstance(stored, list) or len(stored) != 1 or not isinstance(stored[0], dict):
            raise MailboxError("Honcho did not echo the message", ambiguous=True)
        return stored[0]

    def set_message_metadata(self, session: str, message: str, metadata: dict) -> None:
        self._call("PUT", f"/sessions/{self._q(session)}/messages/{self._q(message)}",
                   {"metadata": metadata}, write=True)

    def set_peer_metadata(self, peer: str, key: str, value: object) -> None:
        self._mailbox.set_peer_metadata(peer, key, value)

    def peers(self) -> dict[str, dict]:
        found: dict[str, dict] = {}
        for page in range(1, MAX_PAGES + 1):
            result = self._call("POST", f"/peers/list?page={page}&size={PAGE}", {})
            items = result.get("items") if isinstance(result, dict) else None
            if not isinstance(items, list):
                break
            for item in items:
                if isinstance(item, dict) and item.get("id"):
                    found[str(item["id"])] = item
            if len(items) < PAGE:
                break
        return found


# ----- the node card ---------------------------------------------------------------

PROTOCOL_VERSION = 1
BRIDGE_CAPABILITIES = ("ask_question", "ed25519", "model_menu", "multi_pubkey", "provider_model", "steer")


def caps_label(peer: str) -> str:
    return f"geminus-node-caps:{peer}"


def caps_text(proto: int, bridge_version: str, caps) -> str:
    norm = sorted({str(c).strip() for c in caps if str(c).strip()})
    return f"v{int(proto)}:{str(bridge_version).strip()}:{','.join(norm)}"


def card_text(harnesses) -> str:
    """What the options signature of a node card covers: each program's id followed by its options."""
    return ",".join(":".join((h.id, *h.options)) for h in harnesses)


def node_card(secret: bytes, peer: str, harnesses, now: float, cwd: str = "",
              models: dict[str, list[str]] | None = None,
              bridge_version: str | None = None,
              capabilities: tuple[str, ...] | list[str] | None = None,
              proto: int = PROTOCOL_VERSION) -> dict:
    """``sig`` covers the program ids, as it always has, so a geminus from before options existed
    still reads the card. ``options_sig`` covers the ids with their options, ``cwd_sig`` the
    directory a prompt runs in when its conversation names none, and ``caps_sig`` covers the
    wire protocol version, geminish version, and supported capabilities.

    Optional ``models`` maps harness id to a list of advertised model names for geminus's ``/model``
    selector; older clients ignore it and signatures stay backward compatible."""
    stamp = int(now)
    models_map = models or {}
    if bridge_version is None:
        from . import __version__ as _bridge_version
        bridge_version = _bridge_version
    cap_set = {str(c).strip() for c in (BRIDGE_CAPABILITIES if capabilities is None else capabilities) if str(c).strip()}
    entries = []
    for h in harnesses:
        entry: dict = {"id": h.id, "name": h.name, "options": list(h.options)}
        if getattr(h, "steer", False):
            entry["steer"] = True
            if capabilities is None:
                cap_set.add(f"steer:{h.id}")
        advertised = models_map.get(h.id)
        if advertised:
            entry["models"] = list(advertised)
        entries.append(entry)
    caps = sorted(cap_set)
    card = {"v": 1, "harnesses": entries,
            "ts": stamp, "sig": sign(secret, ",".join(h.id for h in harnesses), node_label(peer), stamp),
            "options_sig": sign(secret, card_text(harnesses), options_label(peer), stamp),
            "proto": int(proto), "bridge_version": str(bridge_version), "capabilities": caps,
            "caps_sig": sign(secret, caps_text(proto, bridge_version, caps), caps_label(peer), stamp)}
    if cwd:
        card.update(cwd=cwd, cwd_sig=sign(secret, cwd, cwd_label(peer), stamp))
    return card


# ----- running one prompt ----------------------------------------------------------

@dataclass
class Result:
    ok: bool
    native: str = ""
    detail: str = ""


def _decode_codex(line: str, state: dict) -> str:
    """Text to show for one line of `codex exec --json`, and the thread id as a side effect."""
    try:
        event = json.loads(line)
    except ValueError:
        return ""
    if not isinstance(event, dict):
        return ""
    if event.get("type") == "thread.started" and isinstance(event.get("thread_id"), str):
        state["native"] = event["thread_id"]
    item = event.get("item")
    if event.get("type") == "item.completed" and isinstance(item, dict) and item.get("type") == "agent_message":
        return str(item.get("text") or "") + "\n"
    if event.get("type") in ("turn.failed", "error"):
        state["error"] = json.dumps(event.get("error") or event.get("message") or event, ensure_ascii=False)[:STDERR_TAIL]
    return ""


def _decode_grok(text: str, state: dict) -> str:
    """Text to show for the single JSON object `grok --output-format json` prints at the end."""
    try:
        result = json.loads(text)
    except ValueError:
        return text  # not JSON after all: show what it printed
    if not isinstance(result, dict):
        return text
    if isinstance(result.get("sessionId"), str):
        state["native"] = result["sessionId"]
    return str(result.get("text") or "")


def _kill_tree(proc) -> None:
    """Terminate ``proc`` and (on Windows) its child process tree."""
    pid = getattr(proc, "pid", None)
    if sys.platform == "win32" and isinstance(pid, int) and pid > 0:
        try:
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(pid)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return
        except (OSError, subprocess.SubprocessError):
            pass
    try:
        proc.kill()
    except OSError:
        pass


def run_prompt(harness: Harness, binary: str, session: str, native: str | None, prompt: str, *,
               cwd: str, emit, extra_args=(), timeout: float = DEFAULT_TIMEOUT, popen=subprocess.Popen,
               environ: dict | None = None, tune=(), on_event=None, stream_json: bool = False,
               register_steer=None, hermes_steer=None) -> Result:
    """Run one prompt and pass what the program prints to ``emit(text)`` as it arrives."""
    args, stdin_text = harness.command(session, native, prompt, tune, stream_json=stream_json)
    command = [binary, *args, *extra_args]
    kwargs: dict = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    # The owner's environment: a program started through `env node` needs the owner's PATH too.
    env = dict(_launch_env(environ), PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
    deadline = time.monotonic() + timeout
    use_hermes_rpc_steer = (
        register_steer is not None
        and harness.id == "hermes"
        and stream_json
        and hermes_steer is not None
    )
    keep_stdin_for_steer = (
        register_steer is not None
        and getattr(harness, "steer", False)
        and not use_hermes_rpc_steer
        and stdin_text is not None
    )
    try:
        proc = popen(command, stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd, env=env, **kwargs)
    except OSError as exc:
        return Result(False, detail=f"could not start {harness.name}: {exc.__class__.__name__}")

    chunks: "queue.Queue[bytes | None]" = queue.Queue()
    errors: list[bytes] = []
    stdin_lock = threading.Lock()
    session_ready = threading.Event()
    proc_done = threading.Event()

    def feed() -> None:
        try:
            with stdin_lock:
                payload = stdin_text
                if keep_stdin_for_steer and not payload.endswith("\n"):
                    payload += "\n"
                proc.stdin.write(payload.encode("utf-8"))
                if keep_stdin_for_steer:
                    proc.stdin.flush()
                else:
                    proc.stdin.close()
        except OSError:
            pass  # the program exited before reading everything

    def read_out() -> None:
        try:
            while True:
                data = proc.stdout.read1(65536) if hasattr(proc.stdout, "read1") else proc.stdout.read(65536)
                if not data:
                    break
                chunks.put(data)
        finally:
            proc_done.set()
            session_ready.set()
            chunks.put(None)

    def read_err() -> None:
        for line in proc.stderr:
            errors.append(line)
            del errors[:-20]

    state: dict = {}
    mode = harness.output
    if stream_json and harness.id == "hermes":
        mode = "hermes_stream"
    elif stream_json and harness.id == "claude":
        mode = "claude_stream"

    threads = [threading.Thread(target=read_out, daemon=True), threading.Thread(target=read_err, daemon=True)]
    if stdin_text is not None:
        threads.append(threading.Thread(target=feed, daemon=True))
    for thread in threads:
        thread.start()

    if use_hermes_rpc_steer:
        def _deliver_hermes_rpc(steer_text: str) -> tuple[bool, str, bool]:
            call_deadline = min(deadline, time.monotonic() + 10.0)
            wait_budget = min(2.0, max(0.0, call_deadline - time.monotonic()))
            if wait_budget > 0.0:
                session_ready.wait(timeout=wait_budget)
            if proc_done.is_set() or proc.poll() is not None:
                return False, "the target turn already finished", True
            rem = call_deadline - time.monotonic()
            if rem <= 0.0:
                return False, "the target turn already finished", True
            target_sid = str(state.get("native") or session)
            res = _call_hermes_steer(hermes_steer, binary, target_sid, steer_text, env=env, timeout=rem)
            if not res.ok and res.safe_to_promote and res.retryable_session and target_sid != session:
                rem2 = call_deadline - time.monotonic()
                if rem2 > 0.05 and not proc_done.is_set() and proc.poll() is None:
                    res = _call_hermes_steer(hermes_steer, binary, session, steer_text, env=env, timeout=rem2)
            return bool(res.ok), str(res.error or ""), bool(res.safe_to_promote)

        register_steer(_deliver_hermes_rpc)
    elif keep_stdin_for_steer:
        def _deliver_stdin(steer_text: str) -> tuple[bool, str, bool]:
            if proc_done.is_set() or proc.poll() is not None or proc.stdin is None:
                return False, "the target turn already finished", True
            line = steer_text if steer_text.endswith("\n") else (steer_text + "\n")
            try:
                with stdin_lock:
                    if proc_done.is_set() or proc.poll() is not None or proc.stdin.closed:
                        return False, "the target turn already finished", True
                    proc.stdin.write(line.encode("utf-8"))
                    proc.stdin.flush()
                return True, "", False
            except OSError as exc:
                safe = proc_done.is_set() or proc.poll() is not None or isinstance(exc, BrokenPipeError)
                return False, exc.__class__.__name__, safe

        register_steer(_deliver_stdin)
    elif register_steer is not None:
        register_steer(None)

    def dispatch_line(raw_line: bytes) -> None:
        line_str = raw_line.decode("utf-8", "replace")
        if mode == "hermes_stream":
            pieces = decode_hermes_stream(line_str, state)
            if state.get("native"):
                session_ready.set()
        elif mode == "claude_stream":
            pieces = decode_claude_stream(line_str, state)
        else:
            pieces = decode_codex_stream(line_str, state)
        for piece in pieces:
            if piece.kind == "delta":
                if piece.text:
                    emit(piece.text)
            elif on_event is not None:
                on_event(piece)

    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    pending = b""       # jsonl modes: an unfinished line; grok: everything printed so far
    timed_out = False
    try:
        while True:
            try:
                data = chunks.get(timeout=1.0)
            except queue.Empty:
                if time.monotonic() > deadline:
                    timed_out = True
                    _kill_tree(proc)
                    break
                continue
            if data is None:
                break
            if mode == "text":
                # A multi-byte character may be split across two reads; the decoder holds the start.
                text = decoder.decode(data)
                if text:
                    emit(text)
            elif mode in ("codex", "hermes_stream", "claude_stream"):
                pending += data
                *lines, pending = pending.split(b"\n")
                for line in lines:
                    dispatch_line(line)
            else:
                pending += data
    finally:
        proc_done.set()
        session_ready.set()
        if register_steer is not None:
            register_steer(None)
        if keep_stdin_for_steer and proc.stdin is not None:
            try:
                with stdin_lock:
                    proc.stdin.close()
            except OSError:
                pass
    for thread in threads:
        thread.join(5.0)
    code = proc.wait()

    if mode == "text":
        text = decoder.decode(b"", final=True)
        if text:
            emit(text)
    elif mode in ("codex", "hermes_stream", "claude_stream") and pending:
        dispatch_line(pending)
    elif mode == "grok" and pending:
        text = _decode_grok(pending.decode("utf-8", "replace"), state)
        if text:
            emit(text)

    native_id = harness.native_id(session, state.get("native"))
    if timed_out:
        return Result(False, native_id, f"{harness.name} did not finish within {int(timeout)}s and was stopped")
    if code != 0 or state.get("error"):
        tail = b"".join(errors).decode("utf-8", "replace").strip()[-STDERR_TAIL:]
        detail = state.get("error") or tail or "no error output"
        return Result(False, native_id, f"{harness.name} exited with status {code}: {detail}")
    return Result(True, native_id)


# ----- the bridge ------------------------------------------------------------------

def _pieces(text: str, limit: int = PIECE_CHARS) -> list[str]:
    """Cut text into pieces of at most ``limit`` characters, at a line end where there is one."""
    pieces = []
    while len(text) > limit:
        cut = text.rfind("\n", 0, limit)
        cut = cut + 1 if cut > limit // 2 else limit
        pieces.append(text[:cut])
        text = text[cut:]
    return pieces + [text]


def _accepts_kwarg(fn, name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD or param.name == name:
            return True
    return False


_SAFE_NOT_ACTIVE_REASONS = (
    "finish",
    "not running",
    "not found",
    "no active",
    "unknown session",
    "no such session",
    "session closed",
)


def _unpack_deliver_outcome(outcome: object) -> tuple[bool, str, bool]:
    if isinstance(outcome, SteerOutcome):
        return bool(outcome.ok), str(outcome.error or ""), bool(outcome.safe_to_promote)
    if isinstance(outcome, tuple):
        ok = bool(outcome[0]) if len(outcome) >= 1 else False
        why = str(outcome[1] or "") if len(outcome) >= 2 else ""
        if len(outcome) >= 3:
            return ok, why, bool(outcome[2])
        low = why.lower()
        safe = any(marker in low for marker in _SAFE_NOT_ACTIVE_REASONS)
        return ok, why, safe
    return bool(outcome), "", False


def _call_hermes_steer(fn, binary: str, session_id: str, text: str, *, env: dict, timeout: float) -> SteerOutcome:
    kw: dict = {"environ": env}
    if _accepts_kwarg(fn, "timeout"):
        kw["timeout"] = timeout
    raw = fn(binary, session_id, text, **kw)
    if isinstance(raw, SteerOutcome):
        return raw
    ok, why, safe = _unpack_deliver_outcome(raw)
    low = why.lower()
    retryable = safe and any(marker in low for marker in _SAFE_NOT_ACTIVE_REASONS)
    return SteerOutcome(ok, why, safe_to_promote=safe, retryable_session=retryable)


@dataclass
class _ActiveTurn:
    """Authoritative in-memory record of the one turn currently running for a session."""

    sid: str
    turn_id: str
    turn_nonce: str
    info: dict
    program: Harness
    can_steer: bool
    lock: threading.Lock = field(default_factory=threading.Lock)
    delivery_lock: threading.Lock = field(default_factory=threading.Lock)
    ready: threading.Event = field(default_factory=threading.Event)
    closing: bool = False
    deliver: object = None
    adjudicated: set[str] = field(default_factory=set)

    def set_deliver(self, fn) -> None:
        with self.lock:
            if not self.closing:
                self.deliver = fn
            else:
                self.deliver = None
            self.ready.set()

    def close(self) -> None:
        with self.lock:
            self.closing = True
            self.deliver = None
            self.ready.set()


class Bridge:
    """Finds the owner's prompts in Honcho and runs each once. One worker per conversation, so a
    long turn in one does not hold back another, or the mail poller."""

    def __init__(self, cfg, store, api: Api, *, harnesses=HARNESSES, find=find_binary, run=run_prompt,
                 clock=time.time, discover_models=discover_hermes_models,
                 sleep=time.sleep, session_lock_retry_delays=SESSION_LOCK_RETRY_DELAYS,
                 hermes_steer=deliver_hermes_steer, probe_steer=probe_hermes_steer):
        self.cfg, self.store, self.api = cfg, store, api
        self._harnesses, self._find, self._run, self._clock = harnesses, find, run, clock
        self._discover_models = discover_models
        self._sleep = sleep
        self._session_lock_retry_delays = tuple(session_lock_retry_delays)
        self._hermes_steer = hermes_steer
        self._probe_steer = probe_steer
        self._workers: dict[str, threading.Thread] = {}
        self._intake_workers: dict[str, threading.Thread] = {}
        self._active_turns: dict[str, _ActiveTurn] = {}
        self._rerun_serve: set[str] = set()
        self._rerun_intake: set[str] = set()
        self._queued_by_intake: set[str] = set()
        self._lock = threading.Lock()
        self._draining = threading.Event()
        self._card_at = 0.0
        self._card_ids: str | None = None
        self._hermes_providers: set[str] = set()
        self._hermes_models: list[str] = []
        settings = getattr(cfg, "geminus", None) or {}
        self.enabled = settings.get("enabled", True) is not False
        self.default_cwd = str(settings.get("cwd") or Path.home())
        self.extra_args = settings.get("args") if isinstance(settings.get("args"), dict) else {}
        self.timeout = float(settings.get("timeout") or DEFAULT_TIMEOUT)
        self.ask_deadline_seconds = float(settings.get("ask_deadline_seconds") or 1800.0)
        self.human_auth = str(settings.get("human_auth") or "dual").lower()
        self._residents: dict = {}

    def directory(self, asked: str) -> str:
        """Where a conversation runs: the directory its owner named, read as they would type it on
        this computer. ``~`` is their home, a relative path starts at the default directory, and no
        name means the default directory itself."""
        if not asked:
            return self.default_cwd
        return os.path.normpath(os.path.join(self.default_cwd, os.path.expanduser(asked)))

    # -- node card --

    def _refresh_hermes_models(self, binary: str) -> list[str]:
        if not self._discover_models:
            return []
        try:
            models, providers = self._discover_models(binary)
        except Exception as exc:
            log.debug("geminus: model discovery failed: %s", exc)
            return list(self._hermes_models)
        if providers:
            self._hermes_providers = set(providers)
        self._hermes_models = list(models)
        return list(models)

    def _can_steer(self, program: Harness, binary: str) -> bool:
        """Report whether ``program`` at ``binary`` has a live mid-turn steer path right now."""
        if not getattr(program, "steer", False) or not binary:
            return False
        if self._run is run_prompt:
            if program.id == "hermes":
                if self._hermes_steer is None or not self._probe_steer:
                    return False
                probe_env = _launch_env()
                if _accepts_kwarg(self._probe_steer, "environ"):
                    return bool(self._probe_steer(binary, environ=probe_env))
                return bool(self._probe_steer(binary))
            return True
        return _accepts_kwarg(self._run, "register_steer")

    def publish_card(self, *, force: bool = False) -> bool:
        """Tell geminus which agent programs this computer has. Returns whether a card was written."""
        now = self._clock()
        found_pairs = available(self.cfg, self._harnesses, self._find)
        found = [replace(h, steer=self._can_steer(h, binary)) for h, binary in found_pairs]
        steer_sig = ",".join(h.id for h in found if h.steer)
        ids = f"{card_text(found)}|{steer_sig}"
        if not force and ids == self._card_ids and now - self._card_at < CARD_SECONDS:
            return False
        models_by_harness: dict[str, list[str]] = {}
        for h, binary in found_pairs:
            if h.id == "hermes":
                discovered = self._refresh_hermes_models(binary)
                if discovered:
                    models_by_harness[h.id] = discovered
        self.api.set_peer_metadata(
            self.cfg.me,
            NODE_KEY,
            node_card(self.cfg.secret, self.cfg.me, found, now, self.default_cwd, models=models_by_harness),
        )
        self._card_at, self._card_ids = now, ids
        return True

    # -- durable running-turn tracking & drain control --

    def begin_drain(self) -> None:
        """Stop admitting new turns in poll() and existing workers so in-flight work can finish."""
        self._draining.set()

    def cancel_drain(self) -> None:
        """Resume normal turn admission after a bounded drain timeout or failed restart."""
        self._draining.clear()

    def _load_running_sessions(self) -> set[str]:
        if not hasattr(self.store, "get_meta"):
            return set()
        raw = self.store.get_meta(_RUNNING_SESSIONS_META)
        if not raw:
            return set()
        try:
            items = json.loads(raw)
        except ValueError:
            return set()
        return {str(s) for s in items if isinstance(s, str) and s} if isinstance(items, list) else set()

    def _save_running_sessions(self, sids: set[str]) -> None:
        if not hasattr(self.store, "set_meta"):
            return
        self.store.set_meta(_RUNNING_SESSIONS_META, json.dumps(sorted(sids)) if sids else None)

    def _mark_session_running(self, sid: str) -> None:
        with self._lock:
            sids = self._load_running_sessions()
            if sid not in sids:
                sids.add(sid)
                self._save_running_sessions(sids)

    def _clear_session_running(self, sid: str) -> None:
        with self._lock:
            sids = self._load_running_sessions()
            if sid in sids:
                sids.discard(sid)
                self._save_running_sessions(sids)

    # -- finding work --

    def poll(self) -> int:
        """Start a worker for every conversation with something to run. Returns how many started."""
        if not self.enabled or self._draining.is_set():
            return 0
        try:
            self.publish_card()
        except MailboxError as exc:
            log.warning("geminus: node card not published: %s", exc)
        started = 0
        pending_ids: set[str] = set()
        for session in self.api.pending_sessions(self.cfg.me):
            sid = str(session["id"])
            pending_ids.add(sid)
            intake: threading.Thread | None = None
            worker_to_start: threading.Thread | None = None
            with self._lock:
                worker = self._workers.get(sid)
                if worker is not None and worker.is_alive():
                    self._rerun_serve.add(sid)
                    if sid in self._active_turns:
                        existing_intake = self._intake_workers.get(sid)
                        if existing_intake is not None and existing_intake.is_alive():
                            self._rerun_intake.add(sid)
                        else:
                            intake = threading.Thread(
                                target=self._run_intake,
                                args=(session,),
                                name=f"geminus-steer-{sid}",
                                daemon=True,
                            )
                            self._intake_workers[sid] = intake
                else:
                    worker_to_start = threading.Thread(
                        target=self._serve, args=(session,), name=f"geminus-{sid}", daemon=True,
                    )
                    self._workers[sid] = worker_to_start
            if intake is not None:
                intake.start()
                started += 1
            if worker_to_start is not None:
                worker_to_start.start()
                started += 1
        # Also reconcile any conversation that had a running turn before an earlier poller exited,
        # even if its ``pending`` flag is already False (quiet conversation).
        with self._lock:
            orphaned_sids = sorted(self._load_running_sessions() - pending_ids)
        for sid in orphaned_sids:
            with self._lock:
                worker = self._workers.get(sid)
                if worker is not None and worker.is_alive():
                    continue
                worker = threading.Thread(
                    target=self._reconcile_session, args=(sid,), name=f"geminus-reconcile-{sid}", daemon=True,
                )
                self._workers[sid] = worker
            worker.start()
            started += 1
        return started

    def _reconcile_session(self, sid: str) -> None:
        """Reconcile orphaned running prompts on a non-pending conversation without running new prompts."""
        try:
            messages = self.api.messages(sid)
            self._reconcile_orphaned_running(sid, messages)
            self._clear_session_running(sid)
        except MailboxError as exc:
            log.warning("geminus: orphan recovery for %s deferred: %s", sid, exc)
        except Exception:
            log.exception("geminus: orphan recovery for %s failed", sid)

    def active_workers(self) -> int:
        """Return the count of currently alive per-conversation worker threads."""
        with self._lock:
            alive = {sid: worker for sid, worker in self._workers.items() if worker.is_alive()}
            self._workers = alive
            alive_intake = {sid: worker for sid, worker in self._intake_workers.items() if worker.is_alive()}
            self._intake_workers = alive_intake
            return len(alive) + len(alive_intake)

    def wait(self, timeout: float = 30.0) -> None:
        """Wait for the running workers; for tests and for a one-shot poll."""
        deadline = time.monotonic() + timeout
        while True:
            with self._lock:
                workers = [w for w in (*self._workers.values(), *self._intake_workers.values()) if w.is_alive()]
            if not workers:
                return
            for worker in workers:
                rem = max(0.0, deadline - time.monotonic())
                worker.join(rem)
            if time.monotonic() >= deadline:
                return

    def _run_intake(self, session: dict) -> None:
        sid = str(session["id"])
        try:
            while not self._draining.is_set():
                with self._lock:
                    active = self._active_turns.get(sid)
                if active is None or active.closing:
                    break
                self._intake_once(session, active)
                with self._lock:
                    if not self._draining.is_set() and sid in self._rerun_intake and self._active_turns.get(sid) is active and not active.closing:
                        self._rerun_intake.discard(sid)
                        continue
                    self._rerun_intake.discard(sid)
                    if self._intake_workers.get(sid) is threading.current_thread():
                        self._intake_workers.pop(sid, None)
                    break
        except MailboxError as exc:
            log.warning("geminus: in-flight steer intake for %s deferred: %s", sid, exc)
        except Exception:
            log.exception("geminus: in-flight steer intake for %s failed", sid)
        finally:
            with self._lock:
                if self._intake_workers.get(sid) is threading.current_thread():
                    self._intake_workers.pop(sid, None)

    def _restore_pending(self, sid: str, metadata: dict, info: dict) -> None:
        try:
            self.api.set_session_metadata(sid, {**metadata, KIND: {**info, "pending": True}})
        except MailboxError:
            pass

    def _intake_once(self, session: dict, active: _ActiveTurn) -> None:
        """Adjudicate newly posted steers while ``active`` is executing for ``session``."""
        sid = str(session["id"])
        raw_meta = session.get("metadata")
        metadata: dict = dict(raw_meta) if isinstance(raw_meta, dict) else {}
        raw_info = metadata.get(KIND)
        info: dict = dict(raw_info) if isinstance(raw_info, dict) else dict(active.info)
        self.api.set_session_metadata(sid, {**metadata, KIND: {**info, "pending": False}})
        try:
            messages = self.api.messages(sid)
        except MailboxError:
            self._restore_pending(sid, metadata, info)
            raise

        if active.can_steer and not active.closing:
            active.ready.wait(timeout=5.0)

        has_queued_work = False
        for idx, message in enumerate(messages):
            msg_id = str(message.get("id") or "")
            if not msg_id or msg_id == active.turn_id or msg_id in active.adjudicated:
                continue
            meta = (message.get("metadata") or {}).get(KIND)
            if not isinstance(meta, dict) or meta.get("role") != "prompt" or meta.get("state") not in (None, "queued"):
                continue
            if not self._runnable(sid, info, message, messages[:idx]):
                active.adjudicated.add(msg_id)
                continue
            steer_target = meta.get("steer") or ""
            if not steer_target:
                # Plain queued prompt (e.g. from an older client): leave queued for _serve.
                has_queued_work = True
                active.adjudicated.add(msg_id)
                continue

            delivered = False
            unpromotable_fail = False
            fail_why = ""
            fallback_why = ""
            steer_nonce = str(meta["nonce"])
            need_deliver = False
            with active.lock:
                if self.store.is_seen("geminus:" + steer_nonce):
                    active.adjudicated.add(msg_id)
                    continue
                if active.closing or self._active_turns.get(sid) is not active or active.turn_nonce != steer_target:
                    fallback_why = "turn already ended"
                elif not active.can_steer or active.deliver is None:
                    fallback_why = "one-shot mode; cannot steer"
                else:
                    need_deliver = True

            if need_deliver:
                with active.delivery_lock:
                    with active.lock:
                        already_seen = self.store.is_seen("geminus:" + steer_nonce)
                        deliver_fn = (
                            active.deliver
                            if (not active.closing and self._active_turns.get(sid) is active and active.turn_nonce == steer_target)
                            else None
                        )
                    if already_seen:
                        active.adjudicated.add(msg_id)
                        continue
                    if deliver_fn is None:
                        ok_deliver, why_deliver, safe_promote = False, "the target turn already finished", True
                    else:
                        ok_deliver, why_deliver, safe_promote = _unpack_deliver_outcome(deliver_fn(message["content"]))
                    with active.lock:
                        if self.store.is_seen("geminus:" + steer_nonce):
                            active.adjudicated.add(msg_id)
                            continue
                        if ok_deliver:
                            if hasattr(self.store, "mark_steered"):
                                self.store.mark_steered(steer_nonce, msg_id)
                            else:
                                self.store.mark_seen("geminus:" + steer_nonce)
                                if hasattr(self.store, "set_meta"):
                                    self.store.set_meta("geminus_steered:" + steer_nonce, msg_id)
                            delivered = True
                        elif not safe_promote:
                            fail_why = why_deliver or "active turn rejected steer; not queued to avoid duplicate run"
                            if hasattr(self.store, "mark_steer_failed"):
                                self.store.mark_steer_failed(steer_nonce, fail_why)
                            else:
                                self.store.mark_seen("geminus:" + steer_nonce)
                            unpromotable_fail = True
                        else:
                            low_why = why_deliver.lower()
                            if "finish" in low_why or "not running" in low_why:
                                fallback_why = "turn ended before steer"
                            else:
                                fallback_why = "active turn rejected steer"

            active.adjudicated.add(msg_id)
            if delivered:
                self._state(sid, message, "steered", delivery="steered")
                log.info("geminus: steered %s into running turn %s of %s", msg_id, active.turn_id, sid)
            elif unpromotable_fail:
                self._state(sid, message, "failed", fail_why)
                log.warning("geminus: steer %s of %s failed without promotion (%s)", msg_id, sid, fail_why)
            else:
                has_queued_work = True
                self._state(sid, message, "queued", fallback_why, delivery="queued")
                log.info("geminus: steer %s of %s queued as next turn (%s)", msg_id, sid, fallback_why)

        if has_queued_work:
            with self._lock:
                self._queued_by_intake.add(sid)
                self._rerun_serve.add(sid)
            if self._draining.is_set():
                self._restore_pending(sid, metadata, info)

    def _serve(self, session: dict) -> None:
        sid = str(session["id"])
        raw_meta = session.get("metadata")
        metadata: dict = dict(raw_meta) if isinstance(raw_meta, dict) else {}
        raw_info = metadata.get(KIND)
        info: dict = dict(raw_info) if isinstance(raw_info, dict) else {}
        try:
            while not self._draining.is_set():
                ran = self._serve_once(session)
                if ran and not self._draining.is_set():
                    continue
                need_restore_pending = False
                with self._lock:
                    if not self._draining.is_set() and sid in self._rerun_serve:
                        self._rerun_serve.discard(sid)
                        continue
                    if self._draining.is_set() and (sid in self._rerun_serve or sid in self._queued_by_intake):
                        need_restore_pending = True
                    self._rerun_serve.discard(sid)
                    self._queued_by_intake.discard(sid)
                    if self._workers.get(sid) is threading.current_thread():
                        self._workers.pop(sid, None)
                if need_restore_pending:
                    self._restore_pending(sid, metadata, info)
                break
        except MailboxError as exc:
            log.warning("geminus: conversation %s stopped: %s", sid, exc)
        except Exception:
            log.exception("geminus: conversation %s failed", sid)
        finally:
            with self._lock:
                if self._workers.get(sid) is threading.current_thread():
                    self._workers.pop(sid, None)

    def _serve_once(self, session: dict) -> bool:
        """Clear the pending mark, then run every prompt that is waiting. True means "look again"."""
        if self._draining.is_set():
            return False
        sid = str(session["id"])
        raw_meta = session.get("metadata")
        metadata: dict = dict(raw_meta) if isinstance(raw_meta, dict) else {}
        raw_info = metadata.get(KIND)
        info: dict = dict(raw_info) if isinstance(raw_info, dict) else {}
        # Cleared before the read: a prompt written after this is either in the read below or sets
        # the mark again. If the read or orphan reconciliation fails transiently (e.g. Honcho 502),
        # restore pending so queued prompts and orphan recovery are never stranded.
        self.api.set_session_metadata(sid, {**metadata, KIND: {**info, "pending": False}})
        try:
            messages = self.api.messages(sid)
            with self._lock:
                self._queued_by_intake.discard(sid)
            self._reconcile_orphaned_running(sid, messages)
        except MailboxError:
            self._restore_pending(sid, metadata, info)
            raise
        self._clear_session_running(sid)
        ran = False
        initial_count = len(messages)
        for idx in range(initial_count):
            message = messages[idx]
            if self._draining.is_set():
                with self._lock:
                    has_queued = sid in self._rerun_serve or sid in self._queued_by_intake
                    self._rerun_serve.discard(sid)
                    self._queued_by_intake.discard(sid)
                if has_queued or any(self._runnable(sid, info, messages[j], messages[:j]) for j in range(idx, initial_count)):
                    self._restore_pending(sid, metadata, info)
                return False
            if self._runnable(sid, info, message, messages[:idx]):
                self._turn(sid, info, message, messages)
                ran = True
        if self._draining.is_set():
            with self._lock:
                has_rerun = sid in self._rerun_serve or sid in self._queued_by_intake
                self._rerun_serve.discard(sid)
                self._queued_by_intake.discard(sid)
            if has_rerun:
                self._restore_pending(sid, metadata, info)
        return ran and not self._draining.is_set()

    def _reconcile_orphaned_running(self, sid: str, messages: list[dict]) -> int:
        """Close previously-seen prompts left in ``state='running'`` after a prior poller exit.

        Since ``_serve`` runs one worker per conversation, no turn for ``sid`` is active when
        ``_serve_once`` begins. Any seen prompt still marked ``running`` without a final output
        would otherwise leave geminus clients stuck waiting indefinitely on reopen.
        """
        final_outputs: dict[str, tuple[bool, str]] = {}
        max_seq: dict[str, int] = {}
        last_native: dict[str, str] = {}
        for item in messages:
            ometa = (item.get("metadata") or {}).get(KIND)
            if not isinstance(ometa, dict) or ometa.get("role") != "output" or item.get("peer_id") != self.cfg.me:
                continue
            turn_id = str(ometa.get("turn") or "")
            seq_val = ometa.get("seq")
            stamp = ometa.get("ts")
            content = item.get("content")
            native = ometa.get("native") or ""
            final_flag = ometa.get("final") is True
            ok_flag = ometa.get("ok") is True
            if (not turn_id or type(seq_val) is not int or type(stamp) is not int
                    or not isinstance(content, str) or not isinstance(native, str)):
                continue
            label = output_label(sid, turn_id, seq_val, final_flag, ok_flag, native)
            if not verify(self.cfg.secret, content, label, stamp, ometa.get("sig")):
                continue
            if seq_val > max_seq.get(turn_id, 0):
                max_seq[turn_id] = seq_val
            if native:
                last_native[turn_id] = native
            if final_flag:
                final_outputs[turn_id] = (ok_flag, content)

        reconciled = 0
        for message in list(messages):
            meta = (message.get("metadata") or {}).get(KIND)
            if not isinstance(meta, dict) or meta.get("role") != "prompt":
                continue
            turn_id = str(message.get("id") or "")
            nonce = meta.get("nonce")
            if not turn_id or not isinstance(nonce, str):
                continue
            if meta.get("state") in (None, "queued") and hasattr(self.store, "get_meta"):
                if self.store.get_meta("geminus_steered:" + nonce):
                    self._state(sid, message, "steered", delivery="steered", raise_on_error=True)
                    reconciled += 1
                    continue
                failed_why = self.store.get_meta("geminus_steer_failed:" + nonce)
                if failed_why:
                    self._state(sid, message, "failed", failed_why, raise_on_error=True)
                    reconciled += 1
                    continue
            if meta.get("state") != "running" or not self.store.is_seen("geminus:" + nonce):
                continue
            if turn_id in final_outputs:
                ok_flag, content = final_outputs[turn_id]
                if ok_flag:
                    self._state(sid, message, "done", raise_on_error=True)
                else:
                    self._state(sid, message, "failed", (content or "turn failed").strip()[:STDERR_TAIL], raise_on_error=True)
                log.warning(
                    "geminus: reconciled orphaned running prompt %s of %s -> %s (final output present)",
                    turn_id, sid, "done" if ok_flag else "failed",
                )
            else:
                next_seq = max_seq.get(turn_id, 0) + 1
                native = last_native.get(turn_id, "")
                stamp = int(self._clock())
                recovery = f"The bridge on {self.cfg.me} restarted before this turn finished; send the prompt again to retry."
                out_meta: dict = {
                    "v": 1, "role": "output", "turn": turn_id, "seq": next_seq,
                    "final": True, "ok": False, "ts": stamp,
                    "sig": sign(self.cfg.secret, recovery, output_label(sid, turn_id, next_seq, True, False, native), stamp),
                }
                if native:
                    out_meta["native"] = native
                posted = self.api.post(sid, self.cfg.me, recovery, {KIND: out_meta})
                messages.append(posted)
                max_seq[turn_id] = next_seq
                final_outputs[turn_id] = (False, recovery)
                self._state(sid, message, "failed", "bridge restarted before turn finished", raise_on_error=True)
                log.warning(
                    "geminus: reconciled orphaned running prompt %s of %s -> failed with recovery output",
                    turn_id, sid,
                )
            reconciled += 1
        return reconciled

    def _target_turn_exists(self, sid: str, info: dict, author: str, target_nonce: str,
                            prior_messages: list[dict]) -> bool:
        """Report whether ``target_nonce`` names an earlier verified, non-refused prompt in ``sid``."""
        with self._lock:
            active = self._active_turns.get(sid)
        if active is not None and active.turn_nonce == target_nonce:
            return True
        for earlier in prior_messages:
            if earlier.get("peer_id") != author:
                continue
            emeta = (earlier.get("metadata") or {}).get(KIND)
            if not isinstance(emeta, dict) or emeta.get("role") != "prompt":
                continue
            if emeta.get("nonce") != target_nonce or emeta.get("state") == "refused":
                continue
            if self.store.is_seen("geminus:" + target_nonce):
                return True
            esent = emeta.get("ts")
            econtent = earlier.get("content")
            if type(esent) is not int or not isinstance(econtent, str):
                continue
            emodel, eeffort, emode = emeta.get("model", ""), emeta.get("effort", ""), emeta.get("mode", "")
            if (
                not valid_setting("model", emodel)
                or not valid_setting("effort", eeffort)
                or not valid_setting("mode", emode)
            ):
                continue
            esteer_raw = emeta.get("steer")
            if esteer_raw is not None and not isinstance(esteer_raw, str):
                continue
            esteer = esteer_raw or ""
            if esteer:
                if not valid_steer_target(esteer) or esteer == target_nonce:
                    continue
                elabel = steer_label(
                    sid, self.cfg.me, str(info.get("harness") or ""), author, target_nonce, esteer,
                    str(info.get("cwd") or ""), emodel, eeffort, emode,
                )
            else:
                elabel = prompt_label(
                    sid, self.cfg.me, str(info.get("harness") or ""), author, target_nonce,
                    str(info.get("cwd") or ""), emodel, eeffort, emode,
                )
            ok_earlier, _ = self._verify_human_prompt(author, econtent, elabel, esent, emeta)
            if ok_earlier:
                return True
        return False

    def _runnable(self, sid: str, info: dict, message: dict,
                  prior_messages: list[dict] | None = None) -> bool:
        meta = (message.get("metadata") or {}).get(KIND)
        if not isinstance(meta, dict) or meta.get("role") != "prompt":
            return False
        if meta.get("state") not in (None, "queued"):
            return False
        author, nonce, sent_at = message.get("peer_id"), meta.get("nonce"), meta.get("ts")
        content = message.get("content")
        if not isinstance(author, str) or not isinstance(nonce, str) or not nonce or type(sent_at) is not int \
                or not isinstance(content, str) or not message.get("id"):
            return False
        member = self.cfg.membership.get(author)
        if member is None or member.kind != "human" or member.status != "active" or info.get("human") != author:
            self._refuse(sid, message, "the author is not a human member of this conversation")
            return False
        if info.get("persona") != self.cfg.me:
            return False
        model, effort, mode = meta.get("model", ""), meta.get("effort", ""), meta.get("mode", "")
        if not valid_setting("model", model) or not valid_setting("effort", effort) or not valid_setting("mode", mode):
            self._refuse(sid, message, "the model, effort, or mode is not a usable name")
            return False
        steer_raw = meta.get("steer")
        if steer_raw is not None and steer_raw != "":
            if not valid_steer_target(steer_raw) or steer_raw == nonce:
                self._refuse(sid, message, "the steer target turn nonce is not valid")
                return False
            label = steer_label(
                sid, self.cfg.me, str(info.get("harness") or ""), author, nonce, steer_raw,
                str(info.get("cwd") or ""), model, effort, mode,
            )
        else:
            if steer_raw is not None and not isinstance(steer_raw, str):
                self._refuse(sid, message, "the steer target turn nonce is not valid")
                return False
            label = prompt_label(
                sid, self.cfg.me, str(info.get("harness") or ""), author, nonce,
                str(info.get("cwd") or ""), model, effort, mode,
            )
        ok_sig, sig_err = self._verify_human_prompt(author, content, label, sent_at, meta)
        if not ok_sig:
            self._refuse(sid, message, sig_err)
            return False
        now = self._clock()
        if sent_at < now - MAX_AGE or sent_at > now + CLOCK_SKEW:
            self._refuse(sid, message, "the prompt is too old, or dated in the future")
            return False
        if self.store.is_seen("geminus:" + nonce):
            return False  # already run or steered here; a copy, or its state was reset
        if steer_raw:
            if prior_messages is None:
                all_msgs = self.api.messages(sid)
                prior_messages = []
                for item in all_msgs:
                    if item.get("id") == message.get("id"):
                        break
                    prior_messages.append(item)
            if not self._target_turn_exists(sid, info, author, steer_raw, prior_messages):
                self._refuse(sid, message, "the target turn does not exist in this conversation")
                return False
        return True

    def _verify_human_prompt(self, author: str, content: str, label: str, sent_at: int, meta: dict) -> tuple[bool, str]:
        sig_alg = meta.get("sig_alg") or ""
        sig = meta.get("sig")
        if sig_alg == "ed25519":
            pubkeys = getattr(self.cfg, "human_pubkeys", None) or {}
            pubs = pubkeys.get(author)
            if not pubs:
                return False, "no Ed25519 public key configured for human author"
            candidates = (pubs,) if isinstance(pubs, (bytes, bytearray)) else tuple(pubs)
            if not any(verify_human_ed25519(pub, content, label, sent_at, sig) for pub in candidates):
                return False, "the Ed25519 signature does not verify"
            return True, ""
        if sig_alg in ("", "hmac-sha256"):
            if self.human_auth == "ed25519_only":
                return False, "this host requires an Ed25519 human signature"
            if not verify(self.cfg.secret, content, label, sent_at, sig):
                return False, "the signature does not verify"
            return True, ""
        from . import __version__ as _bridge_version
        supported = "ed25519" if self.human_auth == "ed25519_only" else "ed25519, hmac-sha256"
        return False, f"unsupported signature algorithm {sig_alg!r} (geminish {_bridge_version} supports {supported})"

    def _state(self, sid: str, message: dict, state: str, detail: str = "", *,
               delivery: str = "", raise_on_error: bool = False) -> bool:
        metadata = dict(message.get("metadata") or {})
        meta = dict(metadata.get(KIND) or {})
        meta["state"] = state
        if delivery:
            meta["delivery"] = delivery
        if detail:
            meta["detail"] = detail
        else:
            meta.pop("detail", None)
        metadata[KIND] = meta
        try:
            self.api.set_message_metadata(sid, str(message["id"]), metadata)
            message["metadata"] = metadata
            return True
        except MailboxError as exc:
            log.warning("geminus: state %s of prompt %s not recorded: %s", state, message.get("id"), exc)
            if raise_on_error:
                raise
            return False

    def _refuse(self, sid: str, message: dict, why: str) -> None:
        log.warning("geminus: prompt %s in %s refused: %s", message.get("id"), sid, why)
        self._state(sid, message, "refused", why)

    def _native(self, sid: str, messages: list[dict]) -> str | None:
        """The agent program's own session id, from the newest output of this conversation that
        this computer signed. An unsigned one is ignored: anyone holding the Honcho token could
        otherwise point the next prompt at a different session of the program."""
        for message in reversed(messages):
            meta = (message.get("metadata") or {}).get(KIND)
            if not isinstance(meta, dict) or meta.get("role") != "output" or message.get("peer_id") != self.cfg.me:
                continue
            native, content, stamp = meta.get("native"), message.get("content"), meta.get("ts")
            if not isinstance(native, str) or not native or not isinstance(content, str) or type(stamp) is not int:
                continue
            label = output_label(sid, str(meta.get("turn")), meta.get("seq") if type(meta.get("seq")) is int else 0,
                                 meta.get("final") is True, meta.get("ok") is True, native)
            if verify(self.cfg.secret, content, label, stamp, meta.get("sig")):
                return native
        return None

    def _turn(self, sid: str, info: dict, message: dict, messages: list[dict]) -> None:
        turn, nonce = str(message["id"]), message["metadata"][KIND]["nonce"]
        # Remembered before the program starts: a prompt is run at most once, even if this
        # computer goes down in the middle of it.
        self.store.mark_seen("geminus:" + nonce)
        harness = next((h for h in self._harnesses if h.id == info.get("harness")), None)
        binary = self._find(harness.binary, self.cfg) if harness else ""
        seq = 0
        buffer: list[str] = []
        flushed_at = time.monotonic()
        native_box: list[str] = []

        def post(text: str, *, final: bool, ok: bool = True) -> None:
            nonlocal seq
            seq += 1
            stamp = int(self._clock())
            native = native_box[0] if native_box else ""
            meta = {"v": 1, "role": "output", "turn": turn, "seq": seq, "final": final, "ok": ok, "ts": stamp,
                    "sig": sign(self.cfg.secret, text, output_label(sid, turn, seq, final, ok, native), stamp)}
            if native:
                meta["native"] = native
            posted = self.api.post(sid, self.cfg.me, text, {KIND: meta})
            messages.append(posted)

        def flush(*, force: bool = False) -> None:
            nonlocal flushed_at
            text = "".join(buffer)
            if not text or (not force and len(text) < PIECE_CHARS and time.monotonic() - flushed_at < FLUSH_SECONDS):
                return
            buffer.clear()
            for piece in _pieces(text):
                post(piece, final=False)
            flushed_at = time.monotonic()

        e2ee_url = str(getattr(getattr(self.api, "_mailbox", None), "_e2ee_url", "") or "").strip()
        publisher: StreamPublisher | None = None
        emitted_any = False

        def emit(text: str) -> None:
            nonlocal emitted_any
            if text:
                emitted_any = True
            buffer.append(text)
            if publisher is not None and not publisher.disabled:
                publisher.emit_delta(text)
                return
            flush()

        def on_event(piece: StreamPiece) -> None:
            nonlocal emitted_any
            if publisher is None or publisher.disabled:
                return
            emitted_any = True
            if piece.kind == "tool_use":
                publisher.emit_tool_use(piece.tool, piece.detail)
            elif piece.kind == "tool_result":
                publisher.emit_tool_result(piece.tool, piece.detail, ok=piece.ok)

        msg_meta = message["metadata"][KIND]
        is_promoted_steer = bool(msg_meta.get("steer"))
        promoted_delivery = "queued" if is_promoted_steer else ""
        promoted_detail = (
            str(msg_meta.get("detail") or "turn already ended")
            if is_promoted_steer
            else ""
        )

        if harness is None or not binary:
            name = harness.name if harness else str(info.get("harness"))
            post(f"{name} is not installed on {self.cfg.me}.", final=True, ok=False)
            self._state(sid, message, "failed", f"{name} is not installed on {self.cfg.me}", delivery=promoted_delivery)
            return
        asked_cwd = str(info.get("cwd") or "")
        cwd = self.directory(asked_cwd)
        if not os.path.isdir(cwd):
            named = cwd if cwd == asked_cwd else f"{asked_cwd} ({cwd})"
            post(f"The working directory {named} does not exist on {self.cfg.me}.", final=True, ok=False)
            self._state(sid, message, "failed", "the working directory does not exist", delivery=promoted_delivery)
            return

        # The owner's model, effort, and mode for this prompt; _runnable checked their form and signature.
        asked = {name: msg_meta.get(name, "") for name in ("model", "effort", "mode")}
        for name, value in asked.items():
            if value and name not in harness.options:
                # Running it anyway would be a different run from the one the owner asked for.
                why = f"{harness.name} has no {name} setting that geminus can pass"
                post(f"{why}. Clear it with /{name} default and send the prompt again.", final=True, ok=False)
                self._state(sid, message, "failed", why, delivery=promoted_delivery)
                return

        # What the conversation's earlier prompts carried, for a program that is told its settings
        # inside the session. Steered messages merged into an active turn without running preludes.
        earlier = []
        for other in messages:
            if other.get("id") == message["id"]:
                break
            meta = (other.get("metadata") or {}).get(KIND)
            if (isinstance(meta, dict) and meta.get("role") == "prompt"
                    and meta.get("state") not in ("steered", "refused")
                    and not (meta.get("steer") and meta.get("state") == "failed" and meta.get("delivery") != "queued")
                    and other.get("peer_id") == message.get("peer_id")):
                earlier.append(meta)
        ever = {name: any(isinstance(m.get(name), str) and m.get(name) for m in earlier) for name in asked}
        last = earlier[-1] if earlier else {}
        if harness.id == "hermes" and asked.get("model") and not self._hermes_providers:
            self._refresh_hermes_models(binary)
        try:
            preludes = harness.preludes(asked, ever, hermes_providers=self._hermes_providers)
        except CannotGoBack as exc:
            why = (f"{harness.name} cannot go back to its own {exc} inside a conversation that has had one set; "
                   f"set a {exc} again or start a new conversation")
            post(why + ".", final=True, ok=False)
            self._state(sid, message, "failed", why, delivery=promoted_delivery)
            return

        can_steer = self._can_steer(harness, binary)
        active = _ActiveTurn(
            sid=sid,
            turn_id=turn,
            turn_nonce=nonce,
            info=dict(info),
            program=replace(harness, steer=can_steer),
            can_steer=can_steer,
        )
        if not can_steer:
            active.ready.set()
        with self._lock:
            self._active_turns[sid] = active

        self._state(sid, message, "running", promoted_detail, delivery=promoted_delivery)
        self._mark_session_running(sid)
        if e2ee_url:
            publisher = StreamPublisher(e2ee_url, self.cfg.secret, sid, turn, clock=self._clock)
        log.info("geminus: running prompt %s of %s on %s", turn, sid, harness.id)
        mode_extra = tuple(harness.mode_args(asked["mode"]))
        extra = tuple(str(a) for a in self.extra_args.get(harness.id) or ()) + mode_extra
        tune = tuple(harness.tuning(asked["model"], asked["effort"]))
        native = self._native(sid, messages)

        use_stream_json = (self._run is run_prompt) and probe_stream_json(harness.id, binary, env=_launch_env())
        run_takes_steer = _accepts_kwarg(self._run, "register_steer")

        def run(known, text=message["content"], sink=emit, *, allow_stream: bool = True, allow_steer: bool = False):
            if self._run is run_prompt and harness.id == "claude" and allow_stream:
                from .honcho_ask import wait_honcho_answer
                from .resident import Resident

                human = str(info.get("human") or message.get("peer_id") or "")
                res_obj = self._residents.get(sid)
                if res_obj is not None and not res_obj.matches_config(
                    cwd=cwd, mode=asked["mode"], model=asked["model"], effort=asked["effort"],
                ):
                    known = res_obj.native or known
                    res_obj.stop()
                    self._residents.pop(sid, None)
                    res_obj = None
                ask_cb = lambda payload: wait_honcho_answer(self, sid, turn, human, payload)
                tool_cb = lambda line: on_event(StreamPiece("tool_use", text=line, tool="tool", detail=line))
                if res_obj is None:
                    res_obj = Resident(
                        binary=binary, session=sid, cwd=cwd, ask=ask_cb, emit=sink, tool_line=tool_cb,
                        mode=asked["mode"], model=asked["model"], effort=asked["effort"],
                        native=known or "", extra_args=tuple(str(a) for a in self.extra_args.get(harness.id) or ()),
                        env=shell_env(), ask_deadline_seconds=self.ask_deadline_seconds, clock=self._clock,
                    )
                    res_obj.start()
                    self._residents[sid] = res_obj
                else:
                    res_obj.ask = ask_cb
                    res_obj.emit = sink
                    res_obj.tool_line = tool_cb
                ans = res_obj.turn(text, timeout=self.timeout)
                if not res_obj.alive():
                    self._residents.pop(sid, None)
                return Result(ans.ok, ans.native, ans.detail)
            if self._run is run_prompt:
                return self._run(
                    replace(harness, steer=can_steer), binary, sid, known, text, cwd=cwd, emit=sink, extra_args=extra,
                    timeout=self.timeout, tune=tune,
                    on_event=on_event if allow_stream else None,
                    stream_json=bool(use_stream_json and allow_stream),
                    register_steer=active.set_deliver if (allow_steer and can_steer) else None,
                    hermes_steer=self._hermes_steer if (allow_steer and can_steer and harness.id == "hermes") else None,
                )
            if allow_steer and can_steer and run_takes_steer:
                return self._run(
                    replace(harness, steer=can_steer), binary, sid, known, text, cwd=cwd, emit=sink,
                    extra_args=extra, timeout=self.timeout, tune=tune, register_steer=active.set_deliver,
                )
            return self._run(harness, binary, sid, known, text, cwd=cwd, emit=sink, extra_args=extra,
                             timeout=self.timeout, tune=tune)

        def run_with_lock_retry(known, text=message["content"], sink=emit, *,
                                allow_stream: bool = True, allow_steer: bool = False):
            attempt = 0
            while True:
                res = run(known, text, sink, allow_stream=allow_stream, allow_steer=allow_steer)
                if (
                    res.ok
                    or harness.id != "hermes"
                    or seq != 0
                    or buffer
                    or emitted_any
                    or not _is_session_lock_error(res.detail)
                    or attempt >= len(self._session_lock_retry_delays)
                ):
                    return res
                delay = self._session_lock_retry_delays[attempt]
                attempt += 1
                log.warning(
                    "geminus: prompt %s of %s hit session lock (%s); retrying in %.1fs (%d/%d)",
                    turn, sid, res.detail, delay, attempt, len(self._session_lock_retry_delays),
                )
                self._sleep(delay)

        result = None
        try:
            for name, line in preludes:
                # What the program says to a setting is shown when the owner has just changed it.
                changed = asked[name] != (last.get(name) or "")
                took = run_with_lock_retry(
                    native, line, emit if changed else (lambda _text: None),
                    allow_stream=False, allow_steer=False,
                )
                if not took.ok:
                    result = Result(False, took.native, f"{harness.name} did not take the {name} setting: {took.detail}")
                    break
                native = took.native or native
            if result is None:
                result = run_with_lock_retry(native, allow_steer=True)
                if not result.ok and native is None and seq == 0 and not buffer and "already in use" in result.detail:
                    # An earlier turn created the program's session but its output never reached Honcho.
                    result = run_with_lock_retry(harness.native_id(sid, None), allow_steer=True)
        except Exception as exc:
            log.exception("geminus: unexpected error running prompt %s of %s", turn, sid)
            result = Result(False, native or "", f"{harness.name} runner failed: {exc.__class__.__name__}: {exc}")
        finally:
            active.close()
            intake_thread: threading.Thread | None = None
            with self._lock:
                if self._active_turns.get(sid) is active:
                    self._active_turns.pop(sid, None)
                intake_thread = self._intake_workers.get(sid)
            if intake_thread is not None and intake_thread is not threading.current_thread():
                intake_thread.join(timeout=10.0)
        if publisher is not None:
            publisher.close(ok=bool(result and result.ok))
        if result.native:
            native_box.append(result.native)
        rest = "".join(buffer)
        buffer.clear()
        pieces = _pieces(rest) if rest else [""]
        if result.ok:
            for piece in pieces[:-1]:
                post(piece, final=False)
            post(pieces[-1], final=True)
            if self._state(sid, message, "done", delivery=promoted_delivery):
                self._clear_session_running(sid)
        else:
            for piece in pieces:
                if piece:
                    post(piece, final=False)
            post(result.detail, final=True, ok=False)
            if self._state(sid, message, "failed", result.detail, delivery=promoted_delivery):
                self._clear_session_running(sid)
        log.info("geminus: prompt %s of %s: %s", turn, sid, "done" if result.ok else result.detail)
