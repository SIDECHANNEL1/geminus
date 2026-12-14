"""Mid-turn steering for Hermes Agent sessions via the local Hermes gateway RPC.

Why gateway ``session.steer`` instead of a PTY around ``hermes chat -q``:
``hermes chat -q <text>`` on a real TTY boots Hermes's full interactive TUI
(spinners, prompt redraws, ANSI cursor control, and no automatic exit at turn
end), which would require TUI scraping and POSIX-only ``pty`` handling.
Instead, ``bridge.py`` runs ``hermes chat --format stream-json --continue <sid>``
(omitting ``-Q``) to stream clean structured JSONL events for the active turn,
and delivers mid-turn steers to the owning gateway via ``session.steer``.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

from .stream_decode import probe_stream_json

_STEER_MARK = "__GEMINISH_STEER__"
_STEER_PROBE_LOCK = threading.Lock()
_STEER_PROBE_CACHE: dict[tuple[str, str], bool] = {}


@dataclass(frozen=True)
class SteerOutcome:
    """Three-state outcome of a Hermes ``session.steer`` attempt.

    ``safe_to_promote`` is True only when the steer was provably NOT delivered
    (for example pre-send setup failure, target session not running, or gateway
    rejection explicitly carrying ``delivered: false``). When False on a failed
    attempt (ambiguous post-send timeout or rejection without ``delivered: false``),
    the bridge must not promote the steer to a second turn.
    """

    ok: bool
    error: str = ""
    safe_to_promote: bool = False
    retryable_session: bool = False


_HERMES_STEER_SCRIPT = r'''
import ast
import asyncio
import importlib
import inspect
import json
import os
from pathlib import Path
import socket
import sys
import threading

MARK = "__GEMINISH_STEER__"
_OK_STATUSES = ("", "ok", "accepted", "steered", "delivered", "success")
_NOT_ACTIVE_MARKERS = (
    "not running",
    "not found",
    "no active",
    "unknown session",
    "no such session",
    "already finished",
    "session closed",
)

def emit(ok, error="", safe_to_promote=False, retryable_session=False):
    payload = {
        "ok": bool(ok),
        "error": str(error or ""),
        "safe_to_promote": bool(safe_to_promote),
        "retryable_session": bool(retryable_session),
    }
    sys.stdout.write(MARK + json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()

def maybe_await(val):
    if inspect.iscoroutine(val):
        return asyncio.run(val)
    return val

def bounded_close(client):
    if client is None:
        return
    close_fn = getattr(client, "close", None)
    if not callable(close_fn):
        return
    def _runner():
        try:
            val = close_fn()
            if inspect.iscoroutine(val):
                asyncio.run(asyncio.wait_for(val, timeout=1.0))
        except Exception:
            pass
    t = threading.Thread(target=_runner, daemon=True)
    t.start()
    t.join(timeout=1.0)

def load_cfg():
    try:
        from hermes_cli.config import load_config
        return load_config()
    except Exception:
        return {}

def discover_gateway_files():
    import hermes_cli
    pkg_dir = Path(hermes_cli.__file__).resolve().parent
    files = list(pkg_dir.glob("gateway*.py"))
    def rank(p):
        n = p.stem.lower()
        if "client" in n:
            return (0, n)
        if "rpc" in n:
            return (1, n)
        if n == "gateway":
            return (2, n)
        return (3, n)
    return sorted(files, key=rank)

def infer_rpc_params(files, sid, text):
    sources = "\n".join(p.read_text("utf-8", "replace") for p in files)
    literals = set()
    for p in files:
        try:
            tree = ast.parse(p.read_text("utf-8", "replace"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                literals.add(node.value)
    sid_key = "session_id" if ("session_id" in literals or "session_id" in sources) else "session"
    for candidate in ("text", "content", "message", "prompt", "query"):
        if candidate in literals:
            txt_key = candidate
            break
    else:
        txt_key = "text"
    return {sid_key: sid, txt_key: text}

def bind_kwargs(fn, mapping, positional=()):
    sig = inspect.signature(fn)
    pos_args = []
    kw_args = {}
    pos_iter = iter(positional)
    for name, param in sig.parameters.items():
        if name == "self":
            continue
        low = name.lower()
        if param.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
            continue
        matched = False
        for keys, val in mapping:
            if low in keys:
                if param.kind == inspect.Parameter.POSITIONAL_ONLY:
                    pos_args.append(val)
                else:
                    kw_args[name] = val
                matched = True
                break
        if not matched and param.default is inspect.Parameter.empty:
            try:
                nxt = next(pos_iter)
            except StopIteration:
                raise TypeError(f"cannot bind required parameter {name}")
            if param.kind == inspect.Parameter.POSITIONAL_ONLY:
                pos_args.append(nxt)
            else:
                kw_args[name] = nxt
    return pos_args, kw_args

def prepare_call(fn, sid, text, cfg, home, timeout):
    mapping = [
        (("session_id", "session", "sid"), sid),
        (("text", "content", "message", "prompt", "query", "input", "steer"), text),
        (("config", "cfg"), cfg),
        (("hermes_home", "home", "home_dir"), home),
        (("timeout", "timeout_seconds"), timeout),
        (("source",), "tool"),
    ]
    return bind_kwargs(fn, mapping, positional=(sid, text))

def _is_not_active_msg(msg):
    low = str(msg or "").lower()
    return any(m in low for m in _NOT_ACTIVE_MARKERS)

def _check_dict_failure(d, outer=None):
    delivered_val = d.get("delivered")
    if delivered_val is None and isinstance(outer, dict):
        delivered_val = outer.get("delivered")
    status_raw = d.get("status")
    status = str(status_raw).strip().lower() if isinstance(status_raw, str) else ""
    has_rejected_status = (status_raw is not None and (not isinstance(status_raw, str) or status not in _OK_STATUSES))
    is_false_ok = (d.get("ok") is False) or (d.get("accepted") is False)
    err_obj = d.get("error")
    if not (has_rejected_status or is_false_ok or err_obj):
        return None
    if isinstance(err_obj, dict):
        if delivered_val is None:
            delivered_val = err_obj.get("delivered")
        reason = str(err_obj.get("message") or err_obj.get("reason") or err_obj.get("code") or err_obj)
    else:
        reason = str(
            err_obj
            or d.get("reason")
            or d.get("detail")
            or d.get("message")
            or (f"gateway status {status_raw}" if has_rejected_status else "steer rejected")
        )
    if delivered_val is True:
        return False, reason, False, False
    if delivered_val is False:
        return False, reason, True, _is_not_active_msg(reason)
    if has_rejected_status:
        return False, reason, False, False
    not_active = _is_not_active_msg(reason)
    return False, reason, not_active, not_active

def interpret_response(res):
    if res is False:
        return False, "gateway returned false", False, False
    if isinstance(res, dict):
        top = _check_dict_failure(res)
        if top is not None:
            return top
        if "result" in res:
            inner = res.get("result")
            if inner is False:
                return False, "gateway returned false", False, False
            if isinstance(inner, dict):
                nested = _check_dict_failure(inner, outer=res)
                if nested is not None:
                    return nested
    return True, "", False, False

def is_steer_sender_fn(fn):
    name = getattr(fn, "__name__", "").lower()
    if name in ("steer", "session_steer", "steer_session", "gateway_steer"):
        return True
    try:
        src = inspect.getsource(fn)
    except OSError:
        return False
    if "session.steer" not in src:
        return False
    return src.count('"session.') + src.count("'session.") <= 2

def instantiate_client(cls, mod, cfg, home, timeout):
    for factory_name in ("get_gateway_client", "connect_gateway", "create_client", "default_client"):
        factory = getattr(mod, factory_name, None)
        if callable(factory):
            try:
                pos, kw = bind_kwargs(factory, [
                    (("config", "cfg"), cfg),
                    (("hermes_home", "home", "home_dir"), home),
                    (("timeout",), timeout),
                ])
                inst = maybe_await(factory(*pos, **kw))
                if inst is not None:
                    return inst
            except Exception:
                pass
    from_cfg = getattr(cls, "from_config", None)
    if callable(from_cfg):
        try:
            pos, kw = bind_kwargs(from_cfg, [
                (("config", "cfg"), cfg),
                (("hermes_home", "home", "home_dir"), home),
                (("timeout",), timeout),
            ])
            return maybe_await(from_cfg(*pos, **kw))
        except Exception:
            pass
    pos, kw = bind_kwargs(cls.__init__, [
        (("config", "cfg"), cfg),
        (("hermes_home", "home", "home_dir"), home),
        (("timeout", "timeout_seconds"), timeout),
    ])
    return cls(*pos, **kw)

def try_socket_fallback(home, rpc_params, timeout):
    candidates = [
        home / "gateway.sock",
        home / "run" / "gateway.sock",
        home / "state" / "gateway.sock",
    ]
    sock_path = next((p for p in candidates if p.exists()), None)
    if sock_path is None or not hasattr(socket, "AF_UNIX"):
        return None
    req = {"jsonrpc": "2.0", "id": "geminish-steer", "method": "session.steer", "params": rpc_params}
    sent = False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(str(sock_path))
            payload_bytes = (json.dumps(req, ensure_ascii=False) + "\n").encode("utf-8")
            sent = True
            s.sendall(payload_bytes)
            buf = bytearray()
            while not buf.endswith(b"\n"):
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf.extend(chunk)
    except Exception as exc:
        return False, f"socket fallback: {exc}", (not sent), False
    if not buf:
        return False, "empty response from gateway socket", False, False
    try:
        decoded = json.loads(buf.decode("utf-8", "replace"))
    except ValueError as exc:
        return False, f"invalid JSON from gateway socket: {exc}", False, False
    return interpret_response(decoded)

def main():
    req = json.loads(sys.stdin.read())
    sid = str(req["session_id"])
    text = str(req["text"])
    home = Path(req["hermes_home"])
    timeout = float(req.get("timeout") or 10.0)

    files = discover_gateway_files()
    if not files:
        emit(False, "no hermes_cli gateway module found", safe_to_promote=True)
        return
    cfg = load_cfg()
    rpc_params = infer_rpc_params(files, sid, text)
    last_err = "no session.steer client callable found"

    for path in files:
        mod_name = f"hermes_cli.{path.stem}"
        try:
            mod = importlib.import_module(mod_name)
        except Exception as exc:
            last_err = f"{mod_name}: {exc}"
            continue

        # 1. Module-level dedicated steer helper.
        for _, obj in inspect.getmembers(mod, inspect.isfunction):
            if obj.__module__ != mod_name:
                continue
            if is_steer_sender_fn(obj):
                try:
                    pos, kw = prepare_call(obj, sid, text, cfg, home, timeout)
                except Exception as exc:
                    last_err = f"{mod_name}.{obj.__name__}: {exc}"
                    continue
                try:
                    res = maybe_await(obj(*pos, **kw))
                except Exception as exc:
                    emit(False, f"{mod_name}.{obj.__name__}: {exc}", safe_to_promote=False)
                    return
                ok, err, safe, retry_sid = interpret_response(res)
                emit(ok, err, safe_to_promote=safe, retryable_session=retry_sid)
                return

        # 2. Module-level generic RPC sender.
        for fn_name in ("rpc_call", "gateway_call", "call_gateway", "send_rpc", "request"):
            fn = getattr(mod, fn_name, None)
            if callable(fn) and inspect.isfunction(fn):
                try:
                    res = maybe_await(fn("session.steer", rpc_params))
                except Exception as exc:
                    emit(False, f"{mod_name}.{fn_name}: {exc}", safe_to_promote=False)
                    return
                ok, err, safe, retry_sid = interpret_response(res)
                emit(ok, err, safe_to_promote=safe, retryable_session=retry_sid)
                return

        # 3. Gateway client class with dedicated steer method or generic RPC method.
        for cls_name, cls in inspect.getmembers(mod, inspect.isclass):
            if cls.__module__ != mod_name:
                continue
            steer_m = next(
                (getattr(cls, m) for m in ("steer", "session_steer", "steer_session") if callable(getattr(cls, m, None))),
                None,
            )
            rpc_m_name = next(
                (m for m in ("request", "call", "rpc", "send_request", "invoke") if callable(getattr(cls, m, None))),
                None,
            )
            if steer_m is None and rpc_m_name is None:
                continue
            if steer_m is None and "client" not in cls_name.lower() and "gateway" not in cls_name.lower():
                continue
            client = None
            dispatched = False
            try:
                client = instantiate_client(cls, mod, cfg, home, timeout)
                conn = getattr(client, "connect", None)
                if callable(conn):
                    sig = inspect.signature(conn)
                    if all(p.default is not inspect.Parameter.empty for name, p in sig.parameters.items() if name != "self"):
                        maybe_await(conn())
                if steer_m is not None:
                    bound = getattr(client, steer_m.__name__)
                    pos, kw = prepare_call(bound, sid, text, cfg, home, timeout)
                    dispatched = True
                    res = maybe_await(bound(*pos, **kw))
                else:
                    bound_rpc = getattr(client, rpc_m_name)
                    dispatched = True
                    res = maybe_await(bound_rpc("session.steer", rpc_params))
                ok, err, safe, retry_sid = interpret_response(res)
                emit(ok, err, safe_to_promote=safe, retryable_session=retry_sid)
                return
            except Exception as exc:
                if dispatched:
                    emit(False, f"{cls_name}: {exc}", safe_to_promote=False)
                    return
                last_err = f"{cls_name}: {exc}"
            finally:
                bounded_close(client)

    sock_res = try_socket_fallback(home, rpc_params, timeout)
    if sock_res is not None:
        emit(sock_res[0], sock_res[1], safe_to_promote=sock_res[2], retryable_session=sock_res[3])
        return

    emit(False, last_err, safe_to_promote=True)

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        emit(False, f"{exc.__class__.__name__}: {exc}", safe_to_promote=False)
    finally:
        try:
            sys.stdout.flush()
        except Exception:
            pass
        os._exit(0)
'''


def _resolve_hermes_home(environ: dict | None = None) -> Path:
    env = environ if environ is not None else os.environ
    raw = env.get("HERMES_HOME")
    if raw:
        return Path(os.path.expanduser(raw))
    return Path.home() / ".hermes"


def hermes_runtime_candidates(binary: str, hermes_home: Path) -> list[tuple[Path, Path]]:
    """Return candidate ``(python_exe, repo_root)`` pairs for Hermes's Python package."""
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
        chosen: Path | None = None
        for rel in (Path("venv/bin/python"), Path("venv/bin/python3"), Path("venv/Scripts/python.exe")):
            py = root / rel
            if py.is_file():
                chosen = py
                break
        if chosen is None and sys.executable and Path(sys.executable).is_file():
            chosen = Path(sys.executable)
        if chosen is not None:
            pairs.append((chosen, root))
    return pairs


def _has_gateway_steer_rpc(repo_root: Path) -> bool:
    cli_dir = repo_root / "hermes_cli"
    if not cli_dir.is_dir():
        return False
    for path in cli_dir.glob("gateway*.py"):
        try:
            if "session.steer" in path.read_text(encoding="utf-8", errors="replace"):
                return True
        except OSError:
            continue
    return False


def clear_hermes_steer_cache() -> None:
    """Clear cached Hermes steer capability probe results (for tests)."""
    with _STEER_PROBE_LOCK:
        _STEER_PROBE_CACHE.clear()


def probe_hermes_steer(
    binary: str,
    environ: dict | None = None,
    *,
    hermes_home: Path | None = None,
) -> bool:
    """Report whether the installed Hermes supports ``stream-json`` plus gateway ``session.steer``."""
    if not binary:
        return False
    env = dict(os.environ if environ is None else environ)
    home = hermes_home if hermes_home is not None else _resolve_hermes_home(env)
    key = (binary, str(home))
    with _STEER_PROBE_LOCK:
        cached = _STEER_PROBE_CACHE.get(key)
    if cached is not None:
        return cached

    supported = False
    if probe_stream_json("hermes", binary, env=env):
        for _py, root in hermes_runtime_candidates(binary, home):
            if _has_gateway_steer_rpc(root):
                supported = True
                break

    with _STEER_PROBE_LOCK:
        _STEER_PROBE_CACHE[key] = supported
    return supported


def _extract_steer_mark(raw_stdout: object) -> dict | None:
    if raw_stdout is None:
        return None
    if isinstance(raw_stdout, (bytes, bytearray)):
        text = raw_stdout.decode("utf-8", "replace")
    else:
        text = str(raw_stdout)
    parsed = None
    for line in text.splitlines():
        if line.startswith(_STEER_MARK):
            try:
                obj = json.loads(line[len(_STEER_MARK):])
                if isinstance(obj, dict):
                    parsed = obj
            except ValueError:
                pass
    return parsed


def deliver_hermes_steer(
    binary: str,
    session_id: str,
    text: str,
    *,
    environ: dict | None = None,
    hermes_home: Path | None = None,
    timeout: float = 10.0,
) -> SteerOutcome:
    """Deliver ``text`` into a running Hermes gateway session with 3-state outcome semantics."""
    if not session_id:
        return SteerOutcome(False, "missing Hermes session id", safe_to_promote=True)
    env = dict(os.environ if environ is None else environ)
    home = hermes_home if hermes_home is not None else _resolve_hermes_home(env)
    env.setdefault("HERMES_HOME", str(home))
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    candidates = [pair for pair in hermes_runtime_candidates(binary, home) if _has_gateway_steer_rpc(pair[1])]
    if not candidates:
        return SteerOutcome(False, "Hermes Python runtime not found", safe_to_promote=True)

    budget = max(float(timeout), 0.2)
    deadline = time.monotonic() + budget
    kwargs: dict = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    last_outcome = SteerOutcome(False, "session.steer invocation failed", safe_to_promote=True)
    for py, root in candidates:
        rem = deadline - time.monotonic()
        if rem <= 0.05:
            return SteerOutcome(False, "gateway session.steer timed out", safe_to_promote=True)
        payload = json.dumps(
            {
                "session_id": session_id,
                "text": text,
                "hermes_home": str(home),
                "timeout": rem,
            },
            ensure_ascii=False,
        )
        run_env = dict(env)
        existing_pp = run_env.get("PYTHONPATH", "")
        run_env["PYTHONPATH"] = str(root) + (os.pathsep + existing_pp if existing_pp else "")
        try:
            proc = subprocess.run(
                [str(py), "-c", _HERMES_STEER_SCRIPT],
                input=payload,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=run_env,
                timeout=max(rem + 0.5, 0.5),
                text=True,
                encoding="utf-8",
                errors="replace",
                **kwargs,
            )
        except subprocess.TimeoutExpired as exc:
            parsed_timeout = _extract_steer_mark(getattr(exc, "stdout", None))
            if parsed_timeout is not None:
                return SteerOutcome(
                    bool(parsed_timeout.get("ok") is True),
                    str(parsed_timeout.get("error") or ""),
                    safe_to_promote=bool(parsed_timeout.get("safe_to_promote") is True),
                    retryable_session=bool(parsed_timeout.get("retryable_session") is True),
                )
            return SteerOutcome(
                False,
                "steer outcome unknown after gateway timeout; not queued to avoid duplicate run",
                safe_to_promote=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            last_outcome = SteerOutcome(
                False, f"could not invoke Hermes runtime ({exc.__class__.__name__})", safe_to_promote=True,
            )
            continue

        parsed = _extract_steer_mark(proc.stdout)
        if parsed is not None:
            outcome = SteerOutcome(
                bool(parsed.get("ok") is True),
                str(parsed.get("error") or ("gateway rejected session.steer" if not parsed.get("ok") else "")),
                safe_to_promote=bool(parsed.get("safe_to_promote") is True),
                retryable_session=bool(parsed.get("retryable_session") is True),
            )
            if (
                outcome.ok
                or not outcome.safe_to_promote
                or outcome.error not in ("no hermes_cli gateway module found", "no session.steer client callable found")
            ):
                return outcome
            last_outcome = outcome
            continue

        stderr_tail = (proc.stderr or "").strip()[-240:]
        return SteerOutcome(
            False,
            stderr_tail or f"Hermes steer helper exited with status {proc.returncode}",
            safe_to_promote=False,
        )

    return last_outcome


def steer_hermes_session(
    binary: str,
    session_id: str,
    text: str,
    *,
    environ: dict | None = None,
    hermes_home: Path | None = None,
    timeout: float = 10.0,
) -> tuple[bool, str]:
    """Deliver ``text`` into a running Hermes gateway session via ``session.steer``."""
    outcome = deliver_hermes_steer(
        binary,
        session_id,
        text,
        environ=environ,
        hermes_home=hermes_home,
        timeout=timeout,
    )
    return outcome.ok, outcome.error
