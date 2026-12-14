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

import json
import os
from pathlib import Path
import subprocess
import sys
import threading

from .stream_decode import probe_stream_json

_STEER_MARK = "__GEMINISH_STEER__"
_STEER_PROBE_LOCK = threading.Lock()
_STEER_PROBE_CACHE: dict[tuple[str, str], bool] = {}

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

MARK = "__GEMINISH_STEER__"

def emit(ok, error=""):
    print(MARK + json.dumps({"ok": bool(ok), "error": str(error or "")}, ensure_ascii=False))

def maybe_await(val):
    if inspect.iscoroutine(val):
        return asyncio.run(val)
    return val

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

def call_with_mapping(fn, sid, text, cfg, home, timeout):
    mapping = [
        (("session_id", "session", "sid"), sid),
        (("text", "content", "message", "prompt", "query", "input", "steer"), text),
        (("config", "cfg"), cfg),
        (("hermes_home", "home", "home_dir"), home),
        (("timeout", "timeout_seconds"), timeout),
        (("source",), "tool"),
    ]
    pos, kw = bind_kwargs(fn, mapping, positional=(sid, text))
    return maybe_await(fn(*pos, **kw))

def interpret_response(res):
    if res is False:
        return False, "gateway returned false"
    if isinstance(res, dict):
        if res.get("ok") is False:
            return False, str(res.get("error") or res.get("detail") or res.get("message") or "steer rejected")
        if res.get("error"):
            err = res["error"]
            if isinstance(err, dict):
                return False, str(err.get("message") or err.get("code") or err)
            return False, str(err)
        inner = res.get("result")
        if isinstance(inner, dict) and (inner.get("ok") is False or inner.get("error")):
            return False, str(inner.get("error") or inner.get("detail") or "steer rejected")
    return True, ""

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
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(str(sock_path))
        s.sendall((json.dumps(req, ensure_ascii=False) + "\n").encode("utf-8"))
        buf = bytearray()
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf.extend(chunk)
    if not buf:
        return False, "empty response from gateway socket"
    return interpret_response(json.loads(buf.decode("utf-8", "replace")))

def main():
    req = json.loads(sys.stdin.read())
    sid = str(req["session_id"])
    text = str(req["text"])
    home = Path(req["hermes_home"])
    timeout = float(req.get("timeout") or 10.0)

    files = discover_gateway_files()
    if not files:
        emit(False, "no hermes_cli gateway module found")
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
                    res = call_with_mapping(obj, sid, text, cfg, home, timeout)
                    ok, err = interpret_response(res)
                    emit(ok, err)
                    return
                except Exception as exc:
                    last_err = f"{mod_name}.{obj.__name__}: {exc}"

        # 2. Module-level generic RPC sender.
        for fn_name in ("rpc_call", "gateway_call", "call_gateway", "send_rpc", "request"):
            fn = getattr(mod, fn_name, None)
            if callable(fn) and inspect.isfunction(fn):
                try:
                    res = maybe_await(fn("session.steer", rpc_params))
                    ok, err = interpret_response(res)
                    emit(ok, err)
                    return
                except Exception as exc:
                    last_err = f"{mod_name}.{fn_name}: {exc}"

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
            try:
                client = instantiate_client(cls, mod, cfg, home, timeout)
                conn = getattr(client, "connect", None)
                if callable(conn):
                    sig = inspect.signature(conn)
                    if all(p.default is not inspect.Parameter.empty for name, p in sig.parameters.items() if name != "self"):
                        maybe_await(conn())
                if steer_m is not None:
                    bound = getattr(client, steer_m.__name__)
                    res = call_with_mapping(bound, sid, text, cfg, home, timeout)
                else:
                    bound_rpc = getattr(client, rpc_m_name)
                    res = maybe_await(bound_rpc("session.steer", rpc_params))
                ok, err = interpret_response(res)
                emit(ok, err)
                return
            except Exception as exc:
                last_err = f"{cls_name}: {exc}"
            finally:
                if client is not None:
                    close_fn = getattr(client, "close", None)
                    if callable(close_fn):
                        try:
                            maybe_await(close_fn())
                        except Exception:
                            pass

    try:
        sock_res = try_socket_fallback(home, rpc_params, timeout)
        if sock_res is not None:
            emit(sock_res[0], sock_res[1])
            return
    except Exception as exc:
        last_err = f"socket fallback: {exc}"

    emit(False, last_err)

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        emit(False, f"{exc.__class__.__name__}: {exc}")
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


def steer_hermes_session(
    binary: str,
    session_id: str,
    text: str,
    *,
    environ: dict | None = None,
    hermes_home: Path | None = None,
    timeout: float = 10.0,
) -> tuple[bool, str]:
    """Deliver ``text`` into a running Hermes gateway session via ``session.steer``.

    Returns ``(True, "")`` when the gateway accepted the steer, or ``(False, reason)``
    when the session is no longer active or the gateway could not steer it.
    """
    if not session_id:
        return False, "missing Hermes session id"
    env = dict(os.environ if environ is None else environ)
    home = hermes_home if hermes_home is not None else _resolve_hermes_home(env)
    env.setdefault("HERMES_HOME", str(home))
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    candidates = hermes_runtime_candidates(binary, home)
    if not candidates:
        return False, "Hermes Python runtime not found"

    payload = json.dumps(
        {
            "session_id": session_id,
            "text": text,
            "hermes_home": str(home),
            "timeout": float(timeout),
        },
        ensure_ascii=False,
    )
    kwargs: dict = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    last_reason = "session.steer invocation failed"
    for py, root in candidates:
        if not _has_gateway_steer_rpc(root):
            continue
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
                timeout=max(float(timeout) + 2.0, 3.0),
                text=True,
                encoding="utf-8",
                errors="replace",
                **kwargs,
            )
        except subprocess.TimeoutExpired:
            last_reason = "gateway session.steer timed out"
            continue
        except (OSError, subprocess.SubprocessError) as exc:
            last_reason = f"could not invoke Hermes runtime ({exc.__class__.__name__})"
            continue

        parsed = None
        for line in proc.stdout.splitlines():
            if line.startswith(_STEER_MARK):
                try:
                    parsed = json.loads(line[len(_STEER_MARK):])
                except ValueError:
                    parsed = None
        if isinstance(parsed, dict):
            if parsed.get("ok") is True:
                return True, ""
            last_reason = str(parsed.get("error") or "gateway rejected session.steer")
            continue
        stderr_tail = (proc.stderr or "").strip()[-240:]
        last_reason = stderr_tail or f"Hermes steer helper exited with status {proc.returncode}"

    return False, last_reason
