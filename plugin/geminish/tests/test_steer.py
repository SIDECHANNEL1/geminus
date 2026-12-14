from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import threading
import time
import unittest

_PLUGIN_ROOT = str(Path(__file__).resolve().parents[2])
if _PLUGIN_ROOT not in sys.path:
    sys.path.insert(0, _PLUGIN_ROOT)

from geminish import bridge, config, ed25519_verify, hermes_steer, mailbox, policy, store, stream_decode


def _encode_ed25519_point(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, ed25519_verify._P - 2, ed25519_verify._P)
    xn = (x * zi) % ed25519_verify._P
    yn = (y * zi) % ed25519_verify._P
    return (yn | ((xn & 1) << 255)).to_bytes(32, "little")


def _sign_ed25519_human(seed: bytes, content: str, label: str, ts: int) -> tuple[bytes, str]:
    h = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(h[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    prefix = h[32:]
    pub = _encode_ed25519_point(ed25519_verify._point_mul(scalar, ed25519_verify._B))
    payload = (
        ed25519_verify._ED25519_DOMAIN
        + hashlib.sha256(content.encode("utf-8")).digest()
        + hashlib.sha256(label.encode("utf-8")).digest()
        + str(int(ts)).encode("ascii")
    )
    r = int.from_bytes(hashlib.sha512(prefix + payload).digest(), "little") % ed25519_verify._L
    r_bytes = _encode_ed25519_point(ed25519_verify._point_mul(r, ed25519_verify._B))
    k = int.from_bytes(hashlib.sha512(r_bytes + pub + payload).digest(), "little") % ed25519_verify._L
    s = (r + k * scalar) % ed25519_verify._L
    return pub, (r_bytes + s.to_bytes(32, "little")).hex()


class FakeHonchoApi:
    """Thread-safe in-memory stand-in for ``bridge.Api``."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.sessions: dict[str, dict] = {}
        self.messages_by_session: dict[str, list[dict]] = {}
        self.peer_meta: dict[tuple[str, str], object] = {}
        self._next_id = 0

    def create_session(self, sid: str, persona: str, prog_id: str, human: str = "h1karu", cwd: str = "") -> None:
        with self._lock:
            self.sessions[sid] = {
                "id": sid,
                "metadata": {
                    "kind": bridge.KIND,
                    bridge.KIND: {
                        "v": 1,
                        "human": human,
                        "persona": persona,
                        "harness": prog_id,
                        "cwd": cwd,
                        "pending": False,
                    },
                },
            }
            self.messages_by_session.setdefault(sid, [])

    def mark_pending(self, sid: str, pending: bool = True) -> None:
        with self._lock:
            sess = self.sessions[sid]
            meta = copy.deepcopy(sess["metadata"])
            meta[bridge.KIND]["pending"] = pending
            sess["metadata"] = meta

    def pending_sessions(self, persona: str) -> list[dict]:
        with self._lock:
            out = []
            for sess in self.sessions.values():
                meta = sess.get("metadata") or {}
                info = meta.get(bridge.KIND) or {}
                if meta.get("kind") == bridge.KIND and info.get("persona") == persona and info.get("pending") is True:
                    out.append(copy.deepcopy(sess))
            return out

    def set_session_metadata(self, session: str, metadata: dict) -> None:
        with self._lock:
            if session not in self.sessions:
                self.sessions[session] = {"id": session, "metadata": copy.deepcopy(metadata)}
            else:
                self.sessions[session]["metadata"] = copy.deepcopy(metadata)

    def messages(self, session: str) -> list[dict]:
        with self._lock:
            return copy.deepcopy(self.messages_by_session.get(session, []))

    def post(self, session: str, peer: str, content: str, metadata: dict) -> dict:
        with self._lock:
            self._next_id += 1
            msg = {
                "id": f"m{self._next_id}",
                "peer_id": peer,
                "content": content,
                "metadata": copy.deepcopy(metadata),
            }
            self.messages_by_session.setdefault(session, []).append(msg)
            return copy.deepcopy(msg)

    def set_message_metadata(self, session: str, message: str, metadata: dict) -> None:
        with self._lock:
            for item in self.messages_by_session.get(session, []):
                if item["id"] == message:
                    item["metadata"] = copy.deepcopy(metadata)
                    return

    def set_peer_metadata(self, peer: str, key: str, value: object) -> None:
        with self._lock:
            self.peer_meta[(peer, key)] = copy.deepcopy(value)

    def peers(self) -> dict[str, dict]:
        return {}


class SteerProtocolAndBridgeTests(unittest.TestCase):
    NOW = 1_795_000_100

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.work_cwd = self.root / "work"
        self.work_cwd.mkdir(parents=True, exist_ok=True)
        self.secret = bytes(range(32))
        self._prev_hermes_home = os.environ.get("HERMES_HOME")
        stream_decode.clear_probe_cache()
        hermes_steer.clear_hermes_steer_cache()

    def tearDown(self) -> None:
        if self._prev_hermes_home is None:
            os.environ.pop("HERMES_HOME", None)
        else:
            os.environ["HERMES_HOME"] = self._prev_hermes_home
        stream_decode.clear_probe_cache()
        hermes_steer.clear_hermes_steer_cache()
        self._tmp.cleanup()

    def _make_config(
        self,
        *,
        human_auth: str = "dual",
        human_pubkeys: dict[str, tuple[bytes, ...]] | None = None,
        hermes_bin: str = "",
    ) -> config.Config:
        members = policy.Membership((
            policy.Member("h1karu", "human"),
            policy.Member("sibyl", "agent"),
        ))
        return config.Config(
            me="sibyl",
            membership=members,
            session="geminise-main",
            base_url="http://127.0.0.1:0",
            api_key="test-key",
            workspace="ws",
            secret=self.secret,
            state_dir=self.root / "state",
            hermes_bin=hermes_bin,
            geminus={"enabled": True, "cwd": str(self.work_cwd), "timeout": 15.0, "human_auth": human_auth},
            human_pubkeys=human_pubkeys or {},
        )

    def _post_signed_prompt(
        self,
        api: FakeHonchoApi,
        sid: str,
        prog_id: str,
        text: str,
        nonce: str,
        *,
        steer_target: str = "",
        ts: int | None = None,
        cwd: str = "",
        ed_seed: bytes | None = None,
    ) -> dict:
        stamp = self.NOW if ts is None else ts
        if steer_target:
            label = bridge.steer_label(sid, "sibyl", prog_id, "h1karu", nonce, steer_target, cwd)
        else:
            label = bridge.prompt_label(sid, "sibyl", prog_id, "h1karu", nonce, cwd)
        meta: dict = {
            "v": 1,
            "role": "prompt",
            "nonce": nonce,
            "ts": stamp,
            "state": "queued",
        }
        if steer_target:
            meta["steer"] = steer_target
        if ed_seed is not None:
            _pub, sig = _sign_ed25519_human(ed_seed, text, label, stamp)
            meta["sig"] = sig
            meta["sig_alg"] = "ed25519"
        else:
            meta["sig"] = mailbox.sign(self.secret, text, label, stamp)
        msg = api.post(sid, "h1karu", text, {bridge.KIND: meta})
        api.mark_pending(sid, True)
        return msg

    def _wait_until(self, predicate, timeout: float = 8.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.01)
        self.fail("timed out waiting for test condition")

    def _install_fake_hermes_runtime(self) -> tuple[Path, Path]:
        """Create a temporary HERMES_HOME with a stream-json Hermes stub and gateway session.steer RPC."""
        home = self.root / "hermes_home"
        cli_pkg = home / "hermes-agent" / "hermes_cli"
        cli_pkg.mkdir(parents=True, exist_ok=True)
        (home / "active").mkdir(parents=True, exist_ok=True)
        (home / "steers").mkdir(parents=True, exist_ok=True)
        (home / "argv").mkdir(parents=True, exist_ok=True)

        (cli_pkg / "__init__.py").write_text("", encoding="utf-8")
        (cli_pkg / "gateway_client.py").write_text(
            "import json\n"
            "import os\n"
            "from pathlib import Path\n\n"
            "class GatewayClient:\n"
            "    def __init__(self, hermes_home=None, timeout=10.0):\n"
            "        raw = hermes_home or os.environ.get('HERMES_HOME')\n"
            "        self.home = Path(raw)\n\n"
            "    def request(self, method, params):\n"
            "        if method != 'session.steer':\n"
            "            return {'ok': False, 'error': f'unsupported method {method}'}\n"
            "        sid = str(params.get('session_id') or params.get('session') or '')\n"
            "        text = str(params.get('text') or '')\n"
            "        active_file = self.home / 'active' / f'{sid}.json'\n"
            "        if not active_file.is_file():\n"
            "            return {'ok': False, 'error': 'session is not running'}\n"
            "        steer_file = self.home / 'steers' / f'{sid}.jsonl'\n"
            "        with steer_file.open('a', encoding='utf-8') as fh:\n"
            "            fh.write(json.dumps({'session_id': sid, 'text': text}, ensure_ascii=False) + '\\n')\n"
            "        return {'ok': True}\n",
            encoding="utf-8",
        )

        bin_path = home / "fake-hermes"
        script = (
            f"#!{sys.executable}\n"
            "import json, os, pathlib, sys, time\n"
            "args = sys.argv[1:]\n"
            "if args == ['chat', '--help'] or '--help' in args:\n"
            "    print('Usage: hermes chat [--format stream-json] [--continue ID] [--query-file FILE]')\n"
            "    sys.exit(0)\n"
            "home = pathlib.Path(os.environ['HERMES_HOME'])\n"
            "sid = args[args.index('--continue') + 1]\n"
            "idx = len(list((home / 'argv').glob('*.json')))\n"
            "(home / 'argv' / f'call_{idx}.json').write_text(json.dumps(args), encoding='utf-8')\n"
            "prompt = sys.stdin.read()\n"
            "active_file = home / 'active' / f'{sid}.json'\n"
            "steer_file = home / 'steers' / f'{sid}.jsonl'\n"
            "release_file = home / f'release_{sid}'\n"
            "active_file.write_text(json.dumps({'sid': sid}), encoding='utf-8')\n"
            "print(json.dumps({'type': 'system', 'session_id': sid}), flush=True)\n"
            "print(json.dumps({'type': 'text', 'text': f'turn({prompt})'}), flush=True)\n"
            "seen_lines = 0\n"
            "deadline = time.monotonic() + 10.0\n"
            "while time.monotonic() < deadline:\n"
            "    if steer_file.is_file():\n"
            "        lines = steer_file.read_text(encoding='utf-8').splitlines()\n"
            "        while seen_lines < len(lines):\n"
            "            item = json.loads(lines[seen_lines])\n"
            "            seen_lines += 1\n"
            "            print(json.dumps({'type': 'text', 'text': f' + steered({item[\"text\"]})'}), flush=True)\n"
            "    if release_file.is_file():\n"
            "        if steer_file.is_file():\n"
            "            lines = steer_file.read_text(encoding='utf-8').splitlines()\n"
            "            while seen_lines < len(lines):\n"
            "                item = json.loads(lines[seen_lines])\n"
            "                seen_lines += 1\n"
            "                print(json.dumps({'type': 'text', 'text': f' + steered({item[\"text\"]})'}), flush=True)\n"
            "        break\n"
            "    time.sleep(0.01)\n"
            "try:\n"
            "    active_file.unlink()\n"
            "except FileNotFoundError:\n"
            "    pass\n"
            "print(json.dumps({'type': 'result', 'session_id': sid}), flush=True)\n"
        )
        bin_path.write_text(script, encoding="utf-8")
        bin_path.chmod(bin_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        return home, bin_path

    def test_steer_label_and_adapter_capabilities_match_wire_spec(self) -> None:
        bare = bridge.steer_label("s1", "mirai", "hermes", "h1karu", "steer-1", "turn-1", "")
        want_prefix = (
            "geminus-prompt:s1:mirai:hermes:h1karu:steer-1:"
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855:steer:"
        )
        self.assertTrue(bare.startswith(want_prefix))
        self.assertEqual(len(bare), len(want_prefix) + 64)
        self.assertTrue(bare.endswith(hashlib.sha256(b"turn-1").hexdigest()))

        tuned_steer = bridge.steer_label(
            "s1", "mirai", "hermes", "h1karu", "steer-1", "turn-1", "/work", "opus", "high", "accept-edits",
        )
        tuned_plain = bridge.prompt_label(
            "s1", "mirai", "hermes", "h1karu", "steer-1", "/work", "opus", "high", "accept-edits",
        )
        sig = mailbox.sign(self.secret, "focus on parser.go", tuned_steer, self.NOW)
        self.assertTrue(mailbox.verify(self.secret, "focus on parser.go", tuned_steer, self.NOW, sig))
        self.assertFalse(mailbox.verify(self.secret, "focus on parser.go", tuned_plain, self.NOW, sig))

        for good in ("n1", "0123456789abcdef0123456789abcdef", "550e8400-e29b-41d4-a716-446655440000"):
            self.assertTrue(bridge.valid_steer_target(good))
        for bad in ("", " ", "a b", "n1\nn2", "n1\t", "\u00e9", "a" * 129, None, 42):
            self.assertFalse(bridge.valid_steer_target(bad))

        by_id = {item.id: item for item in bridge.HARNESSES}
        self.assertTrue(by_id["hermes"].steer)
        for one_shot in ("claude", "codex", "grok", "pi", "opencode"):
            self.assertFalse(by_id[one_shot].steer, f"{one_shot} must declare steer=False")

        card = bridge.node_card(
            self.secret, "sibyl", [by_id["hermes"], by_id["claude"]], self.NOW, str(self.work_cwd),
        )
        self.assertIn("steer", card["capabilities"])
        self.assertIn("steer:hermes", card["capabilities"])
        self.assertNotIn("steer:claude", card["capabilities"])
        self.assertTrue(card["harnesses"][0].get("steer"))
        self.assertNotIn("steer", card["harnesses"][1])
        self.assertTrue(
            mailbox.verify(
                self.secret,
                bridge.caps_text(card["proto"], card["bridge_version"], card["capabilities"]),
                bridge.caps_label("sibyl"),
                card["ts"],
                card["caps_sig"],
            )
        )

    def test_hermes_stream_json_and_gateway_session_steer_end_to_end(self) -> None:
        home, fake_bin = self._install_fake_hermes_runtime()
        os.environ["HERMES_HOME"] = str(home)
        self.assertTrue(hermes_steer.probe_hermes_steer(str(fake_bin), hermes_home=home))

        api = FakeHonchoApi()
        sid = "geminus-sibyl-20261214-live"
        api.create_session(sid, "sibyl", "hermes")
        cfg = self._make_config(hermes_bin=str(fake_bin))
        st = store.Store(cfg.store_path)

        b = bridge.Bridge(
            cfg,
            st,
            api,
            find=lambda name, _cfg=None: str(fake_bin) if name == "hermes" else "",
            clock=lambda: float(self.NOW),
            discover_models=lambda _b: ([], set()),
        )
        b.publish_card(force=True)
        published_card = api.peer_meta[("sibyl", bridge.NODE_KEY)]
        self.assertIn("steer:hermes", published_card["capabilities"])

        # Start turn 1 and wait until fake_hermes marks the session active on the gateway.
        turn1 = self._post_signed_prompt(api, sid, "hermes", "audit parser", "nonce-turn-1")
        self.assertGreaterEqual(b.poll(), 1)
        self._wait_until(lambda: (home / "active" / f"{sid}.json").is_file())

        # Confirm Hermes was invoked with --format stream-json and NOT one-shot -Q.
        argv_logged = json.loads((home / "argv" / "call_0.json").read_text(encoding="utf-8"))
        self.assertIn("--format", argv_logged)
        self.assertIn("stream-json", argv_logged)
        self.assertNotIn("-Q", argv_logged)

        def _msg_state(target_id: str) -> str | None:
            for item in api.messages(sid):
                if item.get("id") == target_id:
                    return (item.get("metadata") or {}).get(bridge.KIND, {}).get("state")
            return None

        # Post two quick signed steers bound to turn 1 while turn 1 is still active.
        steer1 = self._post_signed_prompt(
            api, sid, "hermes", "check bounds", "nonce-steer-1", steer_target="nonce-turn-1",
        )
        self.assertGreaterEqual(b.poll(), 1)
        self._wait_until(lambda: _msg_state(steer1["id"]) == "steered")

        steer2 = self._post_signed_prompt(
            api, sid, "hermes", "keep errors wrapped", "nonce-steer-2", steer_target="nonce-turn-1",
        )
        self.assertGreaterEqual(b.poll(), 1)
        self._wait_until(lambda: _msg_state(steer2["id"]) == "steered")

        # Release turn 1 and wait for workers to finish.
        (home / f"release_{sid}").write_text("ok", encoding="utf-8")
        b.wait(timeout=10.0)

        msgs = api.messages(sid)
        by_id = {m["id"]: m for m in msgs}
        self.assertEqual(by_id[turn1["id"]]["metadata"][bridge.KIND]["state"], "done")
        self.assertEqual(by_id[steer1["id"]]["metadata"][bridge.KIND]["state"], "steered")
        self.assertEqual(by_id[steer1["id"]]["metadata"][bridge.KIND]["delivery"], "steered")
        self.assertEqual(by_id[steer2["id"]]["metadata"][bridge.KIND]["state"], "steered")
        self.assertEqual(by_id[steer2["id"]]["metadata"][bridge.KIND]["delivery"], "steered")

        outputs = [m for m in msgs if m["metadata"][bridge.KIND]["role"] == "output"]
        full_reply = "".join(m["content"] for m in outputs)
        self.assertIn("turn(audit parser)", full_reply)
        self.assertIn("+ steered(check bounds) + steered(keep errors wrapped)", full_reply)
        # Only turn 1 ever spawned a hermes process.
        self.assertEqual(len(list((home / "argv").glob("*.json"))), 1)

    def test_non_steerable_adapter_promotes_steer_to_queued_next_turn_once(self) -> None:
        api = FakeHonchoApi()
        sid = "geminus-sibyl-20261214-oneshot"
        api.create_session(sid, "sibyl", "codex")
        cfg = self._make_config()
        st = store.Store(cfg.store_path)

        turn1_started = threading.Event()
        release_turn1 = threading.Event()
        executed: list[str] = []

        def fake_run(program, binary, session_id, native, prompt, *, cwd, emit, **_kw):
            executed.append(prompt)
            if prompt == "first job":
                turn1_started.set()
                release_turn1.wait(timeout=5.0)
            emit(f"done:{prompt}")
            return bridge.Result(True, session_id)

        b = bridge.Bridge(
            cfg,
            st,
            api,
            find=lambda name, _cfg=None: f"/usr/bin/{name}" if name == "codex" else "",
            run=fake_run,
            clock=lambda: float(self.NOW),
            discover_models=lambda _b: ([], set()),
        )

        self._post_signed_prompt(api, sid, "codex", "first job", "nonce-c1")
        b.poll()
        self.assertTrue(turn1_started.wait(timeout=5.0))

        steer_msg = self._post_signed_prompt(
            api, sid, "codex", "follow-up note", "nonce-c2", steer_target="nonce-c1",
        )
        b.poll()

        # While turn 1 is still running, intake must visibly mark delivery="queued".
        def is_marked_queued() -> bool:
            for item in api.messages(sid):
                if item["id"] == steer_msg["id"]:
                    m = item["metadata"][bridge.KIND]
                    return m.get("state") == "queued" and m.get("delivery") == "queued"
            return False

        self._wait_until(is_marked_queued)
        mid_meta = next(m for m in api.messages(sid) if m["id"] == steer_msg["id"])["metadata"][bridge.KIND]
        self.assertIn("one-shot", mid_meta.get("detail", ""))

        release_turn1.set()
        b.wait(timeout=10.0)

        # Re-polling after completion must not re-run anything.
        api.mark_pending(sid, True)
        b.poll()
        b.wait(timeout=5.0)

        self.assertEqual(executed, ["first job", "follow-up note"])
        final_steer = next(m for m in api.messages(sid) if m["id"] == steer_msg["id"])["metadata"][bridge.KIND]
        self.assertEqual(final_steer["state"], "done")
        self.assertEqual(final_steer["delivery"], "queued")

    def test_turn_end_races_promote_steer_exactly_once_without_loss_or_duplication(self) -> None:
        api = FakeHonchoApi()
        sid = "geminus-sibyl-20261214-race"
        api.create_session(sid, "sibyl", "hermes")
        cfg = self._make_config()
        st = store.Store(cfg.store_path)

        turn1_started = threading.Event()
        release_turn1 = threading.Event()
        executed: list[str] = []

        # Case A: adapter supports steering, but deliver() loses the race with turn 1 exiting.
        def racing_run(program, binary, session_id, native, prompt, *, cwd, emit, register_steer=None, **_kw):
            executed.append(prompt)
            if prompt == "turn one":
                if register_steer is not None:
                    register_steer(lambda _txt: (False, "the target turn already finished"))
                turn1_started.set()
                release_turn1.wait(timeout=5.0)
            else:
                if register_steer is not None:
                    register_steer(lambda _txt: (True, ""))
            emit(f"out:{prompt}")
            return bridge.Result(True, session_id)

        b = bridge.Bridge(
            cfg,
            st,
            api,
            find=lambda name, _cfg=None: "/usr/bin/hermes" if name == "hermes" else "",
            run=racing_run,
            clock=lambda: float(self.NOW),
            discover_models=lambda _b: ([], set()),
        )

        self._post_signed_prompt(api, sid, "hermes", "turn one", "nonce-r1")
        b.poll()
        self.assertTrue(turn1_started.wait(timeout=5.0))

        race_a = self._post_signed_prompt(
            api, sid, "hermes", "late steer A", "nonce-r2", steer_target="nonce-r1",
        )
        b.poll()
        self._wait_until(
            lambda: next(m for m in api.messages(sid) if m["id"] == race_a["id"])["metadata"][bridge.KIND].get("delivery") == "queued",
        )
        release_turn1.set()
        b.wait(timeout=10.0)

        # Case B: client posts a steer bound to turn 1 right AFTER turn 1 already finished.
        race_b = self._post_signed_prompt(
            api, sid, "hermes", "late steer B", "nonce-r3", steer_target="nonce-r1",
        )
        b.poll()
        b.wait(timeout=10.0)

        self.assertEqual(executed, ["turn one", "late steer A", "late steer B"])
        for msg_id in (race_a["id"], race_b["id"]):
            meta = next(m for m in api.messages(sid) if m["id"] == msg_id)["metadata"][bridge.KIND]
            self.assertEqual(meta["state"], "done")
            self.assertEqual(meta["delivery"], "queued")

    def test_refusals_replay_protection_ed25519_and_old_client_compat(self) -> None:
        ed_seed = bytes([7] * 32)
        ed_pub, _ = _sign_ed25519_human(ed_seed, "probe", "label", self.NOW)
        api = FakeHonchoApi()
        sid = "geminus-sibyl-20261214-sec"
        api.create_session(sid, "sibyl", "hermes")
        cfg = self._make_config(human_auth="ed25519_only", human_pubkeys={"h1karu": (ed_pub,)})
        st = store.Store(cfg.store_path)

        turn1_started = threading.Event()
        release_turn1 = threading.Event()
        executed: list[str] = []
        steered: list[str] = []

        def controlled_run(program, binary, session_id, native, prompt, *, cwd, emit, register_steer=None, **_kw):
            executed.append(prompt)
            if prompt == "turn one":
                if register_steer is not None:
                    def _take(txt: str):
                        steered.append(txt)
                        return True, ""
                    register_steer(_take)
                turn1_started.set()
                release_turn1.wait(timeout=5.0)
            emit(f"ran:{prompt}")
            return bridge.Result(True, session_id)

        b = bridge.Bridge(
            cfg,
            st,
            api,
            find=lambda name, _cfg=None: "/usr/bin/hermes" if name == "hermes" else "",
            run=controlled_run,
            clock=lambda: float(self.NOW),
            discover_models=lambda _b: ([], set()),
        )

        # 1. Start turn 1 signed with Ed25519.
        self._post_signed_prompt(api, sid, "hermes", "turn one", "nonce-s1", ed_seed=ed_seed)
        b.poll()
        self.assertTrue(turn1_started.wait(timeout=5.0))

        # 2. Valid Ed25519 steer succeeds.
        good_steer = self._post_signed_prompt(
            api, sid, "hermes", "valid ed25519 steer", "nonce-s2", steer_target="nonce-s1", ed_seed=ed_seed,
        )
        # 3. HMAC steer under ed25519_only is refused.
        hmac_steer = self._post_signed_prompt(
            api, sid, "hermes", "hmac steer", "nonce-s3", steer_target="nonce-s1", ed_seed=None,
        )
        # 4. Steer targeting unknown turn nonce is refused (never promoted to fresh turn).
        bogus_target = self._post_signed_prompt(
            api, sid, "hermes", "orphan steer", "nonce-s4", steer_target="no-such-turn", ed_seed=ed_seed,
        )
        # 5. Steer whose "steer" metadata was stripped by a Honcho-token holder fails PromptLabel check.
        stripped = self._post_signed_prompt(
            api, sid, "hermes", "stripped steer", "nonce-s5", steer_target="nonce-s1", ed_seed=ed_seed,
        )
        stripped_meta = copy.deepcopy(stripped["metadata"])
        stripped_meta[bridge.KIND].pop("steer", None)
        api.set_message_metadata(sid, stripped["id"], stripped_meta)
        # 6. Stale steer outside MAX_AGE is refused.
        stale = self._post_signed_prompt(
            api,
            sid,
            "hermes",
            "stale steer",
            "nonce-s6",
            steer_target="nonce-s1",
            ts=self.NOW - bridge.MAX_AGE - 10,
            ed_seed=ed_seed,
        )
        # 7. Old client plain prompt posted during turn 1 stays queued and runs as turn 2.
        old_client_prompt = self._post_signed_prompt(
            api, sid, "hermes", "plain next turn", "nonce-s7", ed_seed=ed_seed,
        )

        b.poll()
        self._wait_until(
            lambda: next(m for m in api.messages(sid) if m["id"] == good_steer["id"])["metadata"][bridge.KIND].get("state") == "steered",
        )
        release_turn1.set()
        b.wait(timeout=10.0)

        by_id = {m["id"]: m["metadata"][bridge.KIND] for m in api.messages(sid)}
        self.assertEqual(by_id[good_steer["id"]]["state"], "steered")
        self.assertEqual(by_id[hmac_steer["id"]]["state"], "refused")
        self.assertEqual(by_id[bogus_target["id"]]["state"], "refused")
        self.assertIn("does not exist", by_id[bogus_target["id"]]["detail"])
        self.assertEqual(by_id[stripped["id"]]["state"], "refused")
        self.assertEqual(by_id[stale["id"]]["state"], "refused")
        self.assertEqual(by_id[old_client_prompt["id"]]["state"], "done")

        self.assertEqual(steered, ["valid ed25519 steer"])
        self.assertEqual(executed, ["turn one", "plain next turn"])

        # 8. Replay / crash-recovery check: resetting a steered prompt back to queued in Honcho
        # reconciles back to state="steered" and never executes as a new turn.
        reset_meta = {bridge.KIND: {**by_id[good_steer["id"]], "state": "queued"}}
        reset_meta[bridge.KIND].pop("delivery", None)
        api.set_message_metadata(sid, good_steer["id"], reset_meta)
        api.mark_pending(sid, True)
        b.poll()
        b.wait(timeout=5.0)

        after_replay = next(m for m in api.messages(sid) if m["id"] == good_steer["id"])["metadata"][bridge.KIND]
        self.assertEqual(after_replay["state"], "steered")
        self.assertEqual(after_replay["delivery"], "steered")
        self.assertEqual(executed, ["turn one", "plain next turn"])

    def test_rejected_and_timeout_steers_preserve_exactly_once(self) -> None:
        home, fake_bin = self._install_fake_hermes_runtime()
        os.environ["HERMES_HOME"] = str(home)
        cli_pkg = home / "hermes-agent" / "hermes_cli"
        (cli_pkg / "gateway_client.py").write_text(
            "import os, time\n"
            "from pathlib import Path\n\n"
            "class GatewayClient:\n"
            "    def __init__(self, hermes_home=None, timeout=10.0):\n"
            "        self.home = Path(hermes_home or os.environ['HERMES_HOME'])\n"
            "        self.mode = ''\n\n"
            "    def request(self, method, params):\n"
            "        if method != 'session.steer':\n"
            "            return {'ok': False, 'error': f'unsupported method {method}'}\n"
            "        text = str(params.get('text') or '')\n"
            "        calls = self.home / 'rpc_calls.log'\n"
            "        with calls.open('a', encoding='utf-8') as fh:\n"
            "            fh.write(str(params.get('session_id')) + ':' + text + '\\n')\n"
            "        if text == 'reject-ambiguous':\n"
            "            return {'result': {'status': 'rejected', 'reason': 'past correction window'}}\n"
            "        if text == 'reject-undelivered':\n"
            "            return {'result': {'status': 'rejected', 'delivered': False, 'reason': 'turn closing'}}\n"
            "        if text == 'slow-close-ok':\n"
            "            self.mode = 'slow-close'\n"
            "            return {'result': {'status': 'accepted'}}\n"
            "        if text == 'hang-after-send':\n"
            "            time.sleep(5.0)\n"
            "            return {'ok': True}\n"
            "        return {'ok': True}\n\n"
            "    def close(self):\n"
            "        if self.mode == 'slow-close':\n"
            "            time.sleep(3.0)\n",
            encoding="utf-8",
        )

        # 1. Slow close() after accepted RPC still returns ok=True without timing out or losing stdout.
        slow_ok = hermes_steer.deliver_hermes_steer(
            str(fake_bin), "sid-1", "slow-close-ok", hermes_home=home, timeout=0.4,
        )
        self.assertTrue(slow_ok.ok)

        # 2. Pre-response hang times out with safe_to_promote=False.
        hung = hermes_steer.deliver_hermes_steer(
            str(fake_bin), "sid-1", "hang-after-send", hermes_home=home, timeout=0.3,
        )
        self.assertFalse(hung.ok)
        self.assertFalse(hung.safe_to_promote)

        # 2b. When native session ID differs from geminus session ID, a timeout/unpromotable failure
        # must NOT submit a second time to the geminus session ID.
        seen_sids: list[str] = []
        registered = []

        def fake_timeout_steer(_bin, target_sid, _txt, **_kw):
            seen_sids.append(target_sid)
            return hermes_steer.SteerOutcome(False, "gateway timed out", safe_to_promote=False, retryable_session=False)

        native_script = home / "native-hermes"
        native_script.write_text(
            f"#!{sys.executable}\n"
            "import json, pathlib, sys, time\n"
            "_ = sys.stdin.read()\n"
            "print(json.dumps({'type': 'system', 'session_id': 'native-different-sid'}), flush=True)\n"
            "deadline = time.monotonic() + 5.0\n"
            f"gate = pathlib.Path({str(home / 'release_native')!r})\n"
            "while not gate.is_file() and time.monotonic() < deadline:\n"
            "    time.sleep(0.01)\n"
            "print(json.dumps({'type': 'result', 'session_id': 'native-different-sid'}), flush=True)\n",
            encoding="utf-8",
        )
        native_script.chmod(0o755)
        hermes_prog = next(item for item in bridge.HARNESSES if item.id == "hermes")
        t_runner = threading.Thread(
            target=lambda: bridge.run_prompt(
                hermes_prog,
                str(native_script),
                "geminus-sid-1",
                None,
                "hi",
                cwd=str(self.work_cwd),
                emit=lambda _t: None,
                stream_json=True,
                register_steer=lambda fn: registered.append(fn),
                hermes_steer=fake_timeout_steer,
            ),
            daemon=True,
        )
        t_runner.start()
        self._wait_until(lambda: bool(registered) and registered[0] is not None)
        ok_d, _why_d, safe_d = registered[0]("once only")
        (home / "release_native").write_text("ok", encoding="utf-8")
        t_runner.join(timeout=5.0)
        self.assertFalse(ok_d)
        self.assertFalse(safe_d)
        self.assertEqual(seen_sids, ["native-different-sid"])

        # 3. End-to-end bridge check: ambiguous rejection fails without promotion; delivered:False promotes once.
        api = FakeHonchoApi()
        sid = "geminus-sibyl-20261214-reject"
        api.create_session(sid, "sibyl", "hermes")
        cfg = self._make_config(hermes_bin=str(fake_bin))
        st = store.Store(cfg.store_path)

        b = bridge.Bridge(
            cfg,
            st,
            api,
            find=lambda name, _cfg=None: str(fake_bin) if name == "hermes" else "",
            clock=lambda: float(self.NOW),
            discover_models=lambda _b: ([], set()),
        )
        self._post_signed_prompt(api, sid, "hermes", "initial turn", "nonce-rj-1")
        b.poll()
        self._wait_until(lambda: (home / "active" / f"{sid}.json").is_file())

        ambig = self._post_signed_prompt(
            api, sid, "hermes", "reject-ambiguous", "nonce-rj-2", steer_target="nonce-rj-1",
        )
        b.poll()
        self._wait_until(
            lambda: next(m for m in api.messages(sid) if m["id"] == ambig["id"])["metadata"][bridge.KIND].get("state") == "failed",
        )

        safe_rej = self._post_signed_prompt(
            api, sid, "hermes", "reject-undelivered", "nonce-rj-3", steer_target="nonce-rj-1",
        )
        b.poll()
        self._wait_until(
            lambda: next(m for m in api.messages(sid) if m["id"] == safe_rej["id"])["metadata"][bridge.KIND].get("delivery") == "queued",
        )

        # Release initial turn, then also release the single promoted follow-up turn.
        (home / f"release_{sid}").write_text("ok", encoding="utf-8")
        b.wait(timeout=10.0)

        by_id = {m["id"]: m["metadata"][bridge.KIND] for m in api.messages(sid)}
        self.assertEqual(by_id[ambig["id"]]["state"], "failed")
        self.assertNotIn("delivery", by_id[ambig["id"]])
        self.assertTrue(st.is_seen("geminus:nonce-rj-2"))
        self.assertEqual(by_id[safe_rej["id"]]["state"], "done")
        self.assertEqual(by_id[safe_rej["id"]]["delivery"], "queued")
        # Exactly 2 Hermes turns ran: initial turn + reject-undelivered (never reject-ambiguous).
        self.assertEqual(len(list((home / "argv").glob("*.json"))), 2)

    def test_ota_drain_restores_pending_for_intake_queued_work(self) -> None:
        api = FakeHonchoApi()
        sid = "geminus-sibyl-20261214-drain"
        api.create_session(sid, "sibyl", "codex")
        cfg = self._make_config()
        st = store.Store(cfg.store_path)

        turn1_started = threading.Event()
        release_turn1 = threading.Event()
        executed: list[str] = []

        def fake_run(program, binary, session_id, native, prompt, *, cwd, emit, **_kw):
            executed.append(prompt)
            if prompt == "turn A":
                turn1_started.set()
                release_turn1.wait(timeout=5.0)
            emit(f"done:{prompt}")
            return bridge.Result(True, session_id)

        b = bridge.Bridge(
            cfg,
            st,
            api,
            find=lambda name, _cfg=None: f"/usr/bin/{name}" if name == "codex" else "",
            run=fake_run,
            clock=lambda: float(self.NOW),
            discover_models=lambda _b: ([], set()),
        )

        # Seed queued turn A followed by a trailing output record so messages[1] is non-runnable.
        self._post_signed_prompt(api, sid, "codex", "turn A", "nonce-d1")
        api.post(
            sid,
            "sibyl",
            "prior output",
            {bridge.KIND: {"v": 1, "role": "output", "turn": "m0", "seq": 1, "final": True, "ok": True, "ts": self.NOW, "sig": "x"}},
        )
        b.poll()
        self.assertTrue(turn1_started.wait(timeout=5.0))

        steer_b = self._post_signed_prompt(
            api, sid, "codex", "steer B", "nonce-d2", steer_target="nonce-d1",
        )
        b.poll()
        self._wait_until(
            lambda: next(m for m in api.messages(sid) if m["id"] == steer_b["id"])["metadata"][bridge.KIND].get("delivery") == "queued",
        )

        # OTA begins draining before turn A finishes.
        b.begin_drain()
        release_turn1.set()
        b.wait(timeout=5.0)

        # Steer B was not run during drain, and pending MUST be restored so post-OTA poll discovers it.
        self.assertEqual(executed, ["turn A"])
        self.assertEqual([s["id"] for s in api.pending_sessions("sibyl")], [sid])

        b.cancel_drain()
        b.poll()
        b.wait(timeout=5.0)
        self.assertEqual(executed, ["turn A", "steer B"])

    def test_malformed_historical_settings_and_login_shell_probe_and_atomic_store(self) -> None:
        # 1. Atomic Store.mark_steered / mark_steer_failed.
        cfg = self._make_config()
        st = store.Store(cfg.store_path)
        st.mark_steered("nonce-atom-1", "m42")
        self.assertTrue(st.is_seen("geminus:nonce-atom-1"))
        self.assertEqual(st.get_meta("geminus_steered:nonce-atom-1"), "m42")
        st.mark_steer_failed("nonce-atom-2", "ambiguous timeout")
        self.assertTrue(st.is_seen("geminus:nonce-atom-2"))
        self.assertEqual(st.get_meta("geminus_steer_failed:nonce-atom-2"), "ambiguous timeout")

        # 2. _ActiveTurn.set_deliver(None) does not block while delivery_lock is held.
        prog = next(item for item in bridge.HARNESSES if item.id == "hermes")
        active = bridge._ActiveTurn("s", "m1", "n1", {}, prog, True)
        active.set_deliver(lambda _t: (True, "", False))
        active.delivery_lock.acquire()
        try:
            t0 = time.monotonic()
            active.set_deliver(None)
            self.assertLess(time.monotonic() - t0, 0.2)
            self.assertIsNone(active.deliver)
        finally:
            active.delivery_lock.release()

        # 3. Historical prompt with non-string model (e.g. 123) is skipped without crashing _target_turn_exists.
        api = FakeHonchoApi()
        sid = "geminus-sibyl-20261214-hist"
        api.create_session(sid, "sibyl", "codex")
        executed: list[str] = []

        def fake_run(program, binary, session_id, native, prompt, *, cwd, emit, **_kw):
            executed.append(prompt)
            emit(f"ok:{prompt}")
            return bridge.Result(True, session_id)

        b = bridge.Bridge(
            cfg,
            st,
            api,
            find=lambda name, _cfg=None: f"/usr/bin/{name}" if name == "codex" else "",
            run=fake_run,
            clock=lambda: float(self.NOW),
            discover_models=lambda _b: ([], set()),
        )
        # Malformed terminal record (not in seen store) sharing nonce with a valid terminal record after it.
        api.post(
            sid,
            "h1karu",
            "corrupt historical",
            {bridge.KIND: {"v": 1, "role": "prompt", "nonce": "nonce-h1", "ts": self.NOW, "state": "done", "model": 123, "sig": "bad"}},
        )
        valid_hist = self._post_signed_prompt(api, sid, "codex", "valid historical", "nonce-h1")
        valid_meta = copy.deepcopy(valid_hist["metadata"])
        valid_meta[bridge.KIND]["state"] = "done"
        api.set_message_metadata(sid, valid_hist["id"], valid_meta)

        bad_only = api.post(
            sid,
            "h1karu",
            "only corrupt",
            {bridge.KIND: {"v": 1, "role": "prompt", "nonce": "nonce-h-bad", "ts": self.NOW, "state": "done", "model": 123, "sig": "bad"}},
        )
        _ = bad_only

        refused_steer = self._post_signed_prompt(
            api, sid, "codex", "steer bad", "nonce-h2", steer_target="nonce-h-bad",
        )
        promoted_steer = self._post_signed_prompt(
            api, sid, "codex", "steer good", "nonce-h3", steer_target="nonce-h1",
        )
        b.poll()
        b.wait(timeout=5.0)

        by_id = {m["id"]: m["metadata"][bridge.KIND] for m in api.messages(sid)}
        self.assertEqual(by_id[refused_steer["id"]]["state"], "refused")
        self.assertEqual(by_id[promoted_steer["id"]]["state"], "done")
        self.assertEqual(by_id[promoted_steer["id"]]["delivery"], "queued")
        self.assertEqual(executed, ["steer good"])

        # 4. Card publication probes Hermes using login-shell PATH so wrapper scripts do not cache False.
        home, _ = self._install_fake_hermes_runtime()
        os.environ["HERMES_HOME"] = str(home)
        helper_dir = self.root / "login_only_bin"
        helper_dir.mkdir(parents=True, exist_ok=True)
        (helper_dir / "hermes-login-helper").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (helper_dir / "hermes-login-helper").chmod(0o755)
        wrapper = home / "wrapped-hermes"
        wrapper.write_text(
            f"#!{sys.executable}\n"
            "import os, shutil, sys\n"
            "if not shutil.which('hermes-login-helper'):\n"
            "    sys.exit(127)\n"
            "print('Usage: hermes chat [--format stream-json]')\n",
            encoding="utf-8",
        )
        wrapper.chmod(0o755)
        stream_decode.clear_probe_cache()
        hermes_steer.clear_hermes_steer_cache()
        prev_cache = dict(bridge._shell_env)
        try:
            login_env = dict(os.environ)
            login_env["PATH"] = str(helper_dir) + os.pathsep + login_env.get("PATH", "")
            with bridge._shell_lock:
                bridge._shell_env["env"] = login_env
                bridge._shell_env["at"] = time.monotonic()
            b2 = bridge.Bridge(
                self._make_config(hermes_bin=str(wrapper)),
                st,
                api,
                find=lambda name, _cfg=None: str(wrapper) if name == "hermes" else "",
                clock=lambda: float(self.NOW),
                discover_models=lambda _b: ([], set()),
            )
            self.assertTrue(b2.publish_card(force=True))
            card = api.peer_meta[("sibyl", bridge.NODE_KEY)]
            self.assertIn("steer:hermes", card["capabilities"])
        finally:
            with bridge._shell_lock:
                bridge._shell_env.update(prev_cache)


if __name__ == "__main__":
    unittest.main()
