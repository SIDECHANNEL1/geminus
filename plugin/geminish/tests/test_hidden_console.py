"""Regression tests: geminish must never open a console window on Windows.

The poller runs under pythonw.exe, which has no console. Any console program it starts without
CREATE_NO_WINDOW gets a fresh visible console; on Windows 11 that is a Windows Terminal window
which takes the foreground (and steals focus from full-screen apps) on every call.
"""
from __future__ import annotations

import ast
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from geminish import bridge, ota  # noqa: E402

PLUGIN_DIR = Path(__file__).resolve().parents[1]
SPAWN_FUNCS = {"run", "Popen", "call", "check_call", "check_output"}
# Nonzero stand-in for CREATE_NO_WINDOW: the real constant is absent off Windows, and a test
# that compares 0 with 0 would also pass a regression to creationflags=0.
SENTINEL = 0x08000000


class _Done:
    def __init__(self, stdout: str = "", returncode: int = 0):
        self.stdout = stdout
        self.stderr = ""
        self.returncode = returncode


def _recorder(seen: list, result: _Done):
    def fake_run(cmd, **kwargs):
        seen.append((list(cmd), kwargs))
        return result
    return fake_run


class _SimulatedWindows(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(subprocess, "CREATE_NO_WINDOW", SENTINEL, create=True)
        patcher.start()
        self.addCleanup(patcher.stop)


class GeminusOtaSpawnTest(_SimulatedWindows):
    def test_version_probe_hides_console(self):
        seen: list = []
        with mock.patch.object(ota.subprocess, "run", _recorder(seen, _Done("geminus 1.2.3\n"))), \
                mock.patch.object(sys, "platform", "win32"):
            self.assertEqual(ota._geminus_current_version("geminus.exe"), "1.2.3")
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0][1].get("creationflags"), SENTINEL)

    def test_update_probe_hides_console(self):
        seen: list = []
        settings = {"enabled": True, "update_geminus": True, "base_url": "https://updates.invalid",
                    "pubkey_hex": "00"}
        with mock.patch.object(ota, "ota_settings", return_value=settings), \
                mock.patch.object(ota, "find_geminus_bin", return_value="geminus.exe"), \
                mock.patch.object(ota, "_request", return_value=(200, b"{}")), \
                mock.patch.object(ota, "verify_manifest", return_value={"version": "9.9.9"}), \
                mock.patch.object(ota, "_geminus_current_version", return_value="1.0.0"), \
                mock.patch.object(ota.subprocess, "run", _recorder(seen, _Done())), \
                mock.patch.object(sys, "platform", "win32"):
            result = ota.update_geminus_cli(SimpleNamespace(secret=b"k"))
        self.assertTrue(result["updated"])
        self.assertEqual([cmd for cmd, _ in seen], [["geminus.exe", "update"]])
        self.assertEqual(seen[0][1].get("creationflags"), SENTINEL)


class HermesInventorySpawnTest(_SimulatedWindows):
    def test_inventory_probe_hides_console(self):
        seen: list = []
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            with mock.patch.object(bridge, "_hermes_agent_candidates", return_value=[("python.exe", home)]), \
                    mock.patch.object(bridge, "_discover_hermes_models_from_config", return_value=([], set())), \
                    mock.patch.object(bridge.subprocess, "run", _recorder(seen, _Done(returncode=1))), \
                    mock.patch.object(bridge.os, "name", "nt"):
                bridge.discover_hermes_models(environ={}, hermes_home=home)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0][1].get("creationflags"), SENTINEL)


class SpawnFlagsGuardTest(unittest.TestCase):
    """Static guard. A call that forwards **kwargs passes here and needs its own behavioral test."""

    def test_every_subprocess_spawn_passes_creationflags(self):
        offenders = []
        for path in sorted(PLUGIN_DIR.glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                    continue
                func = node.func
                if not (isinstance(func.value, ast.Name) and func.value.id == "subprocess"
                        and func.attr in SPAWN_FUNCS):
                    continue
                keywords = {kw.arg for kw in node.keywords}
                if "creationflags" in keywords or None in keywords:
                    continue
                offenders.append(f"{path.name}:{node.lineno}")
        self.assertEqual(offenders, [], "subprocess calls without creationflags: " + ", ".join(offenders))


if __name__ == "__main__":
    unittest.main()
