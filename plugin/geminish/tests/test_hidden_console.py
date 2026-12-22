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
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from geminish import ota  # noqa: E402

PLUGIN_DIR = Path(__file__).resolve().parents[1]
SPAWN_FUNCS = {"run", "Popen", "call", "check_call", "check_output"}


class _Done:
    returncode = 0
    stdout = "geminus 1.2.3\n"
    stderr = ""


class GeminusVersionProbeTest(unittest.TestCase):
    def test_version_probe_hides_console_on_windows(self):
        seen: dict = {}

        def fake_run(cmd, **kwargs):
            seen.update(kwargs)
            return _Done()

        with mock.patch.object(ota.subprocess, "run", fake_run), mock.patch.object(sys, "platform", "win32"):
            self.assertEqual(ota._geminus_current_version("geminus.exe"), "1.2.3")
        self.assertIn("creationflags", seen)
        self.assertEqual(seen["creationflags"], getattr(subprocess, "CREATE_NO_WINDOW", 0))


class SpawnFlagsGuardTest(unittest.TestCase):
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
