import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from starlette.testclient import TestClient

import engine_installer
import rea_engines
import web_app

UI = {"x-agent-ui": "1"}
FAKE_SCRIPT = """
param([switch]$DryRun, [switch]$SkipGhidra, [switch]$Jadx)
Write-Output "STEP Checking for a full JDK 21+"
Write-Output "  args: dry=$DryRun skipGhidra=$SkipGhidra jadx=$Jadx"
Write-Output "PROGRESS 40 200 500 ghidra.zip"
Write-Output "STEP JADX"
if ($env:FAKE_FAIL) { throw "simulated failure" }
Write-Output "DONE Engines installed."
"""


def wait_until_finished(timeout=60):
    deadline = time.time() + timeout
    while engine_installer.is_running() and time.time() < deadline:
        time.sleep(0.2)
    return engine_installer.status()


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.script = Path(self.directory.name) / "setup_rea_engines.ps1"
        self.script.write_text(FAKE_SCRIPT, encoding="utf-8")
        self.patch = patch.object(engine_installer, "SCRIPT", self.script)
        self.patch.start()

    def tearDown(self):
        wait_until_finished()
        self.patch.stop()
        self.directory.cleanup()

    def test_arguments_come_from_a_fixed_list(self):
        self.assertEqual(engine_installer._arguments(["ghidra", "jadx"], False), ["-Jadx"])
        self.assertEqual(engine_installer._arguments(["jadx"], True), ["-SkipGhidra", "-Jadx", "-DryRun"])
        for bad in ([], ["ida"], ["ghidra", "; rm -rf /"]):
            with self.assertRaises(ValueError):
                engine_installer.start(bad)

    def test_progress_and_success_are_reported(self):
        finished = []
        engine_installer.start(["ghidra", "jadx"], on_finish=lambda: finished.append(True))
        with self.assertRaisesRegex(RuntimeError, "already running"):
            engine_installer.start(["jadx"])
        job = wait_until_finished()
        self.assertEqual(job["exit_code"], 0, job["log"])
        self.assertEqual(job["message"], "Engines installed.")
        self.assertIn("  args: dry=False skipGhidra=False jadx=True", job["log"])
        self.assertTrue(finished)

    def test_failure_message_is_kept(self):
        with patch.dict("os.environ", {"FAKE_FAIL": "1"}):
            engine_installer.start(["jadx"])
            job = wait_until_finished()
        self.assertNotEqual(job["exit_code"], 0)
        self.assertIn("simulated failure", " ".join(job["log"]))
        self.assertTrue(job["message"])

    def test_progress_lines_are_parsed(self):
        engine_installer._handle_line("PROGRESS 40 200 500 ghidra.zip")
        self.assertEqual(engine_installer.status()["progress"], {"percent": 40, "done_mb": 200, "total_mb": 500, "file": "ghidra.zip"})


class InstallEndpointTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(web_app.app, base_url="http://127.0.0.1:8765")

    def test_install_requires_ui_header_and_valid_engines(self):
        self.assertEqual(self.client.post("/api/rea/engines/install", json={"engines": ["ghidra"]}).status_code, 403)
        with patch.object(web_app, "_rea_installed", return_value=True):
            bad = self.client.post("/api/rea/engines/install", json={"engines": ["ida"]}, headers=UI)
        self.assertEqual(bad.status_code, 400)
        self.assertIn("Choose engines", bad.json()["error"])

    def test_restart_is_refused_while_installing(self):
        from types import SimpleNamespace

        with patch.object(web_app, "SERVER", SimpleNamespace(should_exit=False)), patch.object(engine_installer, "is_running", return_value=True):
            response = self.client.post("/api/shutdown", headers=UI)
        self.assertEqual(response.status_code, 409)
        self.assertIn("installation", response.json()["error"])


class JadxDetectionTests(unittest.TestCase):
    def test_installed_jar_is_found_automatically(self):
        with tempfile.TemporaryDirectory() as directory:
            engines = Path(directory) / ".rea-engines"
            (engines / "jadx").mkdir(parents=True)
            jar = engines / "jadx" / "jadx-headless-mcp-0.7.1-all.jar"
            jar.write_bytes(b"PK")
            with patch.object(rea_engines, "ENGINES_DIR", engines), patch.object(rea_engines, "CONFIG_PATH", Path(directory) / "none.txt"):
                self.assertEqual(rea_engines.engine_env()["REA_JADX_MCP_JAR"], str(jar))


if __name__ == "__main__":
    unittest.main()
