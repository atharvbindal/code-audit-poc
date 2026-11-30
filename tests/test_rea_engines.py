import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from starlette.testclient import TestClient

import rea_backend
import rea_engines
import tool_catalog
import web_app

UI = {"x-agent-ui": "1"}


def fake_ghidra(folder: Path, version: str = "12.1.4") -> Path:
    install = folder / f"ghidra_{version}_PUBLIC"
    (install / "Ghidra").mkdir(parents=True)
    (install / "Ghidra" / "application.properties").write_text(f"application.name=Ghidra\napplication.version={version}\n", encoding="utf-8")
    return install


def fake_jdk(folder: Path) -> Path:
    jdk = folder / "jdk-21"
    jdk.mkdir()
    (jdk / "release").write_text('JAVA_VERSION="21.0.12"\n', encoding="utf-8")
    return jdk


class EngineSettingsTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name).resolve()
        self.config = self.root / "rea_engines.txt"
        self.engines = self.root / ".rea-engines"
        self.patches = [patch.object(rea_engines, "CONFIG_PATH", self.config), patch.object(rea_engines, "ENGINES_DIR", self.engines),
                        patch.object(rea_engines, "_detect_rizin", lambda: None)]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in self.patches:
            item.stop()
        self.directory.cleanup()

    def test_save_read_and_validation(self):
        ghidra = fake_ghidra(self.root)
        saved = rea_engines.save_settings({"GHIDRA_INSTALL_DIR": str(ghidra), "REA_ANALYSIS_PROVIDER": "ghidra", "REA_RIZIN_COMMAND": ""})
        self.assertEqual(saved, {"GHIDRA_INSTALL_DIR": str(ghidra), "REA_ANALYSIS_PROVIDER": "ghidra"})
        for bad, message in (({"GHIDRA_INSTALL_DIR": "relative\\ghidra"}, "absolute"), ({"REA_ANALYSIS_PROVIDER": "radare"}, "Preferred engine"),
                             ({"JAVA_HOME": "C:\\x\nEVIL=1"}, "line breaks"), ({"PATH": "C:\\x"}, "Unknown setting"),
                             ({"REA_GHIDRA_STARTUP_TIMEOUT_MS": "-5"}, "timeout")):
            with self.assertRaisesRegex(ValueError, message):
                rea_engines.save_settings(bad)
        self.assertEqual(rea_engines.read_settings()["REA_ANALYSIS_PROVIDER"], "ghidra")  # failed saves change nothing

    def test_engines_in_project_folder_are_detected_and_settings_win(self):
        detected = fake_ghidra(self.engines)
        self.assertEqual(rea_engines.engine_env()["GHIDRA_INSTALL_DIR"], str(detected))
        (self.engines / "ida-pro-mcp.json").write_text('{"mcpServers": {"ida-pro-mcp": {"command": "x"}}}', encoding="utf-8")
        self.assertTrue(rea_engines.engine_env()["REA_IDA_MCP_CONFIG"].endswith("ida-pro-mcp.json"))
        other = fake_ghidra(self.root / "custom")
        rea_engines.save_settings({"GHIDRA_INSTALL_DIR": str(other)})
        self.assertEqual(rea_engines.engine_env()["GHIDRA_INSTALL_DIR"], str(other))

    def test_status_explains_each_problem(self):
        status = lambda: {row["id"]: row for row in rea_engines.local_status()}  # noqa: E731
        self.assertEqual(status()["ghidra"]["state"], "missing")
        rea_engines.save_settings({"GHIDRA_INSTALL_DIR": str(fake_ghidra(self.root, "11.3.2"))})
        self.assertIn("expects Ghidra 12.1", status()["ghidra"]["detail"])
        rea_engines.save_settings({"GHIDRA_INSTALL_DIR": str(fake_ghidra(self.root / "b")), "JAVA_HOME": str(self.root / "no-jdk")})
        with patch.dict("os.environ", {"JAVA_HOME": ""}):
            self.assertIn("no full JDK", status()["ghidra"]["detail"])
        rea_engines.save_settings({"GHIDRA_INSTALL_DIR": str(fake_ghidra(self.root / "c")), "JAVA_HOME": str(fake_jdk(self.root))})
        self.assertEqual(status()["ghidra"]["state"], "configured")
        self.assertEqual(status()["ghidra"]["detail"], "Ghidra 12.1.4 with JDK 21.0.12.")
        self.assertIn("Ghidra", rea_engines.guide_line())

    def test_guide_line_without_engines_says_decompilation_is_unavailable(self):
        self.assertIn("No native decompiler is configured", rea_engines.guide_line())


class ReaLaunchTests(unittest.IsolatedAsyncioTestCase):
    async def test_engine_settings_reach_the_rea_process(self):
        captured = {}

        def fake_stdio(params):
            captured["env"] = params.env
            raise RuntimeError("stop before launching")

        with patch.object(rea_engines, "engine_env", return_value={"GHIDRA_INSTALL_DIR": "C:\\engines\\ghidra"}), \
             patch.object(rea_backend, "_launch_paths", return_value=(Path("node.exe"), Path("a/b/c/d/rea.mjs"))), \
             patch("mcp.client.stdio.stdio_client", fake_stdio):
            with self.assertRaisesRegex(RuntimeError, "stop before launching"):
                async with rea_backend.connect_rea():
                    pass
        self.assertEqual(captured["env"]["GHIDRA_INSTALL_DIR"], "C:\\engines\\ghidra")

    async def test_real_rea_sees_the_configured_ghidra_folder(self):
        try:
            rea_backend._launch_paths(rea_backend._project_root())
        except ValueError:
            self.skipTest("REA is not installed")
        with tempfile.TemporaryDirectory() as directory:
            ghidra = fake_ghidra(Path(directory))  # properties only: REA must notice the missing launchers
            with patch.object(rea_engines, "engine_env", return_value={"GHIDRA_INSTALL_DIR": str(ghidra)}):
                readiness = await rea_engines.rea_readiness(force=True)
        rea_engines.clear_readiness_cache()
        self.assertTrue(readiness["ok"], readiness)
        ghidra_row = next(p for p in readiness["providers"] if p["id"] == "ghidra")
        self.assertEqual(ghidra_row["status"], "unavailable")
        self.assertNotEqual(ghidra_row["code"], "not_configured")  # the folder reached REA and was inspected


class EngineEndpointTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.config = Path(self.directory.name) / "rea_engines.txt"
        self.patch = patch.object(rea_engines, "CONFIG_PATH", self.config)
        self.patch.start()
        self.client = TestClient(web_app.app, base_url="http://127.0.0.1:8765")

    def tearDown(self):
        self.patch.stop()
        self.directory.cleanup()

    def test_read_save_and_reject(self):
        data = self.client.get("/api/rea/engines").json()
        self.assertEqual({row["id"] for row in data["engines"]}, {"ghidra", "ida", "rizin", "objdump", "jadx"})
        self.assertEqual(self.client.post("/api/rea/engines", json={"settings": {"REA_ANALYSIS_PROVIDER": "ida"}}).status_code, 403)
        saved = self.client.post("/api/rea/engines", json={"settings": {"REA_ANALYSIS_PROVIDER": "ida"}}, headers=UI)
        self.assertEqual(saved.status_code, 200)
        self.assertEqual(saved.json()["settings"]["REA_ANALYSIS_PROVIDER"], "ida")
        bad = self.client.post("/api/rea/engines", json={"settings": {"GHIDRA_INSTALL_DIR": "ghidra"}}, headers=UI)
        self.assertEqual(bad.status_code, 400)

    def test_tools_panel_lists_engines_on_the_rea_card(self):
        rea = next(tool for tool in tool_catalog.build_catalog()["tools"] if tool["name"] == "rea")
        self.assertEqual([engine["id"] for engine in rea["engines"]], ["ghidra", "ida", "rizin", "objdump", "jadx"])
        self.assertTrue(any("Decompile" in example for example in rea["examples"]))


if __name__ == "__main__":
    unittest.main()
