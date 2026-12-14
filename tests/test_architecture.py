import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from starlette.testclient import TestClient

import architecture
import model_config
import tool_catalog
import web_app

ROOT = Path(__file__).resolve().parents[1]


def build():
    return architecture.build(approval_timeout=300, rea_installed=True)


def nodes(data):
    return {node["id"]: node for layer in data["layers"] for node in layer["nodes"]}


class ArchitectureTests(unittest.TestCase):
    def test_layers_follow_the_request_path(self):
        data = build()
        self.assertEqual([layer["id"] for layer in data["layers"]], ["ui", "server", "agent", "guard", "providers", "output"])
        self.assertIsNone(data["layers"][-1]["connector"])
        self.assertTrue(all(layer["connector"] for layer in data["layers"][:-1]))
        for node in nodes(data).values():
            self.assertTrue(node["title"] and node["summary"] and node["details"] and node["files"], node["id"])
            self.assertIn(node["status"]["state"], {"ok", "missing", "info"})

    def test_every_file_it_names_exists(self):
        for node in nodes(build()).values():
            for reference in node["files"]:
                path = reference.split(" (")[0].rstrip("/")
                self.assertTrue((ROOT / path).exists(), f"{node['id']}: {reference}")

    def test_status_reflects_this_pc(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(model_config, "CONFIG_PATH", Path(directory) / "none.txt"):
            self.assertEqual(nodes(build())["model"]["status"]["state"], "missing")
        with patch.object(tool_catalog, "_installed", lambda name: name != "cppcheck"):
            scanners = nodes(build())["scanner_mcp"]
        self.assertEqual(scanners["status"]["state"], "missing")
        states = {child["title"]: child["status"]["state"] for child in scanners["children"]}
        self.assertEqual(states["Cppcheck"], "missing")
        self.assertEqual(states["Semgrep"], "ok")
        rea = nodes(architecture.build(approval_timeout=300, rea_installed=False))["rea"]
        self.assertIn("setup_rea.ps1", rea["status"]["text"])
        self.assertEqual([child["title"] for child in rea["children"]], ["Ghidra", "JADX", "IDA Pro", "Rizin"])

    def test_endpoint(self):
        client = TestClient(web_app.app, base_url="http://127.0.0.1:8765")
        data = client.get("/api/architecture").json()
        self.assertIn("12 tool rounds per message with the scanners and 20 with REA", " ".join(nodes(data)["loop"]["details"]))


if __name__ == "__main__":
    unittest.main()
