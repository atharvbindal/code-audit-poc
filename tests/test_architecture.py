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

    def test_skills_are_shown_grouped_from_the_bundled_catalog(self):
        import audit_skills

        skills = nodes(build())["skills"]
        self.assertEqual(skills["status"], {"state": "ok", "text": f"{len(audit_skills.CATALOG)} guides loaded"})
        listed = [item.split(":")[0] for child in skills["children"] for item in child["items"]]
        self.assertEqual(sorted(listed), sorted(g.name for g in audit_skills.CATALOG))      # every guide, once
        self.assertEqual([c["title"].split(" (")[0] for c in skills["children"]],
                         ["Automatically included", "File-type triggered", "Model-selected: Static scanners",
                          "Model-selected: REA", "Model-selected: Shared workflows"])
        self.assertEqual([item.split(":")[0] for item in skills["children"][0]["items"]], list(audit_skills.AUTOMATIC))
        self.assertTrue(any("$name" in line for line in skills["details"]))

    def test_an_invalid_guide_is_reported_as_skipped(self):
        import audit_skills

        with patch.object(audit_skills, "CATALOG", audit_skills.CATALOG[1:]):
            status = nodes(build())["skills"]["status"]
        self.assertEqual(status["state"], "missing")
        self.assertIn("1 skipped", status["text"])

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
