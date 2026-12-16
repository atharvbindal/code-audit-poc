import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from starlette.testclient import TestClient

import tool_catalog
import web_app
from tools import ALL_TOOLS

UI = {"x-agent-ui": "1"}


class CatalogTests(unittest.TestCase):
    def test_catalog_matches_the_registered_tools(self):
        catalog = tool_catalog.build_catalog()
        names = [tool["name"] for tool in catalog["tools"]]
        self.assertEqual(names[:len(ALL_TOOLS)], [spec.name for spec in ALL_TOOLS])
        self.assertEqual(names[len(ALL_TOOLS):], ["list_repo_files", "rea"])
        for tool in catalog["tools"]:
            self.assertTrue(tool["title"] and tool["purpose"] and tool["examples"], tool["name"])

    def test_catalog_lists_every_skill_for_the_panel(self):
        import audit_skills

        skills = tool_catalog.build_catalog()["skills"]
        self.assertEqual(sorted(s["name"] for s in skills), sorted(g.name for g in audit_skills.CATALOG))
        categories = [s["category"] for s in skills]
        self.assertEqual(categories, sorted(categories, key=audit_skills.CATEGORIES.index))     # contiguous, in order
        named = lambda category: [s["name"] for s in skills if s["category"] == category]
        self.assertEqual(named(audit_skills.AUTOMATICALLY), list(audit_skills.AUTOMATIC))
        self.assertEqual(sorted(named(audit_skills.FILE_TYPE)), sorted(audit_skills.FILE_GUIDES))
        self.assertEqual(len(named(audit_skills.MODEL_SELECTED)),
                         len(skills) - len(audit_skills.AUTOMATIC) - len(audit_skills.FILE_GUIDES))
        groups = [s["group"] for s in skills if s["category"] == audit_skills.MODEL_SELECTED]
        self.assertEqual(groups, sorted(groups, key=["Static scanners", "REA", "Shared workflows"].index))
        for skill in skills:
            self.assertTrue(skill["description"] and skill["backends"], skill)
            self.assertIn(skill["group"], {"Static scanners", "REA", "Shared workflows"})
            self.assertNotIn("body", skill)                       # the panel shows summaries, not guide text

    def test_options_come_from_the_model_facing_schema(self):
        semgrep = next(t for t in tool_catalog.build_catalog()["tools"] if t["name"] == "run_semgrep")
        options = {option["name"]: option for option in semgrep["options"]}
        self.assertEqual(set(options), {"preset", "custom_rule_yaml", "paths"})  # never the injected config
        self.assertEqual(options["preset"]["choices"], ["auto", "p/security-audit", "p/owasp-top-ten", "p/secrets"])
        self.assertTrue(options["paths"]["repo_only"])

    def test_missing_scanner_is_reported(self):
        with patch.object(tool_catalog, "_installed", lambda name: name != "cppcheck"):
            tools = {t["name"]: t for t in tool_catalog.build_catalog()["tools"]}
        self.assertFalse(tools["run_cppcheck"]["available"])
        self.assertIn("cppcheck was not found", tools["run_cppcheck"]["availability"])
        self.assertTrue(tools["run_ruff"]["available"])


class ToolsEndpointTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(web_app.app, base_url="http://127.0.0.1:8765")
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name).resolve()

    def tearDown(self):
        self.directory.cleanup()

    def fits(self, target_id):
        data = self.client.get("/api/tools", params={"target_id": target_id}).json()
        return {tool["name"]: tool["applies"] for tool in data["tools"]}, data

    def test_marks_which_tools_fit_a_single_file(self):
        source = self.root / "app.py"
        source.write_text("print(1)\n", encoding="utf-8")
        target = self.client.post("/api/targets/path", json={"path": str(source)}, headers=UI).json()
        fits, data = self.fits(target["id"])
        self.assertEqual(data["target"]["name"], "app.py")
        self.assertEqual(fits, {"run_semgrep": True, "run_lizard": True, "run_ruff": True,
                                "run_cppcheck": False, "list_repo_files": False, "rea": None})
        web_app.TARGETS.pop(target["id"], None)

    def test_marks_which_tools_fit_a_project(self):
        (self.root / "lib").mkdir()
        (self.root / "lib" / "a.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
        (self.root / "deploy.yaml").write_text("a: 1\n", encoding="utf-8")
        target = self.client.post("/api/targets/path", json={"path": str(self.root)}, headers=UI).json()
        fits, data = self.fits(target["id"])
        self.assertEqual(fits["run_cppcheck"], True)
        self.assertEqual(fits["run_ruff"], False)
        self.assertEqual(fits["list_repo_files"], True)
        notes = {tool["name"]: tool["applies_note"] for tool in data["tools"]}
        self.assertEqual(notes["run_semgrep"], "2 files in this project")
        web_app.TARGETS.pop(target["id"], None)

    def test_without_a_target_nothing_is_marked(self):
        data = self.client.get("/api/tools").json()
        self.assertIsNone(data["target"])
        self.assertTrue(all(tool["applies"] is None for tool in data["tools"]))


if __name__ == "__main__":
    unittest.main()
