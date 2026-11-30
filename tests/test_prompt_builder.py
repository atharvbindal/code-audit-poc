import tempfile
import unittest
from pathlib import Path

import agent
import web_app

ROOT = Path(__file__).resolve().parents[1]


class PromptBuilderTests(unittest.TestCase):
    def test_sections_join_to_the_exact_prompt(self):
        target = ROOT / "semgrep_test_eval.py"
        for backend in ("static", "combined"):
            specs, summary = agent.scanner_specs_for(target, backend)
            prompt, sections = agent.build_system_prompt(target, backend, specs, summary, report_format=web_app.WEB_FORMAT)
            self.assertEqual(prompt, "".join(s["separator"] + s["text"] for s in sections))
            self.assertTrue(prompt.startswith(agent.STATIC_CORE))
            titles = [s["title"] for s in sections]
            self.assertIn("Tool card: run_ruff", titles)
            self.assertIn("Report format", titles)
            self.assertEqual("REA guide" in titles, backend == "combined")

    def test_model_never_sees_a_target_path_argument(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            (project / "a.py").write_text("print(1)\n", encoding="utf-8")
            specs, _ = agent.scanner_specs_for(project, "combined")
            tools = agent.model_tool_views(specs, project, "combined")
        names = [tool["name"] for tool in tools]
        self.assertIn("list_repo_files", names)
        self.assertIn("rea_call_tool", names)
        for tool in tools:
            properties = tool["schema"].get("properties", {})
            self.assertNotIn("path", properties, tool["name"])
            self.assertNotIn("config", properties, tool["name"])
            self.assertTrue(tool["description"])


if __name__ == "__main__":
    unittest.main()
