"""Which skills a turn used is visible: guides in the prompt and every load_skill call."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from starlette.testclient import TestClient

import agent
import audit_skills
import model_config
import web_app

UI = {"x-agent-ui": "1"}
ROOT = Path(__file__).resolve().parents[1]


class LoadsASkill(BaseChatModel):
    """Loads complexity-analysis, then answers."""

    @property
    def _llm_type(self):
        return "loads-a-skill"

    def bind_tools(self, tools, **kwargs):
        return self

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        if any(m.type == "tool" for m in messages):
            message = AIMessage(content="Done.")
        else:
            message = AIMessage(content="", tool_calls=[{"name": "load_skill", "args": {"name": "complexity-analysis"},
                                                         "id": "skill1"}])
        return ChatResult(generations=[ChatGeneration(message=message)])


class SkillVisibilityTests(unittest.TestCase):
    def setUp(self):
        specs, _ = agent.scanner_specs_for(ROOT / "agent.py", "static")
        self.tools = agent.preview_tools(specs, ROOT / "agent.py", "static")

    def test_choose_names_each_guide_in_the_prompt_and_why(self):
        selection = audit_skills.choose("static", self.tools, "$complexity-analysis Rank functions", analysis=True)
        self.assertEqual(selection.included, [{"name": "false-positive-review", "how": "automatic"},
                                              {"name": "report-generation", "how": "automatic"},
                                              {"name": "python-analysis", "how": "automatic"},
                                              {"name": "complexity-analysis", "how": "requested"}])
        for item in selection.included:                      # the list matches the prompt text exactly
            self.assertIn(item["name"], selection.text)
        hidden = audit_skills.choose("static", self.tools, "-$false-positive-review Summarize", analysis=True)
        self.assertNotIn("false-positive-review", [item["name"] for item in hidden.included])
        self.assertEqual(audit_skills.select("static", self.tools, "", analysis=True),
                         tuple(audit_skills.choose("static", self.tools, "", analysis=True)[:2]))

    def test_multi_python_folder_includes_the_guide_once_and_respects_exclusions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for filename in ("one.py", "other.yaml", "two.pyi"):
                (root / filename).write_text("value = 1\n", encoding="utf-8")
            specs, summary = agent.scanner_specs_for(root, "static")
            tools = agent.preview_tools(specs, root, "static")
            counts = summary["languages"]
            self.assertEqual(counts["python"], 2)
            for backend in ("static", "combined"):
                selection = audit_skills.choose(backend, tools, analysis=True, languages=counts)
                self.assertIn({"name": "python-analysis", "how": "automatic"}, selection.included)
                self.assertEqual(selection.text.count("# Python\n"), 1)
                excluded = audit_skills.choose(backend, tools, "-$python-analysis", analysis=True, languages=counts)
                self.assertNotIn("python-analysis", excluded.guides)
                self.assertNotIn("# Python\n", excluded.text)
            self.assertFalse(audit_skills.choose("static", tools, languages=counts).included)
            self.assertNotIn("# Python\n", audit_skills.choose("rea", tools, analysis=True, languages=counts).text)
            single = audit_skills.choose("static", tools, analysis=True, languages={"python": 1})
            self.assertIn("# Python\n", single.text)
            self.assertIn("python-analysis", single.guides)

    def test_loaded_skills_are_read_from_tool_calls(self):
        message = AIMessage(content="", tool_calls=[{"name": "load_skill", "args": {"name": "a"}, "id": "1"},
                                                    {"name": "run_ruff", "args": {}, "id": "2"}])
        self.assertEqual(agent.loaded_skills(message), ["a"])
        self.assertEqual(agent.loaded_skills(AIMessage(content="x")), [])

    def test_web_turn_reports_prompt_skills_and_each_load(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        model = LoadsASkill()
        for item in (patch.object(model_config, "CONFIG_PATH", Path(directory.name) / "openai_config.txt"),
                     patch.object(agent, "build_chat_model", lambda cfg: model)):
            item.start()
            self.addCleanup(item.stop)
        model_config.save_model_config("http://localhost:1/v1", "fixture", "")
        client = TestClient(web_app.app, base_url="http://127.0.0.1:8765")
        target = client.post("/api/targets/path", json={"path": str(ROOT / "semgrep_test_eval.py")}, headers=UI).json()

        events, kind = [], None
        body = {"message": "Rank the longest functions", "target_id": target["id"], "backend": "static"}
        with client.stream("POST", "/api/chat", json=body, headers=UI) as response:
            for line in response.iter_lines():
                if line.startswith("event:"):
                    kind = line[6:].strip()
                elif line.startswith("data:") and kind:
                    events.append((kind, json.loads(line[5:])))

        skills = [data["skills"] for k, data in events if k == "skills"]
        self.assertEqual(len(skills), 1, events)
        self.assertEqual({s["how"] for s in skills[0]}, {"automatic"})
        loads = [data for k, data in events if k == "tool_call" and data["name"] == "load_skill"]
        self.assertEqual([call["args"] for call in loads], [{"name": "complexity-analysis"}], events)
        result = next(data for k, data in events if k == "tool_result" and data["name"] == "load_skill")
        self.assertIn("Optional guidance (complexity-analysis)", result["content"])   # what the card expands to

        conversation = web_app.CONVERSATIONS[dict(events)["conversation"]["id"]]
        self.assertTrue(any(e["type"] == "skills" for e in conversation.events))       # shown again on replay
        web_app.CONVERSATIONS.pop(conversation.id, None)
        web_app.TARGETS.pop(target["id"], None)


if __name__ == "__main__":
    unittest.main()
