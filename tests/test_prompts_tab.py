import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from langchain_core.messages import AIMessage
from starlette.testclient import TestClient
from test_agent_backends import ScriptedModel

import agent
import web_app

ROOT = Path(__file__).resolve().parents[1]
UI = {"x-agent-ui": "1"}


class PromptsEndpointTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(web_app.app, base_url="http://127.0.0.1:8765")
        self.target = self.client.post("/api/targets/path", json={"path": str(ROOT / "semgrep_test_eval.py")}, headers=UI).json()

    def tearDown(self):
        web_app.TARGETS.pop(self.target["id"], None)
        web_app.CONVERSATIONS.pop("prompt-test", None)

    def test_preview_for_a_target(self):
        data = self.client.get("/api/pipeline", params={"target_id": self.target["id"], "backend": "static"}).json()
        self.assertEqual(data["mode"], "preview")
        self.assertIn("false-positive-review", data["prompt"])
        self.assertIn("report-generation", data["prompt"])
        self.assertEqual([s["id"] for s in data["stages"]], ["request", "discovery", "selection", "prompt", "model", "loop", "guard", "scanners", "results"])
        selection = next(s for s in data["stages"] if s["id"] == "selection")
        self.assertTrue(any("Cppcheck" in line for line in selection["details"]))  # explains what was left out
        self.assertEqual(data["stats"]["characters"], len(data["prompt"]))
        self.assertEqual({t["name"] for t in data["tools"]},
                         {"run_semgrep", "run_ruff", "run_lizard", "list_skills", "load_skill"})

    def test_off_preview_keeps_all_analysis_tools_and_limits(self):
        for backend in ("static", "rea", "combined"):
            params = {"target_id": self.target["id"], "backend": backend}
            with patch.object(web_app, "_rea_installed", return_value=False):
                auto = self.client.get("/api/pipeline", params=params).json()
                off = self.client.get("/api/pipeline", params={**params, "skills_mode": "off"}).json()
            self.assertEqual(auto["skills_mode"], "auto")
            self.assertEqual(off["skills_mode"], "off")
            self.assertEqual(off["stats"]["max_tool_rounds"], auto["stats"]["max_tool_rounds"])
            self.assertNotIn("skills", [s["id"] for s in off["sections"]])
            self.assertEqual(off["tools"], [t for t in auto["tools"] if t["name"] not in agent.audit_skills.HELPERS])
        bad = self.client.get("/api/pipeline", params={**params, "skills_mode": "typo"})
        self.assertEqual(bad.status_code, 400)

    def test_off_applies_to_analysis_followups_and_explicit_plan_guides(self):
        message = "$python-analysis Run a full security analysis"
        model = ScriptedModel(replies=[AIMessage(content="Review the input.") for _ in range(3)])
        with (
            patch.object(agent, "load_model_config", return_value={"model": "offline"}),
            patch.object(agent, "attach_scanner_backend", return_value={}),
            patch.object(agent, "build_chat_model", return_value=model),
        ):
            request = {"target_id": self.target["id"], "skills_mode": "off", "message": message}
            invalid = self.client.post("/api/chat", json={**request, "skills_mode": "bad"}, headers=UI)
            self.assertEqual(invalid.status_code, 400)
            for index in range(3):
                response = self.client.post("/api/chat", json=request, headers=UI)
                self.assertEqual(response.status_code, 200)
                self.assertNotIn("event: error", response.text)
                self.assertNotIn("event: skills", response.text)
                if index == 0:
                    conv = next(c for c in web_app.CONVERSATIONS.values() if c.target_id == self.target["id"])
                    self.addCleanup(web_app.CONVERSATIONS.pop, conv.id, None)
                self.assertEqual(conv.summary()["skills_mode"], "off")
                self.assertNotIn("python-analysis", conv.last_prompt["prompt"])
                self.assertNotIn("report-generation", conv.last_prompt["prompt"])
                self.assertEqual({t["name"] for t in conv.last_prompt["tools"]}, {"run_semgrep", "run_lizard", "run_ruff"})
                request = {"conversation_id": conv.id, "message": message}
                if index == 1:
                    request["plan"] = "draft"
            self.assertTrue(conv.last_prompt["planning"])
            changed = self.client.post("/api/chat", json={**request, "skills_mode": "auto"}, headers=UI)
            self.assertEqual(changed.status_code, 400)

    def test_conversation_shows_what_was_sent_and_the_trace(self):
        sent = {"prompt": "EXACT PROMPT", "sections": [{"id": "core", "title": "Core rules", "source": "x", "text": "EXACT PROMPT", "separator": ""}],
                "tools": [{"name": "run_ruff", "description": "d", "schema": {}, "kind": "scanner"}], "at": time.time()}
        web_app.CONVERSATIONS["prompt-test"] = web_app.Conversation(
            "prompt-test", self.target["id"], "static", "t", time.time(), last_prompt=sent,
            events=[{"type": "user", "text": "scan"}, {"type": "tool_call", "id": "1", "name": "run_ruff", "args": {}}, {"type": "context", "tokens": 5}])
        data = self.client.get("/api/pipeline", params={"conversation_id": "prompt-test"}).json()
        self.assertEqual(data["mode"], "sent")
        self.assertEqual(data["prompt"], "EXACT PROMPT")
        self.assertEqual([e["type"] for e in data["conversation"]["trace"]], ["user", "tool_call"])

    def test_requires_a_target(self):
        self.assertEqual(self.client.get("/api/pipeline").status_code, 404)
        self.assertEqual(self.client.get("/api/pipeline", params={"target_id": self.target["id"], "backend": "bogus"}).status_code, 400)


class RequestedGuideTests(unittest.IsolatedAsyncioTestCase):
    async def test_sent_prompt_and_tools_match_model_after_directives(self):
        prompts = []
        bound = []

        class Recorder(ScriptedModel):
            def bind_tools(self, tools, **kwargs):
                bound.extend(tools)
                return self

            def _generate(self, messages, stop=None, run_manager=None, **kwargs):
                prompts.append(messages[0].content)
                return super()._generate(messages, stop, run_manager, **kwargs)

        model = Recorder(replies=[AIMessage(content="No scans requested.")])
        conversation = web_app.Conversation("test", "target", "static", "Test", time.time())
        target = SimpleNamespace(path=ROOT / "semgrep_test_eval.py")
        with (
            patch.dict(web_app.TARGETS, {"target": target}),
            patch.object(agent, "load_model_config", return_value={}),
            patch.object(agent, "attach_scanner_backend", return_value={}),
            patch.object(agent, "build_chat_model", return_value=model),
        ):
            errors = []
            await web_app._run_turn(
                conversation, "-$python-analysis $complexity-analysis Explain metrics",
                lambda event, data: errors.append(data) if event == "error" else None,
            )
        self.assertFalse(errors)
        sent = conversation.last_prompt
        self.assertEqual(prompts, [sent["prompt"]])
        self.assertEqual("".join(s["separator"] + s["text"] for s in sent["sections"]), sent["prompt"])
        self.assertIn("Optional guidance (complexity-analysis)", sent["prompt"])
        self.assertIn("false-positive-review", sent["prompt"])
        self.assertIn("report-generation", sent["prompt"])
        self.assertEqual(sent["tools"], agent.tool_views(bound))
        loader = next(t for t in bound if t.name == "load_skill")
        self.assertNotIn("python-analysis", loader.description)
        self.assertIn("run_ruff", {t.name for t in bound})


class StaleServerTests(unittest.TestCase):
    def test_version_reports_whether_disk_code_changed(self):
        client = TestClient(web_app.app, base_url="http://127.0.0.1:8765")
        web_app._DISK_BUILD.clear()
        self.assertFalse(client.get("/api/version").json()["stale"])
        web_app._DISK_BUILD.clear()
        with patch.object(web_app, "_build_id", return_value="changed-on-disk"):
            data = client.get("/api/version").json()
        web_app._DISK_BUILD.clear()
        self.assertTrue(data["stale"])
        self.assertEqual(data["disk_build"], "changed-on-disk")


if __name__ == "__main__":
    unittest.main()
