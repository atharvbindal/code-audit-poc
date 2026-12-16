import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, patch

import httpx
import openai

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from starlette.testclient import TestClient

import agent
import model_config
import planning
import rea_backend
from test_rea_backend import definition
import web_app

UI = {"x-agent-ui": "1"}
ROOT = Path(__file__).resolve().parents[1]


class Planner(BaseChatModel):
    """Answers with a plan, and also tries to call a tool, as some models do despite tool_choice "none"."""
    bound: list = []
    seen: list = []

    @property
    def _llm_type(self):
        return "planner"

    def bind_tools(self, tools, **kwargs):
        self.bound.append(([getattr(t, "name", "") for t in tools], kwargs))
        return self

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        self.seen.append(messages)
        message = AIMessage(content="1. Run Semgrep on the file.",
                            tool_calls=[{"name": "run_semgrep", "args": {"path": "x.py"}, "id": "never-run"}])
        return ChatResult(generations=[ChatGeneration(message=message)])


class PlanModeTests(unittest.TestCase):
    def test_tool_calls_in_a_plan_become_steps(self):
        plan = planning.steps_from_calls("Here is the plan.", [{"name": "run_ruff", "args": {"path": "a.py"}}])
        self.assertEqual(plan, 'Here is the plan.\n1. `run_ruff` {"path": "a.py"}')
        self.assertEqual(planning.steps_from_calls("", []), "")

    def test_each_step_is_worded_in_one_place(self):
        self.assertEqual(planning.request_text("draft", "find bugs", ""), "find bugs")
        self.assertTrue(planning.request_text("run", "", "1. a").startswith("Run this plan."))
        self.assertIn("What to change: skip ruff", planning.request_text("revise", "skip ruff", "1. a"))
        self.assertEqual(planning.shown_text("run", ""), "Run the plan.")
        self.assertEqual(planning.shown_text("revise", "skip ruff"), "skip ruff")

    def _draft_with(self, error):
        calls = []

        class Strict(Planner):
            def bind_tools(self, tools, **kwargs):
                class Bound:
                    async def ainvoke(self, messages):
                        calls.append("bound")
                        raise error
                return Bound()

            def _generate(self, messages, stop=None, run_manager=None, **kwargs):
                calls.append("plain")
                return super()._generate(messages, stop, run_manager, **kwargs)

        turn = agent.Turn([HumanMessage(content="x")], 1)
        with patch.object(agent, "build_chat_model", lambda cfg: Strict(bound=[], seen=[])):
            async def go():
                return [event async for event in planning.plan_turn(
                    turn, model_cfg={}, specs=agent.scanner_specs_for(ROOT / "semgrep_test_eval.py", "static")[0],
                    system_prompt="s", history=[], backend="static", target=ROOT / "semgrep_test_eval.py")]
            events = asyncio.run(go())
        return turn, events, calls

    def test_only_a_rejected_tool_choice_falls_back(self):
        request = httpx.Request("POST", "http://localhost:1/v1/chat/completions")
        rejected = openai.BadRequestError("tool_choice none unsupported", response=httpx.Response(400, request=request), body=None)
        turn, events, calls = self._draft_with(rejected)
        self.assertEqual(calls, ["bound", "plain"])
        self.assertIn("plan", [kind for kind, _ in events])

        self.assertEqual([data[1] for event, data in events if event == "plan_request"][-1], [])
        too_long = openai.BadRequestError("context length exceeded", response=httpx.Response(400, request=request),
                                          body={"code": "context_length_exceeded", "param": "messages"})
        turn, events, calls = self._draft_with(too_long)
        self.assertEqual(calls, ["bound"])
        self.assertIs(turn.error, too_long)

        denied = openai.AuthenticationError("bad key", response=httpx.Response(401, request=request), body=None)
        turn, events, calls = self._draft_with(denied)
        self.assertEqual(calls, ["bound"])                          # not retried
        self.assertIsInstance(turn.error, openai.AuthenticationError)
        self.assertNotIn("plan", [kind for kind, _ in events])

    def test_plan_uses_live_catalog_and_closes_it_before_model_invocation(self):
        session = AsyncMock()
        backend = rea_backend.ReaBackend(session, [definition("inspect_metadata", readonly=True),
                                                  definition("analyze_javascript_application", readonly=True),
                                                  definition("set_comment", destructive=True)], {}, target="sample.js")
        active = []

        @asynccontextmanager
        async def connect(target):
            active.append(target)
            try:
                yield backend
            finally:
                active.clear()

        async def go():
            turn = agent.Turn([HumanMessage(content="Describe the selected file.")], 20)
            events = []
            async for kind, data in planning.plan_turn(turn, model_cfg={}, specs=[], system_prompt="test", history=[],
                                                       backend="rea", target=Path("sample.js")):
                if kind == "plan_request":
                    self.assertFalse(active)
                    events.append(agent.tool_views(data[1]))
            self.assertTrue(turn.completed, turn.error)
            return events

        with patch.object(rea_backend, "connect_rea", connect), patch.object(agent, "build_chat_model", return_value=Planner()):
            views, = asyncio.run(go())
        self.assertEqual(views, agent.tool_views(backend.langchain_tools()))
        generic = next(t for t in views if t["name"] == "rea_call_tool")
        self.assertIn("rea_analyze_javascript_application", [v["name"] for v in views])
        self.assertEqual(generic["schema"]["properties"]["name"]["enum"], sorted(backend.definitions))
        session.call_tool.assert_not_awaited()

    def test_plan_turn_drafts_a_plan_without_running_tools(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        model = Planner(bound=[], seen=[])

        def must_not_run(*args, **kwargs):
            raise AssertionError("a plan turn must not start tools")

        patches = [
            patch.object(model_config, "CONFIG_PATH", Path(directory.name) / "openai_config.txt"),
            patch.object(agent, "build_chat_model", lambda cfg: model),
            patch.object(agent, "build_agent_executor", must_not_run),
            patch.object(agent, "attach_scanner_backend", must_not_run),   # no scanner server for a plan
        ]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)
        model_config.save_model_config("http://localhost:1/v1", "fixture", "")
        client = TestClient(web_app.app, base_url="http://127.0.0.1:8765")
        target = client.post("/api/targets/path", json={"path": str(ROOT / "semgrep_test_eval.py")}, headers=UI).json()

        def turn(body):
            found, kind = [], None
            with client.stream("POST", "/api/chat", json=body, headers=UI) as response:
                for line in response.iter_lines():
                    if line.startswith("event:"):
                        kind = line[6:].strip()
                    elif line.startswith("data:") and kind:
                        found.append((kind, json.loads(line[5:])))
            return found

        events = turn({"message": "$python-analysis Review this source with Semgrep", "target_id": target["id"], "backend": "static", "plan": "draft"})
        kinds = [k for k, _ in events]
        self.assertIn("plan", kinds, events)
        self.assertNotIn("tool_call", kinds)
        self.assertNotIn("error", kinds)
        plan = dict(events)["plan"]["text"]
        self.assertIn("Run Semgrep", plan)
        self.assertIn("`run_semgrep`", plan)                       # the attempted call is shown as a step

        names, kwargs = model.bound[0]
        self.assertEqual(kwargs.get("tool_choice"), "none")       # the model sees the real tools ...
        self.assertIn("Optional guidance (python-analysis)", model.seen[0][0].content)
        self.assertNotIn("load_skill", names)
        self.assertTrue(any(name.startswith("run_") for name in names))
        self.assertIn("Plan mode", model.seen[0][0].content)      # ... and the plan instructions

        conversation_id = dict(events)["conversation"]["id"]
        history = web_app.CONVERSATIONS[conversation_id].history
        self.assertEqual([m.type for m in history], ["human", "ai"])
        self.assertFalse(history[-1].tool_calls)                    # nothing left to execute
        self.assertTrue(any(e["type"] == "plan" for e in web_app.CONVERSATIONS[conversation_id].events))  # replayable

        view = client.get("/api/pipeline", params={"conversation_id": conversation_id}).json()
        self.assertEqual(view["prompt"], model.seen[0][0].content)
        self.assertEqual(view["prompt"], "".join(s["separator"] + s["text"] for s in view["sections"]))
        self.assertEqual(view["stats"]["max_tool_rounds"], 0)
        self.assertIn("plan", [e["type"] for e in view["conversation"]["trace"]])
        plan_id = dict(events)["plan"]["id"]
        revised = turn({"message": "skip ruff", "conversation_id": conversation_id, "plan": "revise", "plan_id": plan_id,
                        "plan_text": "1. run_semgrep\n2. run_ruff"})
        self.assertIn("plan", [k for k, _ in revised], revised)
        self.assertNotIn("Optional guidance", model.seen[-1][0].content)
        self.assertEqual(dict(revised)["user"]["text"], "skip ruff")             # the user's words are shown ...
        sent = history[-2].content                                               # ... the server's wording is sent
        self.assertTrue(sent.startswith("Revise the plan.") and "What to change: skip ruff" in sent and "2. run_ruff" in sent)

        replay = client.get("/api/conversations/" + conversation_id).json()["events"]
        original, pending = [e for e in replay if e["type"] == "plan"]
        self.assertEqual(original["submitted"], "revise")
        self.assertIn("2. run_ruff", original["submitted_text"])
        self.assertNotIn("submitted", pending)
        dup = client.post("/api/chat", json={"conversation_id": conversation_id, "plan": "run",
                                             "plan_id": plan_id, "plan_text": "already submitted"}, headers=UI)
        self.assertEqual(dup.status_code, 409)
        bad = client.post("/api/chat", json={"message": "x", "conversation_id": conversation_id, "plan": "go"}, headers=UI)
        self.assertEqual(bad.status_code, 400)
        empty = client.post("/api/chat", json={"conversation_id": conversation_id, "plan": "run"}, headers=UI)
        self.assertEqual(empty.status_code, 400)
        web_app.CONVERSATIONS.pop(conversation_id, None)
        web_app.TARGETS.pop(target["id"], None)


if __name__ == "__main__":
    unittest.main()
