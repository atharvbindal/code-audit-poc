import io
import sys
import tempfile
import unittest
from contextlib import asynccontextmanager, redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from langchain.agents import create_agent
from langchain_core.messages import AIMessage, AIMessageChunk, ToolMessage
from langchain_core.tools import tool
from test_agent_backends import ScriptedModel

import agent
import rea_backend
import web_app


class PartialStreamingTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_graph_limit_retains_completed_scanner_evidence(self):
        @tool
        def inspect_fixture() -> str:
            """Return literal fixture evidence."""
            return 'line 3 | rule fixture | severity MEDIUM | observed\n    > 3 |     eval(value)'

        model = ScriptedModel(replies=[
            AIMessage(content="", tool_calls=[{"name": "inspect_fixture", "args": {}, "id": "first"}]),
            AIMessage(content="", tool_calls=[{"name": "inspect_fixture", "args": {}, "id": "second"}]),
        ])

        def build(*args):
            return create_agent(model=model, tools=[inspect_fixture])

        with patch.object(agent, "build_agent_executor", build), redirect_stdout(io.StringIO()):
            result, context = await agent.stream_analysis({}, [], "", "Analyze.", {"recursion_limit": 2}, "static")
        self.assertTrue(result["incomplete"])
        self.assertIn("--max-tool-rounds", result["error"])
        self.assertTrue(context)
        report = agent.partial_report(result)
        self.assertIn("Completed tool outputs (verbatim)", report)
        self.assertIn("|     eval(value)", report)

    async def test_later_model_failure_preserves_evidence_and_closes_rea(self):
        state = {"closed": False}

        @asynccontextmanager
        async def connect(target=None):
            try:
                yield SimpleNamespace(definitions={"inspect": None}, langchain_tools=lambda: [])
            finally:
                state["closed"] = True

        class Executor:
            async def astream(self, *args, **kwargs):
                yield "updates", {"tools": {"messages": [ToolMessage(content="Observed imports.", name="rea_call_tool", tool_call_id="id")]}}
                raise RuntimeError("Model connection interrupted")

        with patch.object(rea_backend, "connect_rea", connect), patch.object(agent, "build_agent_executor", return_value=Executor()), redirect_stdout(io.StringIO()):
            result, _ = await agent.stream_analysis({}, [], "", "Analyze.", {}, "rea")
        self.assertTrue(result["incomplete"])
        self.assertIn("Model connection interrupted", agent.partial_report(result))
        self.assertIn("Observed imports", agent.partial_report(result))
        self.assertTrue(state["closed"])

    async def test_web_reports_event_consumer_failure_and_closes_provider(self):
        closed = []

        @asynccontextmanager
        async def connect(target=None):
            try:
                yield SimpleNamespace(definitions={}, langchain_tools=lambda: [])
            finally:
                closed.append(True)

        conversation = web_app.Conversation("fixture", "target", "rea", "fixture", 0)
        events = []
        with patch.dict(web_app.TARGETS, {"target": SimpleNamespace(path=Path(agent.__file__))}), \
             patch.object(agent, "load_model_config", return_value={"model": "fixture"}), \
             patch.object(agent, "model_tool_views", side_effect=ValueError("fixture schema failed")), \
             patch.object(rea_backend, "connect_rea", connect):
            await web_app._run_turn(conversation, "fixture", lambda kind, data: events.append((kind, data)))
        self.assertEqual(closed, [True])
        self.assertEqual([d["message"] for e, d in events if e == "error"], ["fixture schema failed"])
        self.assertIn("fixture schema failed", conversation.history[-1].content)

    async def test_web_reports_failed_rea_calls_and_holds_unsupported_text(self):
        @tool
        def rea_inspect_fixture() -> str:
            """Inspect the test fixture."""
            return "unused"

        @asynccontextmanager
        async def connect(target=None):
            yield SimpleNamespace(definitions={}, langchain_tools=lambda: [rea_inspect_fixture])

        class Executor:
            async def astream(self, *args, **kwargs):
                call = {"name": "rea_inspect_fixture", "args": {}, "id": "inspect"}
                yield "updates", {"model": {"messages": [AIMessage(content="", tool_calls=[call])]}}
                error = ToolMessage(content="Bad arguments", status="error", name=call["name"], tool_call_id=call["id"])
                yield "updates", {"tools": {"messages": [error]}}
                yield "messages", (AIMessageChunk(content="Unverified claim"), {})
                yield "updates", {"model": {"messages": [AIMessage(content="Unverified claim")]}}

        conversation = web_app.Conversation("fixture", "target", "rea", "fixture", 0)
        events = []
        with patch.dict(web_app.TARGETS, {"target": SimpleNamespace(path=Path(agent.__file__))}), \
             patch.object(agent, "load_model_config", return_value={"model": "offline-fixture"}), \
             patch.object(agent, "build_agent_executor", return_value=Executor()), \
             patch.object(rea_backend, "connect_rea", connect):
            await web_app._run_turn(conversation, "Inspect the fixture", lambda event, data: events.append((event, data)))

        self.assertTrue(next(data for event, data in events if event == "tool_result")["failed"])
        self.assertFalse(any(event == "token" for event, _ in events))
        self.assertIn("no inspection evidence", conversation.history[-1].content)
        self.assertNotIn("Unverified claim", str(events))
        self.assertEqual([entry["name"] for entry in conversation.last_prompt["tools"]],
                         [rea_inspect_fixture.name, "list_skills", "load_skill"])


class CliReportTests(unittest.TestCase):
    def test_round_budget_defaults_and_validation(self):
        with patch.object(sys, "argv", ["agent.py", "--file", "example.py"]):
            self.assertIsNone(agent.parse_arguments().max_tool_rounds)
        self.assertEqual(agent.tool_round_budget(None, "static"), 12)
        self.assertEqual(agent.tool_round_budget(None, "rea"), 20)  # reverse engineering needs more steps
        self.assertEqual(agent.tool_round_budget(None, "combined"), 20)
        self.assertEqual(agent.tool_round_budget(5, "rea"), 5)
        for value in ("0", "-1", "nope"):
            with self.subTest(value=value), patch.object(sys, "argv", ["agent.py", "--file", "example.py", "--max-tool-rounds", value]), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    agent.parse_arguments()

    def test_main_saves_partial_report_and_returns_nonzero(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "example.py"
            target.write_text("eval(value)\n", encoding="utf-8")
            report_file = Path(directory) / "report.txt"
            result = {"incomplete": True, "error": "Tool-round limit reached.", "messages": [ToolMessage(content='    > 1 |     eval(value)', name="run_ruff", tool_call_id="id")]}

            async def stream(cfg, specs, prompt, user_prompt, invoke_config, backend):
                self.assertEqual(invoke_config["recursion_limit"], 11)
                return result, []

            argv = ["agent.py", "--file", str(target), "--max-tool-rounds", "5", "--output", str(report_file)]
            with patch.object(sys, "argv", argv), patch.object(agent, "load_model_config", return_value={"model": "offline-fixture"}), patch.object(agent, "stream_analysis", stream), redirect_stdout(io.StringIO()):
                self.assertEqual(agent.main(), 1)
            saved = report_file.read_text(encoding="utf-8")
            self.assertIn("Analysis incomplete", saved)
            self.assertIn("|     eval(value)", saved)

    def test_missing_local_config_is_rejected_before_model_loading(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "example.py"
            target.write_text("value = 1\n", encoding="utf-8")
            argv = ["agent.py", "--file", str(target), "--semgrep-config", str(target.parent / "missing.yaml")]
            with patch.object(sys, "argv", argv), patch.object(agent, "load_model_config") as model_config, redirect_stderr(io.StringIO()):
                self.assertEqual(agent.main(), 2)
            model_config.assert_not_called()

    def test_rea_failure_is_reported_in_place_of_an_unverified_conclusion(self):
        catalog = ToolMessage(content='{"tools": []}', name="rea_list_tools", tool_call_id="catalog")
        error = ToolMessage(content="The arguments are invalid.", status="error", name="rea_call_tool", tool_call_id="failure")
        conclusion = AIMessage(content="A finding without an inspection result.")
        report = agent.rea_failure_report([catalog, error, conclusion])
        self.assertIn("no inspection evidence", report)
        self.assertIn("The arguments are invalid.", report)
        self.assertNotIn(conclusion.content, report)

        opened = ToolMessage(content='{"result_id": "0123-r1", "operation": "open_binary"}', name="rea_open_binary", tool_call_id="open")
        self.assertEqual(agent.rea_failure_report([opened, error, conclusion]), agent.rea_failure_report([error, conclusion]))

        evidence = ToolMessage(content='{"result_id": "0123-r1", "result": {}}', name="rea_call_tool", tool_call_id="evidence")
        self.assertEqual(agent.rea_failure_report([error, conclusion], history=[evidence]), "")
        static_evidence = ToolMessage(content="No findings.", name="run_ruff", tool_call_id="static")
        self.assertEqual(agent.rea_failure_report([error, static_evidence, conclusion]), "")

        argv = ["agent.py", "--file", agent.__file__, "--backend", "rea"]
        with patch.object(sys, "argv", argv), \
             patch.object(agent, "load_model_config", return_value={"model": "offline-fixture"}), \
             patch.object(agent, "stream_analysis", return_value=({"messages": [error, conclusion]}, [])), \
             redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(agent.main(), 1)
        self.assertIn("no inspection evidence", stdout.getvalue())
        self.assertNotIn(conclusion.content, stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
