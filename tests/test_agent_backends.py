import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import asynccontextmanager, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from langchain.agents import create_agent
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.tools import tool
from mcp.types import CallToolResult, TextContent
from test_rea_backend import definition

import agent
import rea_backend
from rea_backend import ReaBackend


class ScriptedModel(BaseChatModel):
    replies: list
    position: int = 0

    @property
    def _llm_type(self):
        return "offline-integration-fixture"

    def bind_tools(self, tools, **kwargs):
        return self

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        reply = self.replies[self.position]
        self.position += 1
        return ChatResult(generations=[ChatGeneration(message=reply)])


class CliTests(unittest.TestCase):
    def test_skills_default_and_flags(self):
        for flags, expected in (([], "auto"), (["--skills", "auto"], "auto"),
                                (["--skills", "off"], "off"), (["--no-skills"], "off")):
            with patch.object(sys, "argv", ["agent.py", "--file", "a.py", *flags]):
                self.assertEqual(agent.parse_arguments().skills, expected)

    def test_default_and_explicit_backends(self):
        for backend in (None, "static", "rea", "combined"):
            argv = ["agent.py", "--file", "example.py"]
            if backend:
                argv.extend(["--backend", backend])
            with patch.object(sys, "argv", argv):
                self.assertEqual(agent.parse_arguments().backend, backend or "static")

    def test_source_binary_directory_and_missing_target_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source.py"
            source.write_text("print(1)", encoding="utf-8")
            binary = root / "app.exe"
            binary.write_bytes(b"MZ")
            self.assertEqual(agent.validate_target_file(str(source)), source)
            with self.assertRaises(ValueError):
                agent.validate_target_file(str(binary))
            self.assertEqual(agent.validate_target_file(str(root)), root)  # project folders are scanned whole
            for backend in ("rea", "combined"):
                self.assertEqual(agent.validate_target_file(str(binary), backend), binary)
                self.assertEqual(agent.validate_target_file(str(root), backend), root)
            with self.assertRaises(ValueError):
                agent.validate_target_file(str(root / "missing.exe"), "rea")


class StreamingTests(unittest.IsolatedAsyncioTestCase):
    async def test_skill_rounds_leave_one_full_analysis_round_and_final_answer(self):
        calls = []

        @tool
        def inspect_fixture() -> str:
            """Read a test value."""
            calls.append("inspect")
            return "fixture"

        def ask(tool_name, key, **args):
            return {"name": tool_name, "args": args, "id": key}

        for exceed in (False, True):
            calls.clear()
            model = ScriptedModel(replies=[
                AIMessage(content="", tool_calls=[ask("list_skills", "a")]),
                AIMessage(content="", tool_calls=[ask("load_skill", "b", name="tool-selection")]),
                AIMessage(content="", tool_calls=[ask("inspect_fixture", "c"),
                                                   ask("load_skill", "d", name="coverage-assessment")]),
                AIMessage(content="", tool_calls=[ask("inspect_fixture", "e")]) if exceed else AIMessage(content="Done"),
            ])
            config = {"configurable": {"target_file": str(Path(__file__))}, "recursion_limit": 3}
            with patch.object(agent, "build_chat_model", return_value=model), redirect_stdout(io.StringIO()):
                result, _ = await agent.stream_analysis(
                    {}, [SimpleNamespace(tool=inspect_fixture)], "Test.", "Check.", config, "static")
            self.assertEqual(calls, ["inspect"])
            self.assertEqual(bool(result.get("incomplete")), exceed)
            if exceed:
                self.assertIn("Tool-round limit", result["error"])
            else:
                self.assertEqual(result["messages"][-1].content, "Done")

    async def test_repeated_lookups_are_bounded(self):
        guide = next(g for g in agent.audit_skills.CATALOG if g.name == "coverage-assessment")
        model = ScriptedModel(replies=[
            AIMessage(content="", tool_calls=[{"name": "list_skills", "args": {}, "id": str(i)}])
            for i in range(3)
        ])
        config = {"configurable": {"target_file": str(Path(__file__))}, "recursion_limit": 3}
        with patch.object(agent.audit_skills, "CATALOG", (guide,)), \
             patch.object(agent, "build_chat_model", return_value=model), redirect_stdout(io.StringIO()):
            with self.assertRaises(agent.SkillLimitError):
                await agent.stream_analysis({}, [], "Test.", "Test.", config, "static")
        self.assertEqual(model.position, 3)

    async def test_skill_lookup_and_loading_in_a_real_agent_turn(self):
        model = ScriptedModel(replies=[
            AIMessage(content="", tool_calls=[{"name": "list_skills", "args": {}, "id": "index"}]),
            AIMessage(content="", tool_calls=[{"name": "load_skill", "args": {"name": "coverage-assessment"}, "id": "guide"}]),
            AIMessage(content="No inspection was requested."),
        ])
        config = {"configurable": {"target_file": str(Path(__file__))}, "recursion_limit": 10}
        with patch.object(agent, "build_chat_model", return_value=model), \
             patch.object(rea_backend, "connect_rea", side_effect=AssertionError("unexpected REA session")), \
             redirect_stdout(io.StringIO()):
            result, _ = await agent.stream_analysis(
                {}, [], "Use guides only.", "What can you explain?", config, "static")
        index, guide = [m for m in result["messages"] if m.type == "tool"]
        self.assertIn("coverage-assessment", json.loads(index.content))
        self.assertIn("Optional guidance (coverage-assessment)", guide.content)
        self.assertEqual(result["messages"][-1].content, "No inspection was requested.")

    async def test_real_registered_scanners_run_in_async_static_mode(self):
        from registry import register_tools, select_tools, validate_registry
        from tools import ALL_TOOLS

        validate_registry(ALL_TOOLS)
        specs = select_tools(register_tools(ALL_TOOLS), "python")
        model = ScriptedModel(replies=[
            AIMessage(content="", tool_calls=[
                {"name": "run_ruff", "args": {}, "id": "ruff"},
                {"name": "run_lizard", "args": {}, "id": "lizard"},
            ]),
            AIMessage(content="Both scanner observations received."),
        ])

        def build(cfg, selected, prompt, provider_tools=(), budget=None):
            return create_agent(model=model, tools=[spec.tool for spec in selected], system_prompt=prompt)

        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "example.py"
            target.write_text("def example(value):\n    return value + 1\n", encoding="utf-8")
            invoke_config = {"configurable": {"target_file": str(target), "auto_approve": True}, "recursion_limit": 8}
            scripts_path = str(Path(sys.executable).parent)
            with patch.dict(os.environ, {"PATH": scripts_path + os.pathsep + os.environ.get("PATH", "")}), patch.object(agent, "build_agent_executor", build), redirect_stdout(io.StringIO()):
                result, _ = await agent.stream_analysis({}, specs, "Inspect only.", "Analyze.", invoke_config, "static")
        observations = [message.content for message in result["messages"] if message.type == "tool"]
        self.assertEqual(len(observations), 2)
        self.assertTrue(any("Ruff" in content for content in observations))
        self.assertTrue(any("Lizard" in content for content in observations))
        self.assertTrue(all("Do not retry" not in content for content in observations), observations)

    async def test_rea_discovery_invocation_and_session_lifetime_through_langchain(self):
        state = {"open": False, "calls": 0}

        class Session:
            async def call_tool(self, name, arguments):
                self_open = state["open"]
                if not self_open:
                    raise AssertionError("REA session closed before tool execution")
                state["calls"] += 1
                return CallToolResult(content=[TextContent(type="text", text="Observed import: KERNEL32.dll")])

        backend = ReaBackend(Session(), [definition("inspect_pe_imports")], {"inspect_pe_imports": {"mutatesSession"}})

        @asynccontextmanager
        async def connect(target=None):
            state["open"] = True
            try:
                yield backend
            finally:
                state["open"] = False

        model = ScriptedModel(replies=[
            AIMessage(content="", tool_calls=[{"name": "rea_list_tools", "args": {"query": "pe imports"}, "id": "find"}]),
            AIMessage(content="", tool_calls=[{"name": "rea_call_tool", "args": {"name": "inspect_pe_imports", "arguments": {"path": "sample.exe"}}, "id": "inspect"}]),
            AIMessage(content="REA observed KERNEL32.dll; no vulnerability claim established."),
        ])

        def build(cfg, specs, prompt, provider_tools=(), budget=None):
            self.assertEqual(specs, [])
            return create_agent(model=model, tools=list(provider_tools), system_prompt=prompt)

        with patch.object(rea_backend, "connect_rea", connect), patch.object(agent, "build_agent_executor", build), redirect_stdout(io.StringIO()):
            result, context = await agent.stream_analysis({}, [], "Inspect only.", "Analyze target.", {"recursion_limit": 16}, "rea")
        self.assertEqual(state["calls"], 1)
        self.assertFalse(state["open"])
        self.assertIn("KERNEL32.dll", result["messages"][-1].content)
        self.assertEqual(len(context), 5)

    async def test_plain_request_discovers_catalog_operations_from_status_and_evidence(self):
        calls = []
        ready = {"tool_availability": {"groups": [{"names": ["package_metadata_remote"],
                                                    "available": False, "reason": "provider_unavailable"}]}}

        class Session:
            async def call_tool(self, name, arguments):
                calls.append((name, arguments))
                result = {"binary_session": {"result": ready},
                          "package_metadata": {"result": {"additional_field": "publisher"}},
                          "publisher_details": {"result": {"publisher": "Fixture Labs"}}}[name]
                return CallToolResult(content=[], structuredContent=result)

        backend = ReaBackend(Session(), [definition(name, readonly=True) for name in
                                         ("package_metadata", "package_metadata_remote", "publisher_details")],
                             {}, readiness=ready)

        @asynccontextmanager
        async def connect(target=None):
            yield backend

        class InventoryModel(ScriptedModel):
            # Simulate a client that learns the operation names only from the preceding result.
            def _generate(self, messages, stop=None, run_manager=None, **kwargs):
                last = messages[-1]
                if last.type == "human":
                    name, args = "rea_status", {}
                else:
                    data = json.loads(last.content)
                    if last.name == "rea_status":
                        matches = data["matches_for_request"]
                        if len(matches) != 1:
                            raise AssertionError(matches)
                        name, args = "rea_list_tools", {"query": matches[0]["name"]}
                    elif last.name == "rea_list_tools":
                        name, args = "rea_call_tool", {"name": data["tools"][0]["name"], "arguments": {}}
                    else:
                        evidence = data["result"]
                        if "additional_field" in evidence:
                            name, args = "rea_list_tools", {"query": evidence["additional_field"]}
                        else:
                            return ChatResult(generations=[ChatGeneration(message=AIMessage(content=evidence["publisher"]))])
                call = {"id": str(len(messages)), "name": name, "args": args}
                return ChatResult(generations=[ChatGeneration(message=AIMessage(content="", tool_calls=[call]))])

        with patch.object(rea_backend, "connect_rea", connect), \
             patch.object(agent, "build_chat_model", return_value=InventoryModel(replies=[])), redirect_stdout(io.StringIO()):
            result, _ = await agent.stream_analysis({}, [], rea_backend.REA_GUIDE, "Describe the package metadata.",
                                                    {"recursion_limit": 16}, "rea")
        self.assertEqual(calls, [("binary_session", {}), ("package_metadata", {}), ("publisher_details", {})])
        self.assertEqual(result["messages"][-1].content, "Fixture Labs")

    async def test_static_backend_runs_sync_scanner_without_connecting_rea(self):
        state = {"scanner_calls": 0}

        @tool
        def sample_scanner() -> str:
            """Return a fixture scanner observation."""
            state["scanner_calls"] += 1
            return "No findings."

        model = ScriptedModel(replies=[
            AIMessage(content="", tool_calls=[{"name": "sample_scanner", "args": {}, "id": "scan"}]),
            AIMessage(content="Scanner reported no findings."),
        ])

        def build(cfg, specs, prompt, provider_tools=(), budget=None):
            self.assertEqual(provider_tools, [])
            return create_agent(model=model, tools=[spec.tool for spec in specs], system_prompt=prompt)

        with patch.object(rea_backend, "connect_rea", side_effect=AssertionError("static mode started REA")), patch.object(agent, "build_agent_executor", build), redirect_stdout(io.StringIO()):
            result, _ = await agent.stream_analysis({}, [SimpleNamespace(tool=sample_scanner)], "Inspect only.", "Analyze.", {"recursion_limit": 8}, "static")
        self.assertEqual(state["scanner_calls"], 1)
        self.assertEqual(result["messages"][-1].content, "Scanner reported no findings.")

    async def test_provider_closes_when_agent_fails_and_combined_gets_both(self):
        state = {"closed": False}

        @asynccontextmanager
        async def connect(target=None):
            try:
                yield SimpleNamespace(definitions={"inspect": None}, langchain_tools=lambda: ["rea-tool"])
            finally:
                state["closed"] = True

        def build(cfg, specs, prompt, provider_tools=(), budget=None):
            self.assertEqual(specs, ["scanner"])
            self.assertEqual(provider_tools, ["rea-tool"])
            raise RuntimeError("model failed")

        with patch.object(rea_backend, "connect_rea", connect), patch.object(agent, "build_agent_executor", build), redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError, "model failed"):
                await agent.stream_analysis({}, ["scanner"], "", "", {}, "combined")
        self.assertTrue(state["closed"])


if __name__ == "__main__":
    unittest.main()
