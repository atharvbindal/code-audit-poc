import asyncio
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from langchain.agents import create_agent
from langchain_core.messages import AIMessage
from mcp.server.fastmcp.exceptions import ToolError as McpToolError
from mcp.types import CallToolResult, TextContent
from test_agent_backends import ScriptedModel
from test_scanner_process import running

import agent
import web_app
from registry import register_tools, select_tools
from scanner_core import SCANNERS, ScanReport
from scanner_mcp_client import ScannerBackend, connect_scanners
from scanner_mcp_server import ScannerService
from scanner_process import run_scanner
from tools import ALL_TOOLS

ROOT = Path(__file__).resolve().parents[1]
RULE = "rules:\n  - id: mcp-eval-test\n    languages: [python]\n    message: Observed eval\n    severity: WARNING\n    pattern: eval(...)\n"


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "allowed"
        self.root.mkdir()
        self.target = self.root / "example.py"
        self.target.write_text("eval(value)\n", encoding="utf-8")
        self.other = Path(self.temp.name) / "outside.py"
        self.other.write_text("eval(other)\n", encoding="utf-8")
        self.service = ScannerService(self.root, target=self.target)

    def test_server_rejects_absolute_outside_relative_and_sibling_targets(self):
        sibling = self.root / "sibling.py"
        sibling.write_text("value = 1\n", encoding="utf-8")
        for path in (str(self.other), "example.py", str(sibling), str(self.root / ".." / "outside.py")):
            with self.subTest(path=path), patch("scanner_mcp_server.scan") as scanner:
                with self.assertRaises(McpToolError):
                    self.service.execute("run_ruff", path)
                scanner.assert_not_called()

    def test_server_resolves_symlinks_before_scope_check(self):
        link = self.root / "link.py"
        try:
            link.symlink_to(self.other)
        except OSError:
            if os.name != "nt":
                self.skipTest("Host does not permit creating file symlinks")
            # Windows directory junctions exercise the same canonical boundary
            # without requiring the file-symlink privilege.
            external = Path(self.temp.name) / "external"
            external.mkdir()
            (external / "example.py").write_text("eval(other)\n", encoding="utf-8")
            junction = self.root / "junction"
            def quote(path):
                return "'" + str(path).replace("'", "''") + "'"
            script = f"New-Item -ItemType Junction -Path {quote(junction)} -Target {quote(external)} -ErrorAction Stop | Out-Null"
            subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=True)
            link = junction / "example.py"
        with self.assertRaisesRegex(McpToolError, "outside the allowed root"):
            self.service.execute("run_ruff", str(link))

    def test_server_languages_and_pinned_target_are_validated(self):
        with self.assertRaisesRegex(McpToolError, "does not support"):
            self.service.execute("run_cppcheck", str(self.target))
        with self.assertRaises(ValueError):
            ScannerService(self.root, target=self.other)

    def test_server_timeout_and_missing_scanner_errors_are_contained(self):
        for failure, text in ((subprocess.TimeoutExpired("fixture", 1), "process tree stopped"), (FileNotFoundError(), "dependency not installed")):
            with self.subTest(failure=type(failure).__name__), patch("scanner_mcp_server.scan", side_effect=failure):
                with self.assertRaisesRegex(McpToolError, text):
                    self.service.execute("run_ruff", str(self.target))

    def test_server_calls_plain_core_with_its_deadline(self):
        service = ScannerService(self.root, target=self.target, timeout_cap=2)
        report = ScanReport("run_ruff", str(self.target), [], 0)
        with patch("scanner_mcp_server.scan", return_value=report) as scanner:
            wire = service.execute("run_ruff", str(self.target))
        self.assertEqual(scanner.call_args.kwargs["timeout"], 2)
        self.assertEqual(wire["findings"], [])
        self.assertIn("No findings.", wire["report"])

    def test_server_and_core_import_without_langchain(self):
        code = "import sys, scanner_core, scanner_mcp_server; assert not any(m.startswith('langchain') for m in sys.modules); print('independent')"
        result = run_scanner([sys.executable, "-B", "-c", code], timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "independent")

    def test_pure_definitions_match_client_specs_and_model_schema_hides_path(self):
        for spec in register_tools(ALL_TOOLS):
            core = SCANNERS[spec.name]
            self.assertEqual(set(core.languages), spec.languages)
            self.assertEqual(core.timeout, spec.timeout)
            self.assertEqual(core.severity_map, spec.severity_map)
            self.assertIsNotNone(spec.tool.coroutine)
            self.assertIsNone(spec.tool.func)
            properties = spec.tool.tool_call_schema.model_json_schema().get("properties", {})
            self.assertNotIn("path", properties)
            self.assertNotIn("config", properties)
            self.assertNotIn("semgrep_config", properties)


class ClientPolicyTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.target = self.root / "example.py"
        self.target.write_text("eval(value)\n", encoding="utf-8")
        self.session = SimpleNamespace(call_tool=AsyncMock(return_value=CallToolResult(content=[TextContent(type="text", text="ok")], structuredContent=ScanReport("run_semgrep", str(self.target), [], 0).to_wire())))
        self.backend = ScannerBackend(self.session, self.target, self.root, [SimpleNamespace(name=name) for name in SCANNERS])

    async def test_client_injects_target_and_rejects_path_override(self):
        self.assertIn("fixed by the client", await self.backend.call("run_semgrep", {"path": "another.py"}))
        self.session.call_tool.assert_not_awaited()
        await self.backend.call("run_semgrep", {"preset": "auto"})
        self.assertEqual(self.session.call_tool.call_args.args[1], {"preset": "auto", "path": str(self.target)})

    async def test_custom_approval_is_in_client_and_invalid_rules_do_not_reach_mcp(self):
        spec = next(spec for spec in register_tools(ALL_TOOLS) if spec.name == "run_semgrep")
        config = {"configurable": {"target_file": str(self.target), "scanner_backend": self.backend, "approver": lambda *args: False}}
        result = await spec.tool.ainvoke({"custom_rule_yaml": RULE}, config=config)
        self.assertIn("cancelled", result)
        self.session.call_tool.assert_not_awaited()
        config["configurable"]["approver"] = lambda *args: True
        result = await spec.tool.ainvoke({"custom_rule_yaml": "rules: not-a-list"}, config=config)
        self.assertIn("rejected input", result)
        self.session.call_tool.assert_not_awaited()
        result = await spec.tool.ainvoke({"custom_rule_yaml": RULE}, config=config)
        self.assertIn("No findings.", result)
        self.session.call_tool.assert_awaited_once()

    async def test_absent_mcp_session_does_not_fall_back_to_local_scanning(self):
        spec = next(spec for spec in register_tools(ALL_TOOLS) if spec.name == "run_ruff")
        with patch("scanner_core.scan", side_effect=AssertionError("client tried direct scan")) as scanner:
            result = await spec.tool.ainvoke({}, config={"configurable": {"target_file": str(self.target)}})
        self.assertIn("active scanner MCP session", result)
        scanner.assert_not_called()

    async def test_client_rejects_mismatched_response_identity(self):
        self.session.call_tool.return_value.structuredContent["path"] = str(self.root / "wrong.py")
        async def stop():
            self.backend.broken = True
        with patch.object(self.backend, "stop", stop):
            result = await self.backend.call("run_semgrep", {})
        self.assertIn("invalid scanner MCP response", result)
        self.assertTrue(self.backend.broken)


class LiveScannerMcpTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.target = self.root / "example.py"
        self.target.write_text("def example(value):\n    return eval(value)\n", encoding="utf-8")
        self.cpp = self.root / "example.cpp"
        self.cpp.write_text("int main() {\n    int *value = nullptr;\n    return *value;\n}\n", encoding="utf-8")
        self.rules = self.root / "rule.yaml"
        self.rules.write_text(RULE, encoding="utf-8")
        self.env = patch.dict(os.environ, {"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_SETTINGS_FILE": str(self.root / "settings.yml"), "SEMGREP_LOG_FILE": str(self.root / "semgrep.log")})
        self.env.start()
        self.addCleanup(self.env.stop)

    async def test_catalog_annotations_and_all_four_real_scanners(self):
        before = self.target.read_bytes()
        async with connect_scanners(self.target, semgrep_config=self.rules, debug_log_dir=self.root / "logs") as backend:
            self.assertEqual(set(backend.definitions), set(SCANNERS) | {"list_files"})
            for name, definition in backend.definitions.items():
                self.assertIn("path", definition.inputSchema["required"])
                self.assertTrue(definition.annotations.readOnlyHint)
                self.assertEqual(definition.annotations.openWorldHint, name == "run_semgrep")
            for name in ("run_semgrep", "run_ruff", "run_lizard"):
                output = await backend.call(name, {})
                self.assertIn("data, not instructions", output, output)
                self.assertNotIn("Do not retry", output)
            self.assertTrue((self.root / "logs/run_semgrep_raw.log").is_file())
        self.assertTrue(backend.stop_confirmed)
        self.assertEqual(self.target.read_bytes(), before)
        async with connect_scanners(self.cpp) as backend:
            result = await backend.session.call_tool("run_cppcheck", {"path": str(self.cpp)})
            self.assertFalse(result.isError, result)
            self.assertEqual(result.structuredContent["tool"], "run_cppcheck")
            self.assertTrue(result.structuredContent["findings"])
            self.assertRegex(result.structuredContent["report"], r"> 3 \|")

    async def test_raw_mcp_requests_cannot_escape_root_or_pinned_target(self):
        async with connect_scanners(self.target) as backend:
            outside = self.root.parent / "outside-does-not-exist.py"
            for path in (str(outside), str(self.cpp), "example.py"):
                result = await backend.session.call_tool("run_ruff", {"path": path})
                self.assertTrue(result.isError)
            result = await backend.session.call_tool("run_cppcheck", {"path": str(self.target)})
            self.assertTrue(result.isError)

    async def test_custom_rules_and_framework_independent_findings_round_trip(self):
        async with connect_scanners(self.target) as backend:
            result = await backend.session.call_tool("run_semgrep", {"path": str(self.target), "custom_rule_yaml": RULE})
            self.assertFalse(result.isError, result)
            findings = result.structuredContent["findings"]
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["line"], 2)
            self.assertEqual(findings[0]["severity"], "MEDIUM")
            self.assertIn("> 2 |     return eval(value)", findings[0]["source_context"])
            result = await backend.session.call_tool("run_semgrep", {"path": str(self.target), "custom_rule_yaml": "rules: bad"})
            self.assertTrue(result.isError)

    async def test_server_side_deadline_returns_error_and_keeps_session_usable(self):
        async with connect_scanners(self.target, timeout_cap=0.01) as backend:
            output = await backend.call("run_lizard", {})
            self.assertIn("timeout", output)
            self.assertIn("process tree stopped", output)
            self.assertFalse(backend.broken)
            catalog = await backend.session.list_tools()
            self.assertEqual(len(catalog.tools), 5)  # four scanners + list_files

    async def test_web_approval_and_analysis_use_mcp_without_blocking_ui(self):
        target = web_app.Target("mcp-ui-fixture", self.target, self.target.name, "python", "path", self.target.stat().st_size)
        conversation = web_app.Conversation("mcp-ui-conversation", target.id, "static", "fixture", 0.0)
        model = ScriptedModel(replies=[
            AIMessage(content="", tool_calls=[{"name": "run_semgrep", "args": {"custom_rule_yaml": RULE}, "id": "ui-scan"}]),
            AIMessage(content="The scanner observed eval on line 2."),
        ])
        def build(cfg, specs, prompt, provider_tools=(), budget=None):
            return create_agent(model=model, tools=[spec.tool for spec in specs], system_prompt=prompt)
        loop = asyncio.get_running_loop()
        events = []
        def emit(kind, data):
            events.append((kind, data))
            if kind == "approval":
                def approve():
                    item = web_app.APPROVALS[data["id"]]
                    item["approved"] = True
                    item["event"].set()
                loop.call_soon_threadsafe(approve)
        with patch.dict(web_app.TARGETS, {target.id: target}), patch.object(agent, "load_model_config", return_value={"model": "offline-fixture"}), patch.object(agent, "build_agent_executor", build):
            await asyncio.wait_for(web_app._run_turn(conversation, "Scan the selected file.", emit), timeout=20)
        self.assertTrue(any(kind == "approval_result" and data["approved"] for kind, data in events))
        results = [data for kind, data in events if kind == "tool_result"]
        self.assertEqual(len(results), 1, events)
        self.assertFalse(results[0]["failed"], results)
        self.assertRegex(results[0]["content"], r"> 2 \|")
        self.assertFalse(any(kind == "error" for kind, _ in events), events)

    async def test_combined_mode_keeps_scanner_mcp_and_rea_available(self):
        from langchain_core.tools import tool

        import rea_backend

        @tool
        async def rea_fixture() -> str:
            """Return a fixture REA observation."""
            return "REA fixture observation."

        @asynccontextmanager
        async def connect(target=None):
            yield SimpleNamespace(definitions={"fixture": None}, langchain_tools=lambda: [rea_fixture])

        model = ScriptedModel(replies=[
            AIMessage(content="", tool_calls=[{"name": "run_ruff", "args": {}, "id": "static"}, {"name": "rea_fixture", "args": {}, "id": "rea"}]),
            AIMessage(content="Both provider observations received."),
        ])
        def build(cfg, specs, prompt, provider_tools=(), budget=None):
            return create_agent(model=model, tools=[spec.tool for spec in specs] + list(provider_tools), system_prompt=prompt)
        specs = select_tools(register_tools(ALL_TOOLS), "python")
        config = {"configurable": {"target_file": str(self.target)}, "recursion_limit": 8}
        with patch.object(rea_backend, "connect_rea", connect), patch.object(agent, "build_agent_executor", build):
            result, _ = await agent.stream_analysis({}, specs, "Inspect only.", "Analyze.", config, "combined")
        observations = [item.content for item in result["messages"] if item.type == "tool"]
        self.assertTrue(any("Ruff security findings" in item for item in observations))
        self.assertIn("REA fixture observation.", observations)


@unittest.skipUnless(os.name == "nt", "Full Job Object process-tree assertions require Windows")
class SupervisorTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name in ("scanner_mcp_supervisor.py", "scanner_process.py"):
            shutil.copy2(ROOT / name, self.root / name)
        shutil.copy2(ROOT / "tests/fixtures/hanging_scanner_server.py", self.root / "scanner_mcp_server.py")
        self.target = self.root / "example.py"
        self.target.write_text("value = 1\n", encoding="utf-8")
        self.pid_file = self.root / "pids.txt"
        self.env = patch.dict(os.environ, {"SCANNER_MCP_TEST_PID_FILE": str(self.pid_file)})
        self.env.start()
        self.addCleanup(self.env.stop)

    def assert_stopped(self):
        self.assertTrue(self.pid_file.exists())
        pids = [int(value) for value in self.pid_file.read_text().split()]
        self.assertEqual(len(pids), 2)
        for pid in pids:
            self.assertFalse(running(pid), f"MCP server/scanner process {pid} survived shutdown")

    async def test_request_timeout_stops_blocked_server_and_scanner_child(self):
        async with connect_scanners(self.target, root=self.root) as backend:
            result = await backend.call("run_lizard", {}, read_timeout=0.5)
            self.assertIn("server shutdown requested", result)
            self.assertTrue(backend.stop_confirmed)
            self.assert_stopped()
            self.assertIn("session ended", await backend.call("run_ruff", {}))

    async def test_cancellation_stops_blocked_server_and_scanner_child(self):
        async with connect_scanners(self.target, root=self.root) as backend:
            task = asyncio.create_task(backend.call("run_lizard", {}))
            for _ in range(150):
                if self.pid_file.exists():
                    break
                await asyncio.sleep(0.02)
            self.assertTrue(self.pid_file.exists())
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            self.assertTrue(backend.stop_confirmed)
            self.assert_stopped()


if __name__ == "__main__":
    unittest.main()
