import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from langchain_core.utils.function_calling import convert_to_openai_tool
from mcp.types import CallToolResult, TextContent, Tool, ToolAnnotations

import rea_backend
from rea_backend import ReaBackend


def definition(name, *, destructive=False, readonly=False):
    return Tool(
        name=name, description=f"Inspect {name}",
        inputSchema={"type": "object", "properties": {"path": {"type": "string"}}},
        annotations=ToolAnnotations(readOnlyHint=readonly, destructiveHint=destructive),
    )


class BackendTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.session = SimpleNamespace(call_tool=AsyncMock(return_value=CallToolResult(
            content=[TextContent(type="text", text="observed imports")],
            structuredContent={"result": {"evidence_id": "ev_test", "imports": ["KERNEL32.dll"]}},
        )))
        self.backend = ReaBackend(self.session, [
            definition("inspect_pe_imports"), definition("open_binary"),
            definition("close_binary", destructive=True), definition("binary_session"),
            definition("set_comment", destructive=True), definition("start_frida_session"),
            definition("export_web_scripts"), definition("unknown_operation"),
        ], effects={
            "inspect_pe_imports": {"mutatesSession", "idempotent"},
            "set_comment": {"mutatesTarget"},
            "start_frida_session": {"mutatesTarget"},
            "export_web_scripts": {"writesFilesystem"},
        })

    def test_effects_allow_analysis_even_when_mcp_readonly_hint_is_false(self):
        self.assertIn("inspect_pe_imports", self.backend.definitions)
        self.assertIn("open_binary", self.backend.definitions)
        for excluded in ("set_comment", "start_frida_session", "export_web_scripts", "unknown_operation"):
            self.assertNotIn(excluded, self.backend.definitions)

    def test_search_includes_exact_schema_and_pagination(self):
        found = json.loads(self.backend.search("pe imports"))
        self.assertEqual(found["tools"][0]["name"], "inspect_pe_imports")
        self.assertEqual(found["tools"][0]["direct_tool"], "rea_inspect_pe_imports")  # direct tool, path hidden
        self.assertNotIn("path", found["tools"][0]["arguments"])
        first = json.loads(self.backend.search(limit=1))
        second = json.loads(self.backend.search(offset=first["next_offset"], limit=1))
        self.assertNotEqual(first["tools"][0]["name"], second["tools"][0]["name"])
        self.assertIn("rejected input", self.backend.search(limit=100))
        natural = json.loads(self.backend.search("list the imports of this executable"))
        self.assertEqual(natural["tools"][0]["name"], "inspect_pe_imports")  # stopwords and synonyms do not block it

    def test_discovery_does_not_advertise_unbound_direct_tools_or_pinned_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            backend = ReaBackend(self.session, [definition("inspect_pe_imports"), definition("open_binary")],
                                 effects={"inspect_pe_imports": {"mutatesSession"}}, target=directory)
        tools = backend.langchain_tools()
        self.assertNotIn("rea_inspect_pe_imports", [item.name for item in tools])
        self.assertEqual(backend.status_summary()["direct_tools"], [])
        self.assertEqual(backend.langchain_tools()[0].name, tools[0].name)       # building tools changes nothing
        operation = json.loads(backend.search("inspect_pe_imports"))["tools"][0]
        self.assertNotIn("direct_tool", operation)
        self.assertNotIn("path", operation["arguments"])

    def test_inventory_suggestions_distinguish_file_imports_from_importing_saved_data(self):
        names = ["import_evidence_bundle", "inspect_pe_imports", "inspect_pe_certificates",
                 "inspect_pe_resources", "compare_application_versions", "trace_web_module_imports", "decode_android_resources"]
        backend = ReaBackend(None, [definition(n, readonly=True) for n in names], {})

        def suggestions(goal):
            return [item["name"] for item in backend.status_summary(goal=goal)["matches_for_request"]]

        both = suggestions("Which libraries does this file import, and does it contain signing information?")
        self.assertEqual(set(both), {"inspect_pe_imports", "inspect_pe_certificates"})
        self.assertEqual(suggestions("What dependencies does this file have?")[0], "inspect_pe_imports")
        self.assertEqual(suggestions("What is the file version?"), ["inspect_pe_resources"])
        self.assertEqual(suggestions("Is this file signed?")[0], "inspect_pe_certificates")

    def test_availability_guides_discovery_without_hiding_exact_names(self):
        state = {"tool_availability": {"groups": [
            {"available": False, "names": ["metadata"], "reason": "provider_unavailable"}]}}
        backend = ReaBackend(None, [definition("metadata", readonly=True), definition("package_metadata", readonly=True)],
                             {}, readiness=state)
        choices = json.loads(backend.search("package metadata"))["tools"]
        self.assertEqual(choices[0]["name"], "package_metadata")
        exact = json.loads(backend.search("metadata"))["tools"][0]
        self.assertEqual(exact["unavailable_reason"], "provider_unavailable")
        self.assertEqual(backend.status_summary(goal="describe the file")["matches_for_request"], [])

    async def test_catalog_names_survive_model_serialization_and_remain_filtered(self):
        backend = ReaBackend(self.session, [definition("inspect_metadata", readonly=True),
                                           definition("set_comment", destructive=True),
                                           definition("inspect_pe_imports", readonly=True)],
                             {"set_comment": {"mutatesTarget"}}, target="sample.js")
        tools = {tool.name: tool for tool in backend.langchain_tools()}
        self.assertNotIn("rea_inspect_pe_imports", tools)
        schema = convert_to_openai_tool(tools["rea_call_tool"])["function"]["parameters"]
        self.assertEqual(schema["properties"]["name"]["enum"], ["inspect_metadata", "inspect_pe_imports"])
        found = json.loads(await tools["rea_list_tools"].ainvoke({"query": "inspect_metadata"}))
        self.assertEqual(found["tools"][0]["name"], "inspect_metadata")
        self.assertNotIn("path", found["tools"][0]["arguments"])
        config = {"configurable": {"target_file": str(Path("sample.js").resolve())}}
        await tools["rea_call_tool"].ainvoke({"name": "inspect_metadata", "arguments": {}}, config=config)
        self.session.call_tool.assert_awaited_once_with("inspect_metadata", {"path": str(Path("sample.js").resolve())})
        rejected = await tools["rea_call_tool"].ainvoke({"name": "set_comment", "arguments": {}}, config=config)
        self.assertIn("Do not retry", rejected)
        self.session.call_tool.assert_awaited_once()

    async def test_invocation_preserves_structured_evidence(self):
        output = await self.backend.call("inspect_pe_imports", {"path": "sample.exe"})
        self.assertEqual(json.loads(output)["result"]["evidence_id"], "ev_test")
        self.assertRegex(json.loads(output)["result_id"], r"^[0-9a-f]{4}-r1$")
        self.session.call_tool.assert_awaited_once_with("inspect_pe_imports", {"path": "sample.exe"})

    async def test_excluded_calls_and_close_snapshot_never_reach_server(self):
        self.assertIn("Do not retry", await self.backend.call("set_comment", {}))
        self.assertIn("snapshot writes are disabled", await self.backend.call("close_binary", {"snapshot_path": "x"}))
        self.session.call_tool.assert_not_awaited()

    async def test_close_without_snapshot_is_allowed(self):
        await self.backend.call("close_binary", {})
        self.session.call_tool.assert_awaited_once_with("close_binary", {})

    async def test_primary_target_path_cannot_be_changed_by_model(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "app.exe"
            target.write_bytes(b"MZ")
            other = Path(directory) / "unrelated.exe"
            config = {"configurable": {"target_file": str(target)}}
            rejected = await self.backend.call("inspect_pe_imports", {"path": str(other)}, config)
            self.assertIn("outside the selected target", rejected)
            self.session.call_tool.assert_not_awaited()
            await self.backend.call("inspect_pe_imports", {"path": str(target)}, config)
            self.session.call_tool.assert_awaited_once()

    async def test_directory_target_admits_children_but_not_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = {"configurable": {"target_file": str(root)}}
            self.assertIsNone(rea_backend._check_target_paths({"path": str(root / "app.exe")}, config))
            self.assertIn("outside", rea_backend._check_target_paths({"path": str(root.parent)}, config))
            self.assertIn("absolute", rea_backend._check_target_paths({"path": "app.exe"}, config))

    async def test_server_error_is_explicit(self):
        self.session.call_tool.return_value = CallToolResult(
            content=[TextContent(type="text", text="Ghidra unavailable")], isError=True,
        )
        output = await self.backend.call("inspect_pe_imports", {})
        self.assertIn("Ghidra unavailable", output)
        self.assertIn("failed:", output)
        self.assertIn("Do not retry", output)

    async def test_structured_failure_and_empty_reply_do_not_become_evidence(self):
        self.session.call_tool.return_value = CallToolResult(
            content=[], structuredContent={"error": {"code": "engine_unavailable", "message": "Engine unavailable"}},
        )
        self.assertIn("failed: Engine unavailable", await self.backend.call("inspect_pe_imports", {}))
        self.session.call_tool.return_value = CallToolResult(content=[])
        self.assertIn("no inspection data", await self.backend.call("inspect_pe_imports", {}))
        self.assertEqual(len(self.backend.results), 0)

    async def test_failed_status_refresh_surfaces_the_error(self):
        self.backend.readiness = {"open": True}
        self.session.call_tool.return_value = CallToolResult(
            content=[TextContent(type="text", text="Connection lost")], isError=True,
        )
        self.assertIn("failed: Connection lost", await self.backend.refresh_status())

    async def test_timeout_is_explicit(self):
        async def slow(*args):
            await asyncio.sleep(1)
        self.session.call_tool.side_effect = slow
        with patch.object(rea_backend, "_CALL_TIMEOUT", 0.01):
            output = await self.backend.call("inspect_pe_imports", {})
        self.assertIn("timeout", output)
        self.assertIn("Do not retry", output)

    async def test_langchain_tool_uses_injected_config_and_async_mcp(self):
        tools = {item.name: item for item in self.backend.langchain_tools()}
        self.assertEqual(set(tools), {"rea_status", "rea_inspect_pe_imports", "rea_open_binary", "rea_list_tools", "rea_call_tool", "rea_read_result"})
        self.assertNotIn("config", tools["rea_call_tool"].tool_call_schema.model_json_schema()["properties"])
        output = await tools["rea_call_tool"].ainvoke({"name": "inspect_pe_imports", "arguments": {}})
        self.assertIn("ev_test", output)


class ModelFacingTests(unittest.IsolatedAsyncioTestCase):
    """What makes REA usable for a model: direct tools, small results, fixable errors, grounding."""

    def setUp(self):
        imports = [{"name": f"DLL{i}.dll", "name_rva": 1000 + i, "functions": [{"name": f"Func{i}_{j}", "iat_rva": j} for j in range(30)]}
                   for i in range(60)]
        imports[42]["functions"][17]["name"] = "CreateProcessW"
        self.big = {"evidence_id": "ev_big", "subject": {"name": "app.exe", "format": "pe"}, "parameters": {"path": "x"},
                    "raw_result": None, "normalized_result": {"imports": imports, "coverage": {"status": "complete"}}}
        self.calls = []

        async def call_tool(name, arguments):
            self.calls.append((name, arguments))
            if arguments.get("max_dlls") == "bad":
                error = {"error": {"code": "invalid_request", "category": "invalid_input", "message": "Arguments do not match.",
                                   "details": {"issues": [{"path": ["max_dlls"], "reason": "expected integer"}]}}}
                return CallToolResult(content=[TextContent(type="text", text=json.dumps(error))], isError=True)
            return CallToolResult(content=[TextContent(type="text", text="x")], structuredContent=self.big)

        schema = {"type": "object", "required": ["path"], "properties": {"path": {"type": "string"}, "max_dlls": {"type": "integer"}}}
        tools = [Tool(name="inspect_pe_imports", description="Inspect PE imports.", inputSchema=schema, annotations=ToolAnnotations(readOnlyHint=True)),
                 Tool(name="set_comment", description="Write a comment.", inputSchema={"type": "object"}, annotations=ToolAnnotations(destructiveHint=True))]
        self.backend = ReaBackend(SimpleNamespace(call_tool=call_tool), tools, effects={})
        self.target = tempfile.NamedTemporaryFile(suffix=".exe", delete=False)
        self.target.close()
        self.config = {"configurable": {"target_file": self.target.name}}

    def tearDown(self):
        Path(self.target.name).unlink(missing_ok=True)

    async def test_direct_tool_hides_and_fills_the_target_path(self):
        tool = {t.name: t for t in self.backend.langchain_tools()}["rea_inspect_pe_imports"]
        self.assertNotIn("path", tool.tool_call_schema["properties"])
        self.assertNotIn("required", tool.tool_call_schema)
        await tool.ainvoke({}, config=self.config)
        self.assertEqual(self.calls[-1], ("inspect_pe_imports", {"path": str(Path(self.target.name).resolve())}))

    async def test_large_results_are_summarized_and_readable(self):
        output = await self.backend.call("inspect_pe_imports", {}, self.config)
        self.assertLessEqual(len(output), rea_backend.RESULT_BUDGET + 600)
        data = json.loads(output)
        self.assertTrue(data["truncated"])
        self.assertEqual(data["result"]["evidence_id"], "ev_big")
        self.assertNotIn("parameters", data["result"])                     # envelope noise removed
        self.assertNotIn("name_rva", json.dumps(data["result"]))           # low-level fields hidden first
        self.assertIn("more; key_path=result.imports offset=", output)         # tells the model what it did not see
        page = json.loads(self.backend.read_result(data["result_id"], "result.imports", offset=40, limit=5))
        self.assertEqual((page["total"], page["returned"], page["value"][0]["name"]), (60, 5, "DLL40.dll"))
        found = json.loads(self.backend.read_result(data["result_id"], contains="createprocess"))
        self.assertEqual(found["total_matches"], 1)
        self.assertEqual(found["matches"][0]["key_path"], "result.imports[42].functions[17].name")
        missing = json.loads(self.backend.read_result(data["result_id"], contains="WinExec"))
        self.assertEqual(missing["total_matches"], 0)
        self.assertIn("does not appear", missing["note"])
        self.assertIn("Results from earlier turns are not kept", self.backend.read_result("r99"))

    async def test_bad_arguments_can_be_fixed_and_names_get_suggestions(self):
        rejected = await self.backend.call("inspect_pe_imports", {"max_dlls": "bad"}, self.config)
        self.assertIn("rejected input", rejected)
        self.assertIn("max_dlls: expected integer", rejected)
        self.assertIn("Expected arguments", rejected)
        self.assertNotIn("Do not retry", rejected)
        typo = await self.backend.call("inspect_pe_import", {}, self.config)
        self.assertIn("Did you mean: inspect_pe_imports", typo)
        direct_name = await self.backend.call("rea_inspect_pe_imports", {}, self.config)
        self.assertIn("ev_big", direct_name)                                # direct-tool name accepted by rea_call_tool
        blocked = await self.backend.call("set_comment", {}, self.config)
        self.assertIn("blocks it. Do not retry", blocked)

    def test_guide_requires_grounded_claims(self):
        guide = rea_backend.REA_GUIDE
        for rule in ("cite its result_id", "Never assume something is absent", "rea_status", "never pass a path",
                     "rea_read_bytes", "DAT_14001a000 is at address 0x14001a000"):
            self.assertIn(rule, guide)

    def test_byte_views_show_text_stored_in_wide_elements(self):
        flag = "CMO{AAy_1ir5t_@1g0rithm}"
        dwords = b"".join(ord(c).to_bytes(4, "little") for c in flag) + bytes(16)    # trailing padding
        views = rea_backend.byte_views(dwords.hex())
        self.assertEqual(views["text_32bit_elements"], flag)
        self.assertNotIn("text_16bit_elements", views)                           # half the 16-bit values are 0
        self.assertTrue(views["ascii"].startswith("C...M...O"))
        self.assertEqual(rea_backend.byte_views("68690000")["ascii"], "hi..")
        self.assertEqual(rea_backend.byte_views("zz"), {})

    async def test_read_bytes_is_a_direct_native_tool_with_decoded_text(self):
        # 32-bit characters, then a pointer (non-text), as in the crackme's .data section.
        memory = b"".join(ord(c).to_bytes(4, "little") for c in "KEY{abcdefghijklmnopqrstuvwxyz}") + bytes.fromhex("0821024001000000") + bytes(200)
        base = 0x14001a000
        reads = []

        async def call_tool(name, arguments):
            offset, length = int(arguments["address"], 16) - base, arguments.get("length", 16)
            reads.append((offset, length))
            return CallToolResult(content=[TextContent(type="text", text="x")], structuredContent={
                "evidence_id": "ev_bytes", "normalized_result": {"address": arguments["address"],
                                                                 "bytes_hex": memory[offset:offset + length].hex(), "complete": True}})

        schema = {"type": "object", "required": ["address"], "properties": {"address": {"type": "string"}, "length": {"type": "integer"}}}
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "app.exe"
            target.write_bytes(b"MZ" + bytes(200))
            backend = ReaBackend(SimpleNamespace(call_tool=call_tool),
                                 [Tool(name="read_bytes", description="Read bytes.", inputSchema=schema, annotations=ToolAnnotations(readOnlyHint=True))],
                                 effects={}, target=target)
            tools = {t.name: t for t in backend.langchain_tools()}
            self.assertIn("rea_read_bytes", tools)
            self.assertIn("rea_open_binary first", tools["rea_read_bytes"].description)
            output = json.loads(await tools["rea_read_bytes"].ainvoke({"address": "0x14001a000", "length": 24},
                                                                      config={"configurable": {"target_file": str(target)}}))
        record = output["result"]["result"]
        run = record["decoded"]["leading_text"]
        # The model asked for 24 bytes (6 characters); the read followed the text to its end.
        self.assertEqual(run["text"], "KEY{abcdefghijklmnopqrstuvwxyz}")
        self.assertEqual((run["bytes_per_character"], run["ended_by"]), (4, "non-text value 0x40022108"))
        self.assertEqual(run["ends_before_address"], hex(base + 31 * 4))
        self.assertIn("auto_extended", record)
        self.assertNotIn("continues", record["decoded"])
        self.assertEqual(reads[0], (0, 24))
        self.assertLessEqual(sum(length for _, length in reads), rea_backend.READ_EXTEND_LIMIT)
        cut = rea_backend._add_byte_views({"result": {"address": "0x10", "bytes_hex": memory[:24].hex()}})
        self.assertIn("may continue at 0x28", cut["result"]["decoded"]["continues"])

    async def test_read_bytes_follows_text_when_results_arrive_as_text(self):
        memory = b"".join(ord(c).to_bytes(4, "little") for c in "FLAG{text_only_payload}") + bytes.fromhex("08210240") + bytes(64)

        async def call_tool(name, arguments):
            offset = int(arguments["address"], 16) - 0x1000
            body = {"evidence_id": "ev_text", "normalized_result": {
                "address": arguments["address"], "bytes_hex": memory[offset:offset + arguments.get("length", 16)].hex()}}
            return CallToolResult(content=[TextContent(type="text", text=json.dumps(body))])   # no structuredContent

        schema = {"type": "object", "required": ["address"], "properties": {"address": {"type": "string"}, "length": {"type": "integer"}}}
        backend = ReaBackend(SimpleNamespace(call_tool=call_tool),
                             [Tool(name="read_bytes", description="Read bytes.", inputSchema=schema, annotations=ToolAnnotations(readOnlyHint=True))],
                             effects={})
        output = json.loads(await backend.call("read_bytes", {"address": "0x1000", "length": 16}))
        self.assertEqual(output["result"]["result"]["decoded"]["leading_text"]["text"], "FLAG{text_only_payload}")

    def test_one_operations_table_drives_tools_and_hooks(self):
        self.assertTrue(rea_backend.operation("procedure_pseudo_code").code)
        self.assertIsNotNone(rea_backend.operation("read_bytes").fetch_more)
        self.assertIs(rea_backend.operation("unlisted_operation"), rea_backend.GENERIC)
        native = [name for name, entry in rea_backend.OPERATIONS.items() if entry.needs_open]
        self.assertTrue(all("pe" in rea_backend.operation(name).direct_for for name in native))
        self.assertFalse(rea_backend.operation("open_binary").needs_open)
        self.assertEqual(len(rea_backend.DIRECT_OPERATIONS), 25)

    def test_summaries_are_always_whole_json(self):
        # A dict whose outline alone is over budget, a long list, and a long string.
        wide = {f"field_{i}": "x" * 300 for i in range(80)}
        for payload in (wide, list(range(5000)), "y" * 20000, {"result": [{"name": "z" * 900}] * 200}):
            value, truncated = rea_backend.summarize(payload, 2000)
            self.assertTrue(truncated)
            self.assertLessEqual(len(json.dumps(value)), 2000)
        value, _ = rea_backend.summarize(wide, 2000)
        self.assertIn("more_keys", value)
        self.assertEqual(rea_backend.summarize({"a": 1}), ({"a": 1}, False))

    def test_summaries_fit_after_json_escaping(self):
        text = chr(0x1F642) * 800
        for value in [text, {"text": text, "evidence_id": "ev"}, {"a" * 6200: "value"},
                      {str(i): "\\\"\n" * 300 for i in range(50)}]:
            for budget in (2, 70, 3000, 6000):
                shown, truncated = rea_backend.summarize(value, budget)
                self.assertTrue(truncated)
                self.assertLessEqual(len(json.dumps(shown)), budget)
                self.assertNotIn("...[-", str(shown))
        self.assertEqual(rea_backend.summarize({"text": text, "evidence_id": "ev"}, 3000)[0]["evidence_id"], "ev")

    def test_escaped_text_pages_do_not_lose_characters(self):
        text = chr(0x1F642) * 2000
        result_id = self.backend._store({"result": text})
        offset, pages = 0, []
        while offset is not None:
            page = json.loads(self.backend.read_result(result_id, "result", offset))
            self.assertLessEqual(len(json.dumps(page["text"])), rea_backend.CODE_BUDGET)
            self.assertTrue(page["text"])
            pages.append(page["text"])
            offset = page["next_offset"]
        self.assertEqual("".join(pages), text)

    async def test_large_code_results_are_valid_json(self):
        code = "int check(void) {\n" + "  x();\n" * 3000 + "}"

        async def call_tool(name, arguments):
            return CallToolResult(content=[TextContent(type="text", text="x")], structuredContent={
                "evidence_id": "ev_code", "normalized_result": code, "limitations": ["caveat"] * 3})

        backend = ReaBackend(SimpleNamespace(call_tool=call_tool),
                             [Tool(name="procedure_pseudo_code", description="Decompile.", inputSchema={"type": "object"},
                                   annotations=ToolAnnotations(readOnlyHint=True))], effects={})
        output = json.loads(await backend.call("procedure_pseudo_code", {}))
        self.assertTrue(output["result"]["code_text"].startswith("int check"))
        self.assertIn("more characters", output["code"])
        again = json.loads(await backend.call("procedure_pseudo_code", {}))
        self.assertIn("already listed", again["result"]["limitations"][0])      # caveats shown once per session

    def test_guide_explains_transformations_on_both_sides(self):
        self.assertIn("the input must equal the stored data itself", rea_backend.REA_GUIDE)
        self.assertIn("24 elements of 4 bytes (undefined4/int) is 96", rea_backend.REA_GUIDE)


if __name__ == "__main__":
    unittest.main()
