import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from test_rea_backend import definition

import agent
import audit_skills as skills
import context_handoff
import planning
from detection import EXTENSION_MAP
from rea_backend import ReaBackend

ROOT = Path(agent.__file__).parent


class AuditSkillTests(unittest.TestCase):
    def setUp(self):
        self.target = ROOT / "agent.py"
        specs, _ = agent.scanner_specs_for(self.target, "static")
        self.tools = agent.preview_tools(specs, self.target, "static")

    def test_bundled_guides_validate_and_round_trip(self):
        self.assertEqual(len(skills.CATALOG), 23)
        self.assertEqual({g.name for g in skills.CATALOG}, {f.parent.name for f in skills.ROOT.glob("*/SKILL.md")})
        for guide in skills.CATALOG:
            with self.subTest(name=guide.name):
                self.assertTrue(guide.body.startswith("# "))
                index, load = skills.helpers({guide.name: guide})
                self.assertIn(guide.name, json.loads(index.invoke({})))
                self.assertIn(guide.body, load.invoke({"name": guide.name}))

    def test_full_review_guidance_matches_web_shortcut_and_respects_directives(self):
        shortcut = "Run a full security analysis and explain the results."
        self.assertIn(shortcut, (ROOT / "web" / "index.html").read_text(encoding="utf-8"))
        for request in (shortcut, "Comprehensive code audit", "Please do a thorough review of this folder",
                        "$coverage-assessment Run a complete security scan"):
            with self.subTest(request=request):
                result = skills.choose("static", self.tools, request, analysis=True)
                self.assertIn({"name": "full-analysis", "how": "automatic"}, result.included)
                self.assertIn("python-analysis", result.text)
                self.assertIn("run_ruff", result.text)
                self.assertIn("run_semgrep", result.text)
                self.assertIn("run_lizard", result.text)
                self.assertEqual(result.text.count("# Full analysis"), 1)
        excluded = skills.choose("static", self.tools, "-$full-analysis " + shortcut, analysis=True)
        self.assertNotIn("full-analysis", excluded.guides)
        self.assertNotIn("# Full analysis", excluded.text)
        manual = skills.choose("static", self.tools, "$full-analysis " + shortcut, analysis=True)
        self.assertIn({"name": "full-analysis", "how": "requested"}, manual.included)
        self.assertEqual(manual.text.count("# Full analysis"), 1)
        self.assertFalse(skills.choose("static", self.tools, shortcut).included)

    def test_focused_requests_do_not_auto_include_full_analysis(self):
        for request in ("Use Ruff only", "Check complexity", "Do not run a full security analysis",
                        "Explain the previous full audit", "Show the full scan results from earlier"):
            with self.subTest(request=request):
                result = skills.choose("static", self.tools, request, analysis=True)
                self.assertNotIn("# Full analysis", result.text)
                self.assertIn("full-analysis", result.guides)

    def test_prose_never_forces_a_guide(self):
        for request in (
            "Hello",
            "Review complexity only, skip Ruff and Python checks.",
            "Do not use $python-analysis. Scan for complexity.",
            "Without running Semgrep show complexity",
            "Not $python-analysis",
        ):
            with self.subTest(request=request):
                guides, text = skills.select("static", self.tools, request)
                self.assertEqual(text, "")
                self.assertIn("complexity-analysis", guides)
                self.assertNotIn("call-graph-analysis", guides)

    def test_directives_and_scope_are_enforced_by_both_helpers(self):
        guides, text = skills.select(
            "static", self.tools, "Use $complexity-analysis $python-analysis -$python-analysis Review."
        )
        self.assertIn("Optional guidance (complexity-analysis)", text)
        self.assertNotIn("Optional guidance (python-analysis)", text)
        index, load = skills.helpers(guides)
        names = json.loads(index.invoke({}))
        for name in (
            "../tool-selection",
            "repository-discovery",
            "python-analysis",
            "android-analysis",
            "cpp-analysis",
        ):
            self.assertNotIn(name, names)
            self.assertIn("unavailable", load.invoke({"name": name}))
        specs, _ = agent.scanner_specs_for(ROOT / "tests", "static")
        tools = agent.preview_tools(specs, ROOT / "tests", "static")
        self.assertIn("repository-discovery", skills.select("static", tools)[0])

    def test_automatic_guidance_is_scoped_deduplicated_and_excludable(self):
        _, text = skills.select("static", self.tools, "$report-generation", analysis=True)
        self.assertEqual(text.count("# Report\n"), 1)
        self.assertIn("# Review a finding", text)
        self.assertNotIn("# Verify REA evidence", text)
        self.assertNotIn("# Function complexity", text)
        rea = ReaBackend(None, [], {}).langchain_tools()
        guides, text = skills.select("combined", self.tools + rea, "-$false-positive-review", analysis=True)
        self.assertIn("# Verify REA evidence", text)
        self.assertNotIn("false-positive-review", guides)
        self.assertNotIn("# Review a finding", text)
        self.assertIn("# Report", text)
        self.assertEqual(skills.select("combined", self.tools + rea)[1], "")

    def test_revision_uses_only_current_note(self):
        note = "$complexity-analysis Skip Ruff"
        request = planning.request_text("revise", note, "$python-analysis 1. run_ruff 2. run_semgrep")
        turn = agent.Turn([HumanMessage(content=request)], 12, user_note=note)
        _, text = skills.select("static", self.tools, turn.goal)
        self.assertIn("Optional guidance (complexity-analysis)", text)
        self.assertNotIn("Optional guidance (python-analysis)", text)

    def test_live_catalog_and_format_filter(self):
        definitions = [
            definition(n, readonly=True)
            for n in (
                "open_binary",
                "inspect_android_package",
                "inspect_pe_imports",
                "procedure_callers",
                "read_bytes",
                "compare_functions",
            )
        ]
        state = {
            "tool_availability": {
                "groups": [
                    {"available": False, "reason": "target_required", "names": ["procedure_callers"]},
                    {"available": False, "reason": "provider_unavailable", "names": ["read_bytes"]},
                ]
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            pe = Path(tmp) / "app.exe"
            pe.write_bytes(b"MZ")
            tools = ReaBackend(None, definitions, {}, readiness=state, target=pe).langchain_tools()
            guides, text = skills.select("rea", tools, "$android-analysis")
            self.assertEqual(text, "")
            self.assertIn("call-graph-analysis", guides)
            self.assertIn("version-comparison", guides)
            self.assertNotIn("data-analysis", guides)
            self.assertNotIn("android-analysis", guides)
            tools = ReaBackend(None, definitions, {}, target=Path(tmp) / "app.apk").langchain_tools()
            guides, _ = skills.select("rea", tools)
            self.assertIn("android-analysis", guides)
            self.assertNotIn("binary-inventory", guides)
            self.assertNotIn("call-graph-analysis", guides)
            combined, _ = skills.select("combined", self.tools + tools)
            self.assertTrue({"python-analysis", "android-analysis"} <= combined.keys())

    def test_every_registered_source_extension_has_guidance(self):
        with tempfile.TemporaryDirectory() as tmp:
            for suffix, language in EXTENSION_MAP.items():
                with self.subTest(suffix=suffix):
                    path = Path(tmp) / ("sample" + suffix.upper())
                    path.touch()
                    specs, _ = agent.scanner_specs_for(path, "static")
                    tools = agent.preview_tools(specs, path, "static")
                    selection = skills.choose("static", tools, analysis=True)
                    names = {item["name"] for item in selection.included}
                    expected = {"python": "python-analysis", "cpp": "cpp-analysis", "c": "cpp-analysis"}
                    self.assertEqual(names & skills.FILE_GUIDES.keys(), {expected.get(language, "semgrep-analysis")})

    def test_mixed_project_keeps_secondary_languages_on_demand_and_includes_ties(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for filename in ("one.py", "two.c", "three.hpp", "other.java"):
                (root / filename).write_text("sample", encoding="utf-8")
            specs, summary = agent.scanner_specs_for(root, "static")
            tools = agent.preview_tools(specs, root, "static")
            counts = summary["languages"]
            result = skills.choose("static", tools, analysis=True, languages=counts)
            self.assertIn("# C and C++", result.text)
            self.assertNotIn("# Python\n", result.text)
            self.assertIn("python-analysis", result.guides)
            requested = skills.choose("static", tools, "$python-analysis -$cpp-analysis", analysis=True, languages=counts)
            self.assertIn("# Python\n", requested.text)
            self.assertNotIn("cpp-analysis", requested.guides)
            tied = skills.choose("static", tools, analysis=True, languages={**counts, "python": 2})
            self.assertIn("# C and C++", tied.text)
            self.assertIn("# Python\n", tied.text)

    def test_only_detected_rea_formats_trigger_automatic_guides(self):
        definitions = [definition(n, readonly=True) for n in (
            "open_binary", "inspect_managed_artifact", "inspect_android_package",
            "analyze_javascript_application", "inspect_rust_binary", "inspect_go_binary",
        )]
        managed = bytearray(512)
        managed[:2] = b"MZ"
        managed[60] = 64
        managed[64:68] = b"PE\x00\x00"
        managed[88:90] = b"\x0b\x01"
        managed[296] = 1
        with tempfile.TemporaryDirectory() as tmp:
            for filename, content, expected in (
                ("app.apk", b"PK", {"android-analysis"}),
                ("app.js", b"", {"javascript-analysis"}),
                ("app.exe", b"MZ", {"binary-inventory"}),
                ("app.dll", managed, {"managed-code-analysis", "binary-inventory"}),
                ("app", b"\x7fELFGo build ID:", {"binary-inventory", "build-metadata"}),
                ("other", b"\xcf\xfa\xed\xferust_panic", {"binary-inventory", "build-metadata"}),
                ("unknown.bin", b"unknown", set()),
            ):
                with self.subTest(filename=filename):
                    path = Path(tmp) / filename
                    path.write_bytes(content)
                    tools = ReaBackend(None, definitions, {}, target=path).langchain_tools()
                    result = skills.choose("rea", tools, analysis=True)
                    selected = {item["name"] for item in result.included}
                    self.assertEqual(selected & skills.FILE_GUIDES.keys(), expected)

    def test_invalid_guides_never_listed_and_snapshot_is_stable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "example" / "SKILL.md"
            source.parent.mkdir()
            good = "---\nname: example\ndescription: Example\nbackends: [static]\n---\nGuide"
            source.write_text(good, encoding="utf-8")
            valid = skills.read_catalog(root)
            self.assertEqual(len(valid), 1)
            for bad in (
                "no header",
                good.replace("example", "other"),
                good.replace("static", "unknown"),
                good + "x" * skills.MAX_CHARS,
                good.replace("Guide", ""),
                good.replace("name:", "bad:"),
            ):
                source.write_text(bad, encoding="utf-8")
                with self.assertLogs("audit_skills", level="WARNING"):
                    self.assertEqual(skills.read_catalog(root), ())
            with patch.object(skills, "CATALOG", valid):
                guides, _ = skills.select("static", [])
                index, load = skills.helpers(guides)
                self.assertEqual(json.loads(index.invoke({})), {"example": "Example"})
                self.assertTrue(load.invoke({"name": "example"}).endswith("Guide"))
                self.assertIn("unavailable", load.invoke({"name": str(source)}))

    def test_helper_exchanges_survive_but_do_not_count_as_analysis(self):
        call = AIMessage(
            content="", tool_calls=[{"name": "load_skill", "args": {"name": "tool-selection"}, "id": "s"}]
        )
        guide = ToolMessage(content="Optional guidance", name="load_skill", tool_call_id="s")
        failed = ToolMessage(
            content="[rea_open_binary] failed: unavailable", name="rea_open_binary", tool_call_id="b"
        )
        self.assertIn("no inspection evidence", agent.rea_failure_report([guide, failed]))
        turn = agent.Turn([call, guide], 1)
        kept, work = turn.history()
        self.assertIn(guide, kept)
        self.assertEqual(turn.tool_results, 0)
        self.assertEqual((work["tools"], work["results"], work["tool_calls"]), ([], 0, 0))
        self.assertNotIn("Optional guidance", agent.partial_report({"error": "stop", "messages": [guide]}))
        self.assertEqual(context_handoff.summarize_work([guide, failed])["results"], 1)
