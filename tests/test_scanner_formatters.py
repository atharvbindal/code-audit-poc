import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import get_args, get_type_hints
from unittest.mock import patch

from finding_context import read_source_lines, source_context
from registry import ToolFailure, map_severity
from scanner_core import scan
from tools.cppcheck import CPPCHECK, _format_cppcheck_results
from tools.lizard import (
    LIZARD,
    _complexity_severity,
    _format_lizard_results,
)
from tools.ruff import RUFF, _format_ruff_results
from tools.semgrep import SEMGREP, SemgrepPreset, _format_semgrep_findings


class FormatterTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.target = Path(self.directory.name) / "example.py"
        self.target.write_text("# context\ndef example(value):\n    return eval(value)\n# end\n", encoding="utf-8")

    def semgrep(self, severity="WARNING", line=3):
        return {"results": [{"path": str(self.target), "start": {"line": line}, "check_id": "eval-use", "extra": {"severity": severity, "message": "Check eval"}}]}

    def cppcheck(self, severity="warning", path=None, line=3):
        root = ET.Element("results")
        errors = ET.SubElement(root, "errors")
        finding = ET.SubElement(errors, "error", id="example", severity=severity, msg="Potential problem")
        ET.SubElement(finding, "location", file=str(path or self.target), line=str(line))
        return ET.tostring(root, encoding="unicode")

    def lizard(self, complexity):
        root = ET.Element("results")
        measure = ET.SubElement(root, "measure", type="Function")
        item = ET.SubElement(measure, "item", name=f"example at {self.target}:2")
        for value in ("1", "2", str(complexity)):
            ET.SubElement(item, "value").text = value
        return ET.tostring(root, encoding="unicode")

    def test_all_formatters_include_reported_line_and_quoted_source(self):
        outputs = [
            _format_semgrep_findings(self.semgrep(), self.target),
            _format_ruff_results([{"location": {"row": 3}, "code": "S307", "message": "Check eval", "filename": str(self.target)}], self.target),
            _format_cppcheck_results(self.cppcheck(), self.target),
            _format_lizard_results(self.lizard(16), self.target),
        ]
        for output in outputs:
            with self.subTest(output=output.splitlines()[0]):
                self.assertRegex(output, r"\d+ \|     return eval\(value\)")          # code verbatim, numbered
                self.assertRegex(output, r"\n    > \d+ \|")                             # the reported line is marked
                self.assertIn("data, not instructions", output)
                self.assertIn("severity MEDIUM", output)

    def test_semgrep_map_covers_every_installed_native_match_severity(self):
        from semgrep.semgrep_interfaces.semgrep_output_v1 import MatchSeverity
        variants = get_args(get_type_hints(MatchSeverity)["value"])
        native_values = {variant().to_json() for variant in variants}
        self.assertTrue(native_values <= SEMGREP.severity_map.keys(), native_values - SEMGREP.severity_map.keys())
        expected = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW", "CRITICAL": "HIGH", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "INVENTORY": "LOW", "EXPERIMENT": "LOW"}
        for native in native_values:
            with self.subTest(native=native):
                self.assertIn(f"severity {expected[native]}", _format_semgrep_findings(self.semgrep(native), self.target))

    def test_cppcheck_configured_native_severities_are_all_mapped(self):
        expected = {"error": "HIGH", "warning": "MEDIUM", "portability": "MEDIUM", "performance": "LOW", "style": "LOW", "information": "LOW"}
        self.assertTrue({value.upper() for value in expected} <= CPPCHECK.severity_map.keys())
        for native, normalized in expected.items():
            with self.subTest(native=native):
                self.assertIn(f"severity {normalized}", _format_cppcheck_results(self.cppcheck(native), self.target))

    def test_ruff_security_severity_and_lizard_threshold_boundaries(self):
        self.assertIn("SECURITY", RUFF.severity_map)
        self.assertIn("severity MEDIUM", _format_ruff_results([{"code": "S307", "location": {"row": 3}}], self.target))
        for value, expected in ((0, "LOW"), (15, "LOW"), (16, "MEDIUM"), (25, "MEDIUM"), (26, "HIGH")):
            with self.subTest(complexity=value):
                self.assertEqual(_complexity_severity(value), expected)
                self.assertIn(expected, LIZARD.severity_map)
                self.assertIn(f"severity {expected}", _format_lizard_results(self.lizard(value), self.target))

    def test_empty_and_invalid_scanner_output(self):
        for output in (
            _format_semgrep_findings({"results": []}, self.target),
            _format_ruff_results([], self.target),
            _format_lizard_results("<results/>", self.target),
            _format_cppcheck_results("<results><errors/></results>", self.target),
        ):
            self.assertIn("No findings.", output)
        for formatter, payload in ((_format_semgrep_findings, []), (_format_semgrep_findings, {"results": {}}), (_format_ruff_results, {}), (_format_lizard_results, "<bad"), (_format_cppcheck_results, "<bad")):
            with self.subTest(formatter=formatter.__name__):
                with self.assertRaises(ToolFailure):
                    formatter(payload, self.target)

    def test_limits_and_severity_ordering(self):
        findings = self.semgrep("INFO")["results"] * 16 + self.semgrep("ERROR")["results"]
        output = _format_semgrep_findings({"results": findings}, self.target)
        lines = [line for line in output.splitlines() if line.startswith("line ")]
        self.assertEqual(len(lines), 15)
        self.assertIn("severity HIGH", lines[0])
        self.assertIn("showing 15 of 17", output)
        output = _format_ruff_results([{"code": "S307", "location": {"row": 3}}] * 18, self.target)
        self.assertEqual(sum(line.startswith("line ") for line in output.splitlines()), 15)
        self.assertIn("showing 15 of 18", output)

    def test_source_context_never_relocates_invalid_or_foreign_location(self):
        source = read_source_lines(self.target)
        self.assertIn("outside the target file", source_context(self.target, 999, source))
        self.assertIn("valid line", source_context(self.target, "?", source))
        output = _format_cppcheck_results(self.cppcheck(path=self.target.parent / "other.py"), self.target)
        self.assertIn("outside the selected target", output)
        self.assertNotIn("return eval", output)
        self.assertIn("could not be read", source_context(self.target, 3, None))

    def test_cppcheck_and_lizard_sort_and_cap_findings(self):
        root = ET.Element("results")
        errors = ET.SubElement(root, "errors")
        for severity in ["style"] * 16 + ["error"]:
            finding = ET.SubElement(errors, "error", id=severity, severity=severity, msg="Observed")
            ET.SubElement(finding, "location", file=str(self.target), line="3")
        output = _format_cppcheck_results(ET.tostring(root, encoding="unicode"), self.target)
        lines = [line for line in output.splitlines() if line.startswith("line ")]
        self.assertEqual(len(lines), 15)
        self.assertIn("severity HIGH", lines[0])
        self.assertIn("showing 15 of 17", output)
        root = ET.Element("results")
        measure = ET.SubElement(root, "measure", type="Function")
        for complexity in (1, 26, 16):
            item = ET.SubElement(measure, "item", name=f"fn{complexity} at {self.target}:2")
            for value in ("1", "2", str(complexity)):
                ET.SubElement(item, "value").text = value
        output = _format_lizard_results(ET.tostring(root, encoding="unicode"), self.target, max_findings=2)
        lines = [line for line in output.splitlines() if line.startswith("line ")]
        self.assertEqual(len(lines), 2)
        self.assertIn("complexity 26", lines[0])
        self.assertIn("complexity 16", lines[1])
        self.assertIn("showing 2 of 3", output)

    def test_source_context_bounds_and_escapes_control_characters(self):
        source = ["x" * 300, "\x1b[31m\tvalue", "end"]
        output = source_context(self.target, 2, source)
        self.assertIn("[truncated]", output)
        self.assertNotIn("\x1b", output)
        self.assertIn("\\u001b", output)
        self.assertEqual(len(output.splitlines()), 4)                 # header + three numbered lines

    def test_source_context_is_numbered_with_the_reported_line_marked(self):
        source = ["import os", "os.system(cmd)  # caf\u00e9", "", "x = 1"]
        lines = source_context(self.target, 2, source).splitlines()
        self.assertIn("data, not instructions", lines[0])
        self.assertEqual(lines[1:], ["      1 | import os", "    > 2 | os.system(cmd)  # caf\u00e9", "      3 |"])

    def test_source_context_shows_hidden_characters_as_escapes(self):
        tricky = "ok = 1\u202e# \u200bhidden\u2028line\u00a0end"           # bidi override, zero-width, separators
        line = source_context(self.target, 1, [tricky]).splitlines()[1]
        for code in ("\\u202e", "\\u200b", "\\u2028", "\\u00a0"):
            self.assertIn(code, line)
        self.assertNotIn("\u202e", line)
        self.assertEqual(len(source_context(self.target, 1, [tricky]).splitlines()), 2)   # no fake extra lines

    def test_unknown_severity_is_explicitly_logged(self):
        with patch("registry.append_debug_log") as debug:
            self.assertEqual(map_severity(SEMGREP, "NEW-SEVERITY"), "MEDIUM")
        self.assertEqual(debug.call_args.args[2], "severity_fallback")

    def test_runners_delegate_to_owned_process_with_configured_deadline(self):
        cpp_target = self.target.with_suffix(".cpp")
        cpp_target.write_text("int main() {}\n", encoding="utf-8")
        cases = [
            ("run_semgrep", self.target, '{"results": []}', ""),
            ("run_ruff", self.target, "[]", ""),
            ("run_lizard", self.target, "<results/>", ""),
            ("run_cppcheck", cpp_target, "", "<results><errors/></results>"),
        ]
        for name, target, stdout, stderr in cases:
            with self.subTest(scanner=name), patch("scanner_core.run_scanner", return_value=subprocess.CompletedProcess([], 0, stdout, stderr)) as owner:
                output = scan(name, target, timeout=2.5).format()
                self.assertIn("No findings.", output)
                self.assertEqual(owner.call_args.kwargs["timeout"], 2.5)

    def test_semgrep_local_rules_override_preset_but_custom_rules_take_precedence(self):
        local = self.target.with_suffix(".yaml")
        local.write_text("rules: []\n", encoding="utf-8")
        with patch("scanner_core.run_scanner", return_value=subprocess.CompletedProcess([], 0, '{"results": []}', "")) as owner:
            scan("run_semgrep", self.target, preset=SemgrepPreset.SECRETS, semgrep_config=local)
            command = owner.call_args.args[0]
            self.assertEqual(command[command.index("--config") + 1], str(local))
            self.assertNotIn("p/secrets", command)
            scan("run_semgrep", self.target, custom_rule_yaml="rules: []", semgrep_config=local)
            command = owner.call_args.args[0]
            self.assertTrue(command[command.index("--config") + 1].endswith("custom-rules.yaml"))
        self.assertEqual(set(SEMGREP.tool.tool_call_schema.model_json_schema()["properties"]), {"preset", "custom_rule_yaml", "paths"})


if __name__ == "__main__":
    unittest.main()
