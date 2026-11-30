import unittest
from pathlib import Path

import scanner_core
from scanner_core import _declared_rule_id, custom_rule_ids, parse_semgrep

ROOT = Path(__file__).resolve().parents[1]
RULE = (
    "rules:\n"
    "  - id: eval-call\n    languages: [python]\n    message: eval call\n    severity: ERROR\n    pattern: eval(...)\n"
    "  - id: team.no-exec\n    languages: [python]\n    message: exec call\n    severity: WARNING\n    pattern: exec(...)\n"
)


class DeclaredRuleIdTests(unittest.TestCase):
    def test_strips_temp_folder_prefix_only_for_declared_ids(self):
        declared = custom_rule_ids(RULE)
        self.assertEqual(declared, {"eval-call", "team.no-exec"})
        prefix = "C.Users.someone.AppData.Local.Temp.scanner-rules-ab12cd34."
        self.assertEqual(_declared_rule_id(prefix + "eval-call", declared), "eval-call")
        self.assertEqual(_declared_rule_id(prefix + "team.no-exec", declared), "team.no-exec")
        self.assertEqual(_declared_rule_id("eval-call", declared), "eval-call")
        # Not a declared id, or only a partial-word match: leave untouched.
        self.assertEqual(_declared_rule_id(prefix + "other", declared), prefix + "other")
        self.assertEqual(_declared_rule_id(prefix + "xeval-call", declared), prefix + "xeval-call")
        # Presets and local rule folders are never rewritten.
        preset = "python.lang.security.audit.eval-detected.eval-detected"
        self.assertEqual(_declared_rule_id(preset, None), preset)

    def test_longest_declared_id_wins(self):
        self.assertEqual(_declared_rule_id("tmp.a.b", {"b", "a.b"}), "a.b")

    def test_parser_reports_declared_id(self):
        payload = {"results": [{"check_id": "C.Temp.scanner-rules-zz.eval-call", "start": {"line": 2},
                                "extra": {"severity": "ERROR", "message": "eval call"}}]}
        report = parse_semgrep(payload, ROOT / "semgrep_test_eval.py", rule_ids={"eval-call"})
        self.assertEqual(report.findings[0].rule_id, "eval-call")
        self.assertNotIn("scanner-rules", report.format())

    def test_real_semgrep_ids_are_stable_and_path_free(self):
        target = ROOT / "semgrep_test_eval.py"
        first = scanner_core.scan("run_semgrep", target, custom_rule_yaml=RULE)
        second = scanner_core.scan("run_semgrep", target, custom_rule_yaml=RULE)
        self.assertEqual(first.format(), second.format())
        self.assertTrue(first.findings)
        self.assertEqual({f.rule_id for f in first.findings}, {"eval-call"})
        self.assertNotIn("Temp", first.format())


if __name__ == "__main__":
    unittest.main()
