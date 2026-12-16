import re
import unittest
from pathlib import Path

import agent
import web_app

ROOT = Path(__file__).resolve().parents[1]


def sanitizer_tags(name: str) -> set[str]:
    script = (ROOT / "web" / "markdown.js").read_text(encoding="utf-8")
    block = re.search(r"const " + name + r" = new Set\(\(([\s\S]*?)\)\.split", script).group(1)
    return set(" ".join(re.findall(r'"([^"]*)"', block)).split())


class OutputRuleTests(unittest.TestCase):
    def test_core_rules_are_about_content_not_format(self):
        self.assertNotIn("ASCII", agent.STATIC_CORE)
        self.assertNotIn("Markdown", agent.STATIC_CORE)
        for rule in ("detection-only", "Use only information from tool output", "Do not retry"):
            self.assertIn(rule, agent.STATIC_CORE)

    def test_cli_keeps_plain_ascii(self):
        target = ROOT / "semgrep_test_eval.py"
        specs, summary = agent.scanner_specs_for(target, "static")
        prompt, sections = agent.build_system_prompt(target, "static", specs, summary,
                                                     report_format=agent.CLI_FORMAT, report_format_source="agent.CLI_FORMAT")
        self.assertIn("plain ASCII", prompt)
        self.assertNotIn(web_app.WEB_FORMAT, prompt)
        self.assertEqual(next(s["source"] for s in sections if s["id"] == "format"), "agent.CLI_FORMAT")

    def test_web_format_matches_what_the_chat_renders(self):
        allowed, dropped = sanitizer_tags("ALLOWED"), sanitizer_tags("DROP")
        may_use = re.search(r"HTML you may use:(.*?)Anything else is removed", web_app.WEB_FORMAT, re.S).group(1)
        for tag in re.findall(r"<(\w+)>", may_use):
            self.assertIn(tag, allowed, f"the prompt offers <{tag}> but the chat removes it")
        self.assertIn("table", allowed)
        for tag in ("script", "style", "iframe", "form"):
            self.assertIn(tag, dropped, f"the prompt says <{tag}> is removed but the chat keeps it")
        self.assertNotIn("ASCII", web_app.WEB_FORMAT)
        self.assertIn("fenced code block", web_app.WEB_FORMAT)

    def test_severity_words_match_the_badge_renderer(self):
        script = (ROOT / "web" / "app.js").read_text(encoding="utf-8")
        self.assertIn('["HIGH", "MEDIUM", "LOW"].includes(text)', script)
        self.assertIn("exactly HIGH, MEDIUM, or LOW", web_app.WEB_FORMAT)

    def test_evidence_is_labelled_and_quoted_with_line_numbers(self):
        for rule in (web_app.WEB_FORMAT, agent.CLI_FORMAT):
            self.assertIn("  41 | code", rule)
            self.assertIn("exactly", rule)                  # copied from the scanner, never retyped
        self.assertIn("path:line, tool, rule and severity", web_app.WEB_FORMAT)
        self.assertIn("never put the location inside the code block", web_app.WEB_FORMAT)
        import audit_skills
        guide = next(g for g in audit_skills.CATALOG if g.name == "report-generation")
        self.assertIn("file:line", guide.body)


if __name__ == "__main__":
    unittest.main()
