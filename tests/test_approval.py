import io
import os
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from unittest.mock import patch

from langchain_core.runnables import RunnableConfig
from langchain_core.tools import StructuredTool

import registry
from tools.semgrep import SEMGREP


class ApprovalTests(unittest.TestCase):
    def test_real_pipe_and_nul_reject_without_waiting(self):
        command = [sys.executable, "-B", "-c", "import registry; print(registry._read_user_choice())"]
        for options in ({"input": "y\n"}, {"stdin": subprocess.DEVNULL}):
            with self.subTest(stdin=options):
                completed = subprocess.run(command, capture_output=True, text=True, timeout=10, check=True, **options)
                self.assertEqual(completed.stdout.strip(), "n")

    def test_noninteractive_guard_never_runs_custom_rule(self):
        calls = []

        def scanner(custom_rule_yaml: str = "", config: RunnableConfig = None) -> str:
            """Fixture scanner that must never execute without approval."""
            calls.append(True)
            return "executed"

        spec = replace(SEMGREP, tool=StructuredTool.from_function(scanner))
        guarded = registry.guard(spec)
        with patch.object(registry, "_interactive_stdin", return_value=False), redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()) as output:
            result = guarded.tool.invoke({"custom_rule_yaml": "rules: []"})
        self.assertIn("cancelled", result)
        self.assertIn("Do not retry", result)
        self.assertEqual(calls, [])
        self.assertEqual(output.getvalue(), "")

    def test_explicit_auto_approval_still_works_without_terminal(self):
        with patch.object(registry, "_interactive_stdin", side_effect=AssertionError("must not prompt")):
            self.assertTrue(registry._prompt_human_double_check(SEMGREP, {"custom_rule_yaml": "rules: []"}, {"configurable": {"auto_approve": True}}))

    @unittest.skipUnless(os.name == "nt", "Windows console key handling")
    def test_windows_enter_rejects_and_only_explicit_y_approves(self):
        for key, expected in (("\r", "n"), ("y", "y"), ("n", "n")):
            with self.subTest(key=repr(key)), patch.object(registry, "_interactive_stdin", return_value=True), patch.object(registry.sys.stdin, "isatty", return_value=True), patch("msvcrt.kbhit", return_value=False), patch("msvcrt.getwch", return_value=key), redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()) as output:
                self.assertEqual(registry._read_user_choice(), expected)
                self.assertEqual(output.getvalue(), "")

    def test_missing_closed_or_broken_stdin_rejects(self):
        for stdin in (None, io.StringIO("y\n")):
            with self.subTest(stdin=stdin), patch.object(registry.sys, "stdin", stdin):
                self.assertFalse(registry._interactive_stdin())
                self.assertEqual(registry._read_user_choice(), "n")


if __name__ == "__main__":
    unittest.main()
