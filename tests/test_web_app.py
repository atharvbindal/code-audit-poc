import tempfile
import unittest
from pathlib import Path

from starlette.testclient import TestClient

import web_app
from registry import _prompt_human_double_check
from tools.semgrep import SEMGREP

RULE = "rules:\n  - id: x\n    languages: [python]\n    message: m\n    severity: INFO\n    pattern: eval(...)\n"


class ApproverHookTests(unittest.TestCase):
    def test_web_approver_decides_custom_rules(self):
        seen = []

        def approver(tool, params, rule):
            seen.append((tool, rule))
            return False

        config = {"configurable": {"approver": approver}}
        self.assertFalse(_prompt_human_double_check(SEMGREP, {"custom_rule_yaml": RULE}, config))
        self.assertEqual(seen, [("run_semgrep", RULE.strip())])
        config["configurable"]["approver"] = lambda *args: True
        self.assertTrue(_prompt_human_double_check(SEMGREP, {"custom_rule_yaml": RULE}, config))

    def test_approver_errors_reject(self):
        def broken(*args):
            raise RuntimeError("ui gone")

        config = {"configurable": {"approver": broken}}
        self.assertFalse(_prompt_human_double_check(SEMGREP, {"custom_rule_yaml": RULE}, config))

    def test_no_custom_rule_needs_no_approval(self):
        config = {"configurable": {"approver": lambda *args: False}}
        self.assertTrue(_prompt_human_double_check(SEMGREP, {"custom_rule_yaml": ""}, config))


class LocalOnlyTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(web_app.app, base_url="http://127.0.0.1:8765")

    def test_rejects_foreign_host_and_cross_site_posts(self):
        self.assertEqual(self.client.get("/api/config", headers={"host": "evil.example"}).status_code, 403)
        self.assertEqual(self.client.post("/api/targets/path", json={"path": "C:\\"}).status_code, 403)
        response = self.client.post(
            "/api/targets/path", json={"path": "C:\\"},
            headers={"x-agent-ui": "1", "origin": "https://evil.example"},
        )
        self.assertEqual(response.status_code, 403)

    def test_upload_sanitizes_name_and_detects_language(self):
        response = self.client.post(
            "/api/targets/upload",
            files={"file": ("../../evil name.py", b"print(1)\n")},
            headers={"x-agent-ui": "1"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()
        self.assertEqual(data["name"], "evil_name.py")
        self.assertEqual(data["language"], "python")
        target = web_app.TARGETS.pop(data["id"])
        self.assertTrue(target.path.resolve().is_relative_to(web_app.UPLOAD_DIR.resolve()))
        import shutil
        shutil.rmtree(target.path.parent, ignore_errors=True)

    def test_static_backend_requires_supported_source(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "app.exe"
            binary.write_bytes(b"MZ")
            target = self.client.post(
                "/api/targets/path", json={"path": str(binary)}, headers={"x-agent-ui": "1"},
            ).json()
            response = self.client.post(
                "/api/chat", json={"message": "scan", "target_id": target["id"], "backend": "static"},
                headers={"x-agent-ui": "1"},
            )
            self.assertEqual(response.status_code, 400)
            self.assertIn("static scanners", response.json()["error"])
            web_app.TARGETS.pop(target["id"], None)


class RestartTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(web_app.app, base_url="http://127.0.0.1:8765")

    def test_version_identifies_this_build(self):
        data = self.client.get("/api/version").json()
        self.assertEqual((data["app"], data["build"]), (web_app.APP_ID, web_app.BUILD_ID))

    def test_shutdown_requires_header_and_refuses_during_analysis(self):
        from types import SimpleNamespace
        from unittest.mock import patch

        self.assertEqual(self.client.post("/api/shutdown").status_code, 403)
        server = SimpleNamespace(should_exit=False)
        busy = web_app.Conversation("busy", "t", "static", "x", 0.0, busy=True)
        with patch.object(web_app, "SERVER", server), patch.dict(web_app.CONVERSATIONS, {"busy": busy}):
            self.assertEqual(self.client.post("/api/shutdown", headers={"x-agent-ui": "1"}).status_code, 409)
            self.assertFalse(server.should_exit)
            busy.busy = False
            self.assertEqual(self.client.post("/api/shutdown", headers={"x-agent-ui": "1"}).status_code, 200)
            self.assertTrue(server.should_exit)


if __name__ == "__main__":
    unittest.main()
