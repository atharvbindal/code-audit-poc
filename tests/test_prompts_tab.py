import time
import unittest
from pathlib import Path
from unittest.mock import patch

from starlette.testclient import TestClient

import web_app

ROOT = Path(__file__).resolve().parents[1]
UI = {"x-agent-ui": "1"}


class PromptsEndpointTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(web_app.app, base_url="http://127.0.0.1:8765")
        self.target = self.client.post("/api/targets/path", json={"path": str(ROOT / "semgrep_test_eval.py")}, headers=UI).json()

    def tearDown(self):
        web_app.TARGETS.pop(self.target["id"], None)
        web_app.CONVERSATIONS.pop("prompt-test", None)

    def test_preview_for_a_target(self):
        data = self.client.get("/api/pipeline", params={"target_id": self.target["id"], "backend": "static"}).json()
        self.assertEqual(data["mode"], "preview")
        self.assertEqual([s["id"] for s in data["stages"]], ["request", "discovery", "selection", "prompt", "model", "loop", "guard", "scanners", "results"])
        selection = next(s for s in data["stages"] if s["id"] == "selection")
        self.assertTrue(any("Cppcheck" in line for line in selection["details"]))  # explains what was left out
        self.assertEqual(data["stats"]["characters"], len(data["prompt"]))
        self.assertEqual({t["name"] for t in data["tools"]}, {"run_semgrep", "run_ruff", "run_lizard"})

    def test_conversation_shows_what_was_sent_and_the_trace(self):
        sent = {"prompt": "EXACT PROMPT", "sections": [{"id": "core", "title": "Core rules", "source": "x", "text": "EXACT PROMPT", "separator": ""}],
                "tools": [{"name": "run_ruff", "description": "d", "schema": {}, "kind": "scanner"}], "at": time.time()}
        web_app.CONVERSATIONS["prompt-test"] = web_app.Conversation(
            "prompt-test", self.target["id"], "static", "t", time.time(), last_prompt=sent,
            events=[{"type": "user", "text": "scan"}, {"type": "tool_call", "id": "1", "name": "run_ruff", "args": {}}, {"type": "context", "tokens": 5}])
        data = self.client.get("/api/pipeline", params={"conversation_id": "prompt-test"}).json()
        self.assertEqual(data["mode"], "sent")
        self.assertEqual(data["prompt"], "EXACT PROMPT")
        self.assertEqual([e["type"] for e in data["conversation"]["trace"]], ["user", "tool_call"])

    def test_requires_a_target(self):
        self.assertEqual(self.client.get("/api/pipeline").status_code, 404)
        self.assertEqual(self.client.get("/api/pipeline", params={"target_id": self.target["id"], "backend": "bogus"}).status_code, 400)


class StaleServerTests(unittest.TestCase):
    def test_version_reports_whether_disk_code_changed(self):
        client = TestClient(web_app.app, base_url="http://127.0.0.1:8765")
        web_app._DISK_BUILD.clear()
        self.assertFalse(client.get("/api/version").json()["stale"])
        web_app._DISK_BUILD.clear()
        with patch.object(web_app, "_build_id", return_value="changed-on-disk"):
            data = client.get("/api/version").json()
        web_app._DISK_BUILD.clear()
        self.assertTrue(data["stale"])
        self.assertEqual(data["disk_build"], "changed-on-disk")


if __name__ == "__main__":
    unittest.main()
