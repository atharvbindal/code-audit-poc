import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from starlette.testclient import TestClient

import model_config
import web_app

UI = {"x-agent-ui": "1"}


class ModelConfigTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name) / model_config.CONFIG_FILE_NAME
        self.patch = patch.object(model_config, "CONFIG_PATH", self.path)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.directory.cleanup()

    def test_unconfigured_has_no_provider_fallback(self):
        # An old deepseek_api_key.txt beside the config must no longer be used.
        (self.path.parent / "deepseek_api_key.txt").write_text("sk-old-deepseek", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "not configured"):
            model_config.load_model_config()

    def test_save_load_keep_and_clear_key(self):
        model_config.save_model_config("https://example.test/v1/", "m1", "sk-secret-1234")
        cfg = model_config.load_model_config()
        self.assertEqual(cfg, {"api_key": "sk-secret-1234", "base_url": "https://example.test/v1", "model": "m1"})

        model_config.save_model_config("https://other.test/v1", "m2", None)  # keep key
        self.assertEqual(model_config.load_model_config()["api_key"], "sk-secret-1234")

        with self.assertRaisesRegex(ValueError, "API key"):
            model_config.save_model_config("https://other.test/v1", "m2", "")  # remote needs a key
        self.assertEqual(model_config.load_model_config()["model"], "m2")

    def test_local_server_needs_no_key(self):
        cfg = model_config.save_model_config("http://localhost:11434/v1", "llama3.1", "")
        self.assertEqual(cfg["api_key"], "")
        self.assertEqual(model_config.client_api_key(model_config.load_model_config()), model_config.NO_KEY_PLACEHOLDER)

    def test_rejects_plain_http_remote_and_injection(self):
        with self.assertRaisesRegex(ValueError, "https"):
            model_config.save_model_config("http://api.example.com/v1", "m", "sk-1")
        with self.assertRaisesRegex(ValueError, "line breaks"):
            model_config.save_model_config("https://api.example.com/v1", "m\nAPI_KEY=x", "sk-1")
        with self.assertRaisesRegex(ValueError, "Base URL"):
            model_config.save_model_config("api.example.com", "m", "sk-1")

    def test_key_hint_shows_only_last_four(self):
        self.assertEqual(model_config.key_hint("sk-abcdefgh1234"), "...1234")
        self.assertEqual(model_config.key_hint("short"), "(saved)")
        self.assertEqual(model_config.key_hint(""), "")


class _FakeOpenAI(BaseHTTPRequestHandler):
    seen = []

    def do_POST(self):
        length = int(self.headers.get("content-length", 0))
        body = json.loads(self.rfile.read(length))
        _FakeOpenAI.seen.append((self.path, self.headers.get("authorization"), body))
        if body.get("model") == "no-tools":
            self._reply(400, {"error": {"message": "model does not support tools"}})
            return
        self._reply(200, {
            "id": "x", "object": "chat.completion", "created": 0, "model": body["model"],
            "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "OK"}}],
        })

    def _reply(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class SettingsApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeOpenAI)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}/v1"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name) / model_config.CONFIG_FILE_NAME
        self.patch = patch.object(model_config, "CONFIG_PATH", self.path)
        self.patch.start()
        self.client = TestClient(web_app.app, base_url="http://127.0.0.1:8765")
        _FakeOpenAI.seen.clear()

    def tearDown(self):
        self.patch.stop()
        self.directory.cleanup()

    def test_unconfigured_then_saved_and_key_never_returned(self):
        data = self.client.get("/api/settings").json()
        self.assertFalse(data["configured"])
        response = self.client.post("/api/settings", json={
            "base_url": "https://api.example.com/v1", "model": "gpt-x", "api_key": "sk-secret-9876",
        }, headers=UI)
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()
        self.assertTrue(data["configured"])
        self.assertEqual(data["key_hint"], "...9876")
        for payload in (response.text, self.client.get("/api/settings").text, self.client.get("/api/config").text):
            self.assertNotIn("sk-secret-9876", payload)

    def test_settings_writes_need_ui_header(self):
        response = self.client.post("/api/settings", json={"base_url": "https://evil.test/v1", "model": "m", "api_key": "k"})
        self.assertEqual(response.status_code, 403)
        self.assertFalse(self.path.exists())

    def test_connection_test_uses_saved_key_and_tools(self):
        self.client.post("/api/settings", json={"base_url": self.base, "model": "fake-1", "api_key": "sk-local-key"}, headers=UI)
        result = self.client.post("/api/settings/test", json={"base_url": self.base, "model": "fake-1", "api_key": ""}, headers=UI).json()
        self.assertTrue(result["ok"], result)
        path, auth, body = _FakeOpenAI.seen[-1]
        self.assertEqual(path, "/v1/chat/completions")
        self.assertEqual(auth, "Bearer sk-local-key")
        self.assertEqual(body["tools"][0]["function"]["name"], "connection_check")

    def test_connection_test_explains_missing_tool_support(self):
        result = self.client.post("/api/settings/test", json={"base_url": self.base, "model": "no-tools"}, headers=UI).json()
        self.assertFalse(result["ok"])
        self.assertIn("tool calling", result["error"])

    def test_connection_test_reports_unreachable_server(self):
        result = self.client.post("/api/settings/test", json={"base_url": "http://127.0.0.1:9/v1", "model": "m"}, headers=UI).json()
        self.assertFalse(result["ok"])
        self.assertIn("Could not connect", result["error"])


if __name__ == "__main__":
    unittest.main()
