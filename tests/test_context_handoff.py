import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from langchain.agents import create_agent
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, AIMessageChunk, HumanMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from starlette.testclient import TestClient

import agent
import context_handoff
import model_client
import model_config
import web_app

UI = {"x-agent-ui": "1"}
ROOT = Path(__file__).resolve().parents[1]


class HandoffUnitTests(unittest.TestCase):
    def test_keeps_answered_calls_and_drops_an_unanswered_one(self):
        messages = [
            HumanMessage(content="scan"),
            AIMessage(content="", tool_calls=[{"name": "run_ruff", "args": {}, "id": "a"}]),
            ToolMessage(content="Ruff findings ...", tool_call_id="a", name="run_ruff"),
            AIMessage(content="", tool_calls=[{"name": "run_lizard", "args": {}, "id": "b"}]),  # never answered
        ]
        kept, work = context_handoff.handoff(messages, "the tool-round limit (1) was reached.")
        self.assertEqual([m.type for m in kept], ["human", "ai", "tool", "ai"])
        self.assertEqual(kept[1].tool_calls[0]["id"], "a")
        self.assertIn("[Context handoff]", kept[-1].content)
        self.assertIn("tool-round limit", kept[-1].content)
        self.assertEqual((work["results"], work["tools"]), (1, ["run_ruff"]))

    def test_unwrap_finds_the_cause_inside_exception_groups(self):
        from langgraph.errors import GraphRecursionError

        group = ExceptionGroup("unhandled errors in a TaskGroup", [ExceptionGroup("inner", [GraphRecursionError("limit")])])
        self.assertIsInstance(context_handoff.unwrap(group), GraphRecursionError)


class Looping(BaseChatModel):
    """Calls run_ruff with a new id every time, so the turn hits the round limit."""
    calls: int = 0

    @property
    def _llm_type(self):
        return "looping"

    def bind_tools(self, tools, **kwargs):
        return self

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        if any(isinstance(m, AIMessage) and "[Context handoff]" in str(m.content) for m in messages):
            tool_results = sum(1 for m in messages if m.type == "tool")
            message = AIMessage(content=f"Continuing with {tool_results} earlier results. Done.")
        else:
            self.calls += 1
            message = AIMessage(content="", tool_calls=[{"name": "run_ruff", "args": {}, "id": f"call{self.calls}"}])
        return ChatResult(generations=[ChatGeneration(message=message)])


class WebHandoffTests(unittest.TestCase):
    def test_round_limit_hands_context_to_the_next_turn(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        model = Looping()
        patches = [
            patch.object(model_config, "CONFIG_PATH", Path(directory.name) / "openai_config.txt"),
            patch.object(agent, "STATIC_TOOL_ROUNDS", 2),
            patch.object(agent, "build_agent_executor",
                         lambda cfg, specs, prompt, extra=(): create_agent(model=model, tools=[s.tool for s in specs] + list(extra), system_prompt=prompt)),
        ]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)
        model_config.save_model_config("http://localhost:1/v1", "fixture", "")
        client = TestClient(web_app.app, base_url="http://127.0.0.1:8765")
        target = client.post("/api/targets/path", json={"path": str(ROOT / "semgrep_test_eval.py")}, headers=UI).json()

        def turn(body):
            events, kind = [], None
            with client.stream("POST", "/api/chat", json=body, headers=UI) as response:
                for line in response.iter_lines():
                    if line.startswith("event:"):
                        kind = line[6:].strip()
                    elif line.startswith("data:") and kind:
                        events.append((kind, json.loads(line[5:])))
            return events

        first = turn({"message": "scan", "target_id": target["id"], "backend": "static"})
        kinds = [kind for kind, _ in first]
        self.assertIn("handoff", kinds)
        handoff = dict(first)["handoff"]
        self.assertGreaterEqual(handoff["results"], 1)
        self.assertIn("tool-round limit", handoff["reason"])
        conversation_id = dict(first)["conversation"]["id"]
        history = web_app.CONVERSATIONS[conversation_id].history
        self.assertTrue(any(m.type == "tool" for m in history))        # evidence kept
        self.assertIn("[Context handoff]", history[-1].content)

        second = turn({"message": "continue", "conversation_id": conversation_id})
        final = [d["text"] for kind, d in second if kind == "message" and d.get("final")]
        self.assertTrue(final and "earlier results" in final[-1], second)
        web_app.CONVERSATIONS.pop(conversation_id, None)
        web_app.TARGETS.pop(target["id"], None)
        time.sleep(0)


class ThoughtSignatureTests(unittest.TestCase):
    def test_extra_content_is_sent_back_with_the_same_tool_call(self):
        llm = model_client.ProviderFieldChatOpenAI(model="m", api_key="x", base_url="http://localhost:1/v1")
        signature = {"google": {"thought_signature": "SIG"}}
        response = {"id": "1", "object": "chat.completion", "created": 0, "model": "m", "choices": [{
            "index": 0, "finish_reason": "tool_calls", "message": {"role": "assistant", "content": None, "tool_calls": [
                {"id": "call_1", "type": "function", "function": {"name": "f", "arguments": "{}"}, "extra_content": signature}]}}]}
        message = llm._create_chat_result(response).generations[0].message
        payload = llm._get_request_payload([HumanMessage(content="hi"), message, ToolMessage(content="ok", tool_call_id="call_1")])
        assistant = next(m for m in payload["messages"] if m["role"] == "assistant")
        self.assertEqual(assistant["tool_calls"][0]["extra_content"], signature)

    def test_streamed_signature_survives_chunk_merging_and_lives_on_the_message(self):
        signature = {"google": {"thought_signature": "SIG"}}
        first = model_client.ProviderFieldChatOpenAI(model="m", api_key="x", base_url="http://localhost:1/v1")

        def chunk(delta):
            return {"id": "1", "object": "chat.completion.chunk", "created": 0, "model": "m",
                    "choices": [{"index": 0, "delta": delta, "finish_reason": None}]}

        start = {"index": 0, "id": "call_s", "type": "function", "function": {"name": "f", "arguments": ""}, "extra_content": signature}
        deltas = [{"role": "assistant", "tool_calls": [start]},
                  {"tool_calls": [{"index": 0, "function": {"arguments": "{}"}}]},
                  {"tool_calls": [{"index": 0, "id": "call_s", "extra_content": signature}]}]   # a repeated signature
        merged = None
        for delta in deltas:
            piece = first._convert_chunk_to_generation_chunk(chunk(delta), AIMessageChunk, {}).message
            merged = piece if merged is None else merged + piece
        message = AIMessage(content="", tool_calls=merged.tool_calls, additional_kwargs=merged.additional_kwargs)

        # A different client instance (as after a new turn or restart) reads the signature from the history alone.
        second = model_client.ProviderFieldChatOpenAI(model="m", api_key="x", base_url="http://localhost:1/v1")
        payload = second._get_request_payload([HumanMessage(content="hi"), message, ToolMessage(content="ok", tool_call_id="call_s")])
        assistant = next(m for m in payload["messages"] if m["role"] == "assistant")
        self.assertEqual(assistant["tool_calls"][0]["extra_content"], signature)               # not "SIGSIG"
        self.assertNotIn(model_client.EXTRA_KEY, json.dumps(payload))                          # never sent as its own field
        self.assertFalse(hasattr(model_client, "_EXTRA_BY_CALL_ID"))                           # no process-wide cache

    def test_reused_call_ids_keep_their_own_message_signature(self):
        model = model_client.ProviderFieldChatOpenAI(model="fixture", api_key="x", base_url="http://localhost:1/v1")
        messages = []
        for signature in ("first", "second", None):
            pairs = [["same", {"signature": signature}]] if signature else []
            messages.extend([HumanMessage(content="hi"),
                             AIMessage(content="", tool_calls=[{"name": "f", "args": {}, "id": "same"}],
                                       additional_kwargs={model_client.EXTRA_KEY: pairs}),
                             ToolMessage(content="ok", tool_call_id="same")])
        payload = model._get_request_payload(messages)
        calls = [m["tool_calls"][0] for m in payload["messages"] if m["role"] == "assistant"]
        self.assertEqual([c.get("extra_content") for c in calls], [{"signature": "first"}, {"signature": "second"}, None])

    def test_messages_without_signatures_are_unchanged(self):
        llm = model_client.ProviderFieldChatOpenAI(model="m", api_key="x", base_url="http://localhost:1/v1")
        message = AIMessage(content="", tool_calls=[{"name": "f", "args": {}, "id": "plain"}])
        payload = llm._get_request_payload([HumanMessage(content="hi"), message, ToolMessage(content="ok", tool_call_id="plain")])
        assistant = next(m for m in payload["messages"] if m["role"] == "assistant")
        self.assertNotIn("extra_content", assistant["tool_calls"][0])

    def test_reasoning_tags_are_hidden_from_answers(self):
        self.assertEqual(agent.message_text(AIMessage(content="<thought>plan</thought>\n## Report")), "## Report")
        self.assertEqual(agent.message_text(ToolMessage(content="<thought>x</thought>", tool_call_id="1")), "<thought>x</thought>")


if __name__ == "__main__":
    unittest.main()
