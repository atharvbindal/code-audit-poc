"""OpenAI-compatible chat client that keeps provider-specific tool-call fields.

Gemini 3.x models (and others served through Google's OpenAI-compatible
endpoint) attach `extra_content.google.thought_signature` to every tool call
and reject the next request with HTTP 400 ("Function call is missing a
thought_signature") unless it is sent back with that tool call. LangChain's
ChatOpenAI drops unknown tool-call fields, so this subclass stores them on the
assistant message they arrived with, under additional_kwargs[EXTRA_KEY], and
puts them back on the same tool call when the conversation is sent again.

Keeping them on the message (not in a process-wide cache) means a signature
lives exactly as long as the conversation history that needs it. They are kept
as a list of [tool_call_id, extra_content] pairs because LangChain merges
streamed chunks by concatenating lists, while merging dicts would concatenate
the signature strings themselves. Other providers never send `extra_content`,
so nothing changes for them.
"""
from __future__ import annotations

from typing import Any

from langchain_core.messages import AIMessage
from langchain_openai import ChatOpenAI

EXTRA_KEY = "tool_call_extra_content"


def _extras(tool_calls: Any) -> list[list[Any]]:
    """[id, extra_content] for each tool call (in a response or stream delta) that carries extra_content."""
    pairs = []
    for call in tool_calls or []:
        data = call if isinstance(call, dict) else getattr(call, "model_dump", lambda: {})()
        if data.get("id") and data.get("extra_content"):
            pairs.append([data["id"], data["extra_content"]])
    return pairs


def _remember(message: Any, pairs: list[list[Any]]) -> None:
    if pairs:
        message.additional_kwargs[EXTRA_KEY] = [*message.additional_kwargs.get(EXTRA_KEY, []), *pairs]


def _as_dict(response: Any) -> dict:
    return response if isinstance(response, dict) else response.model_dump()


class ProviderFieldChatOpenAI(ChatOpenAI):
    def _create_chat_result(self, response: Any, generation_info: dict | None = None):
        result = super()._create_chat_result(response, generation_info)
        for choice, generation in zip(_as_dict(response).get("choices") or [], result.generations):
            _remember(generation.message, _extras((choice.get("message") or {}).get("tool_calls")))
        return result

    def _convert_chunk_to_generation_chunk(self, chunk: dict, default_chunk_class: type, base_generation_info: dict | None):
        generation = super()._convert_chunk_to_generation_chunk(chunk, default_chunk_class, base_generation_info)
        if generation is not None:
            pairs = [pair for choice in (chunk or {}).get("choices") or []
                     for pair in _extras((choice.get("delta") or {}).get("tool_calls"))]
            _remember(generation.message, pairs)
        return generation

    def _get_request_payload(self, input_: Any, *, stop: list[str] | None = None, **kwargs: Any) -> dict:
        payload = super()._get_request_payload(input_, stop=stop, **kwargs)
        # Chat Completions serializes one entry per source message. IDs only
        # identify calls within that message and can recur in later turns.
        for source, message in zip(self._convert_input(input_).to_messages(), payload.get("messages") or []):
            if not isinstance(source, AIMessage) or message.get("role") != "assistant":
                continue
            extras = {}
            for call_id, extra in source.additional_kwargs.get(EXTRA_KEY) or []:
                extras.setdefault(call_id, extra)
            for call in message.get("tool_calls") or []:
                if call.get("id") in extras:
                    call.setdefault("extra_content", extras[call["id"]])
        return payload
