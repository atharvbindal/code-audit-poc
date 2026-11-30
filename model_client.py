"""OpenAI-compatible chat client that keeps provider-specific tool-call fields.

Gemini 3.x models (and others served through Google's OpenAI-compatible
endpoint) attach `extra_content.google.thought_signature` to every tool call
and reject the next request with HTTP 400 ("Function call is missing a
thought_signature") unless it is sent back with that tool call. LangChain's
ChatOpenAI drops unknown tool-call fields, so this subclass records them by
tool-call id when a response (or stream chunk) arrives and puts them back on
the same tool call when the conversation is sent again. Other providers never
send `extra_content`, so nothing changes for them.
"""
from __future__ import annotations

from collections import OrderedDict
from typing import Any

from langchain_openai import ChatOpenAI

_MAX_REMEMBERED = 2000
_EXTRA_BY_CALL_ID: OrderedDict[str, dict] = OrderedDict()


def _remember(tool_calls: Any) -> None:
    for call in tool_calls or []:
        data = call if isinstance(call, dict) else getattr(call, "model_dump", lambda: {})()
        call_id, extra = data.get("id"), data.get("extra_content")
        if call_id and extra:
            _EXTRA_BY_CALL_ID[call_id] = extra
            _EXTRA_BY_CALL_ID.move_to_end(call_id)
    while len(_EXTRA_BY_CALL_ID) > _MAX_REMEMBERED:
        _EXTRA_BY_CALL_ID.popitem(last=False)


class ProviderFieldChatOpenAI(ChatOpenAI):
    def _create_chat_result(self, response: Any, generation_info: dict | None = None):
        data = response if isinstance(response, dict) else response.model_dump()
        for choice in data.get("choices") or []:
            _remember((choice.get("message") or {}).get("tool_calls"))
        return super()._create_chat_result(response, generation_info)

    def _convert_chunk_to_generation_chunk(self, chunk: dict, default_chunk_class: type, base_generation_info: dict | None):
        for choice in (chunk or {}).get("choices") or []:
            _remember((choice.get("delta") or {}).get("tool_calls"))
        return super()._convert_chunk_to_generation_chunk(chunk, default_chunk_class, base_generation_info)

    def _get_request_payload(self, input_: Any, *, stop: list[str] | None = None, **kwargs: Any) -> dict:
        payload = super()._get_request_payload(input_, stop=stop, **kwargs)
        for message in payload.get("messages") or []:
            if message.get("role") != "assistant":
                continue
            for call in message.get("tool_calls") or []:
                extra = _EXTRA_BY_CALL_ID.get(call.get("id"))
                if extra and "extra_content" not in call:
                    call["extra_content"] = extra
        return payload
