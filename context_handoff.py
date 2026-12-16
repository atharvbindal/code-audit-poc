"""Carry an interrupted turn's work into the next turn.

When a turn stops early (tool-round limit, model error, or Stop), its tool calls
and results are still valid evidence. Instead of dropping them, the history
keeps every completed call/result pair plus one handoff note telling the model
what happened and how to continue. A trailing tool call that never got a result
is removed, because the model API rejects an unanswered tool call.
"""
from __future__ import annotations

from typing import Any

from langchain_core.messages import AIMessage, BaseMessage

from audit_skills import HELPERS


def unwrap(exc: BaseException) -> BaseException:
    """The first underlying exception inside (nested) exception groups."""
    while getattr(exc, "exceptions", None):
        exc = exc.exceptions[0]
    return exc


def complete_messages(messages: list[BaseMessage]) -> list[BaseMessage]:
    """Keep messages whose tool calls all have results; drop unanswered calls at the end."""
    answered = {getattr(m, "tool_call_id", None) for m in messages if m.type == "tool"}
    kept = []
    for message in messages:
        calls = getattr(message, "tool_calls", None) or []
        if message.type == "ai" and calls and not all(call.get("id") in answered for call in calls):
            continue
        if message.type == "tool" and not any(
            getattr(m, "tool_calls", None) and any(c.get("id") == message.tool_call_id for c in m.tool_calls) for m in kept
        ):
            continue
        kept.append(message)
    return kept


def work_results(messages: list[BaseMessage]):
    """Keep helper exchanges in model history without counting them as analysis."""
    return (m for m in messages if m.type == "tool" and m.name not in HELPERS)


def summarize_work(messages: list[BaseMessage]) -> dict[str, Any]:
    calls = [call for m in messages if m.type == "ai" for call in (getattr(m, "tool_calls", None) or [])
             if call.get("name") not in HELPERS]
    tools = [call.get("name") for call in calls]
    return {"tool_calls": len(calls), "tools": sorted(set(tools)),
            "results": sum(1 for _ in work_results(messages))}


def handoff(messages: list[BaseMessage], reason: str) -> tuple[list[BaseMessage], dict[str, Any]]:
    """History to keep for the next turn, and a summary for the UI."""
    kept = complete_messages(messages)
    work = summarize_work(kept)
    note = (
        f"[Context handoff] The previous turn stopped before a final answer: {reason} "
        f"Review the {work['results']} completed tool result(s) above. Successful inspections can support findings. "
        "Failed or rejected calls are not findings. Do not repeat those calls with the same arguments. "
        "Results from earlier turns cannot be read with rea_read_result again (each turn starts a new REA session), "
        "but the binary can be reopened and any call re-run if more detail is needed. "
        "When the user asks to continue, build on these results and finish the analysis."
    )
    return [*kept, AIMessage(content=note)], {**work, "reason": reason}
