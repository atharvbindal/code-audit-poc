"""Draft plans with tool schemas only. No executor or scanner session is created.

REA plans load the installed catalog and close the metadata session before calling the model.
"""
from __future__ import annotations

import asyncio
import json

import openai
from langchain_core.messages import AIMessage, SystemMessage

import agent
import audit_skills
import context_handoff

INSTRUCTIONS = """Plan mode (beta): do not call any tool in this reply. Write a short numbered plan for reaching the user's objective with the tools you have. For each step give the tool name, the arguments you would pass, and what you expect to learn from it. Add a short line on what you would do if a step fails or finds nothing. Keep it to at most 12 steps, then ask the user to run the plan or tell you what to change."""

DRAFT, REVISE, RUN = "draft", "revise", "run"
INTENTS = (DRAFT, REVISE, RUN)
DRAFTS = (DRAFT, REVISE)       # intents answered with a plan instead of a tool run
LABELS = {REVISE: "Revise the plan.", RUN: "Run the plan."}


def shown_text(intent: str, note: str) -> str:
    """What the chat shows as the user's message: their own words, or the button they pressed."""
    return note or LABELS.get(intent, "")


def request_text(intent: str, note: str, plan: str) -> str:
    """The message the model receives for a plan step."""
    if intent == RUN:
        return ("Run this plan. If a step fails or finds nothing, adapt and say what you changed, then give the "
                "final report." + (f"\nAlso: {note}" if note else "") + "\n\n" + plan)
    if intent == REVISE:
        return "Revise the plan." + (f"\nWhat to change: {note}" if note else "") + "\n\nCurrent plan:\n" + plan
    return note


def steps_from_calls(text: str, tool_calls) -> str:
    """A plan written as text; tool calls a model made anyway become numbered steps instead of running."""
    steps = [f"{number}. `{call.get('name')}` {json.dumps(call.get('args') or {}, ensure_ascii=False)}"
             for number, call in enumerate(tool_calls or [], 1)]
    return "\n".join(part for part in [text.strip(), "\n".join(steps)] if part).strip()


def _unsupported_choice(exc: openai.BadRequestError) -> bool:
    """Other HTTP 400s, including context length errors, must reach the user."""
    message = exc.message.lower().replace("tool choice", "tool_choice")
    if exc.param != "tool_choice" and "tool_choice" not in message:
        return False
    return exc.code in {"unsupported_parameter", "unsupported_value"} or any(
        phrase in message for phrase in ("unsupported", "not supported", "does not support", "not allowed", "invalid value")
    )


def _text_catalog(tools) -> str:
    """Preserve names even on endpoints that reject tool_choice=none."""
    names = ", ".join(tool.name for tool in tools)
    catalog = next((view for view in agent.tool_views(tools) if view["name"] == "rea_call_tool"), None)
    if catalog:
        operations = catalog["schema"]["properties"]["name"].get("enum", [])
        names += "\nOperations available via rea_list_tools and rea_call_tool: " + ", ".join(operations)
    return "Available tools: " + names


async def plan_turn(turn: agent.Turn, *, model_cfg, specs, system_prompt, history, backend, target):
    """Publish the exact draft request before each attempt and never execute a model tool call."""
    try:
        rea_tools = None
        if backend != "static":
            yield "status", "Reading REA tool definitions"
            rea_tools = await agent.rea_catalog(target)
        tools = agent.preview_tools(specs, target, backend, rea_tools=rea_tools)
        llm = agent.build_chat_model(model_cfg)
        yield "status", "Drafting a plan"
        _, guidance = audit_skills.select(backend, tools, turn.goal, mode=turn.skills_mode)
        instructions = "\n\n".join(filter(None, (guidance, INSTRUCTIONS)))
        messages = [*history, turn.messages[0]]
        yield "plan_request", (instructions, tools)
        try:
            reply = await llm.bind_tools(tools, tool_choice="none").ainvoke(
                [SystemMessage(content=system_prompt + "\n\n" + instructions), *messages])
        except openai.BadRequestError as exc:
            if not _unsupported_choice(exc):
                raise
            instructions += "\n\n" + _text_catalog(tools)
            yield "plan_request", (instructions, [])
            reply = await llm.ainvoke([SystemMessage(content=system_prompt + "\n\n" + instructions), *messages])
        plan = steps_from_calls(agent.message_text(reply), reply.tool_calls)
        if not plan:
            raise ValueError("The model returned an empty plan.")
        turn.messages.append(AIMessage(content=plan))
        turn.completed = True
        yield "plan", plan
    except asyncio.CancelledError:
        turn.cancelled = True
        raise
    except Exception as exc:
        turn.error = context_handoff.unwrap(exc)
