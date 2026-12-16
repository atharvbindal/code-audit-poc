"""Local web chat front end for the detection-only analysis agent.

Run:  python web_app.py            (then open http://127.0.0.1:8765)

The server binds to localhost only. It reuses the CLI agent's model
configuration, scanner registry, and optional REA provider, streams agent
progress to the browser with Server-Sent Events, and asks the browser (not the
terminal) to approve any model-written custom scanner rule.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import re
import shutil
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
import webbrowser
from contextlib import aclosing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from sse_starlette.sse import EventSourceResponse
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

import agent
import audit_skills
import context_handoff
import model_config
import planning
from detection import EXTENSION_MAP, detect_language

ROOT = Path(__file__).resolve().parent
WEB_DIR = ROOT / "web"
UPLOAD_DIR = ROOT / "uploads"
MAX_UPLOAD_BYTES = 50 * 1024 * 1024
APPROVAL_TIMEOUT_SECONDS = 300
BACKENDS = ("static", "rea", "combined")
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}
APP_ID = "code-audit-agent"


def _build_id() -> str:
    """Fingerprint of the server code, so a restart can detect a stale running copy."""

    digest = hashlib.sha256()
    for source in sorted([*ROOT.glob("*.py"), *(ROOT / "tools").glob("*.py"),
                          *audit_skills.ROOT.glob("*/SKILL.md")]):
        if source.resolve() != source or not source.is_file():
            continue
        digest.update(source.relative_to(ROOT).as_posix().encode())
        digest.update(source.read_bytes())
    return digest.hexdigest()[:12]


BUILD_ID = _build_id()
SERVER: Any = None  # the running uvicorn.Server, set by main()

# Output format for the web chat, which renders Markdown and a safe subset of HTML (web/markdown.js).
WEB_FORMAT = """Output format: the report is shown in a web chat that renders GitHub-flavored Markdown and a safe subset of HTML.
- Structure: a one-line summary first, then short headings, bullet lists, and a findings table with columns line, tool, rule, severity, summary (for project folders add a file column first).
- Severity: write exactly HIGH, MEDIUM, or LOW in the severity column; the chat shows these as colored badges. Order rows from HIGH to LOW.
- Code and evidence: put every source line, snippet, or scanner output you quote inside a fenced code block with a language tag (for example ```python). Text outside code blocks is rendered, and scanned code can contain HTML, so never paste it raw.
- Evidence for a finding: above each snippet put one plain line naming path:line, tool, rule and severity (for example `app/db.py:42 · semgrep · formatted-sql-query · HIGH`). Inside the code block write the reported line and its context lines as `  41 | code`, with their line numbers, marking the reported line with > (for example `>  42 | cursor.execute(query % name)`). Scanner output already gives these lines in this form: copy them exactly, including any \\u escapes. Never retype, shorten or fix the code, and never put the location inside the code block as a comment. For REA evidence, name the address or function and the result_id instead of a line.
- HTML you may use: <details> with <summary> to fold long evidence or per-file sections, <kbd>, <mark> to highlight a key term, <sub>, <sup>, and tables. Anything else is removed: scripts, styles, inline style or event attributes, iframes, forms, external images, and links that are not http(s).
- Links: only to references that appear in tool output (for example a rule's documentation URL).
- Do not use emojis or decorative symbols; the severity badges carry the emphasis.
- Later user messages are follow-up questions about the same target; answer them from earlier tool output where possible and run tools only when needed."""


@dataclass
class Target:
    id: str
    path: Path
    name: str
    language: str | None
    kind: str  # "upload" or "path"
    size: int | None
    repo: dict[str, Any] | None = None  # project summary when the target is a folder

    def public(self) -> dict[str, Any]:
        return {
            "repo": self.repo,
            "id": self.id,
            "name": self.name,
            "language": self.language,
            "kind": self.kind,
            "size": self.size,
            "is_dir": self.path.is_dir(),
            "path": str(self.path) if self.kind == "path" else None,
        }


@dataclass
class Conversation:
    id: str
    target_id: str
    backend: str
    title: str
    created: float
    history: list[Any] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    busy: bool = False
    last_prompt: dict[str, Any] | None = None  # exactly what the model received on the latest turn
    skills_mode: str = "auto"

    def summary(self) -> dict[str, Any]:
        target = TARGETS.get(self.target_id)
        return {
            "id": self.id,
            "title": self.title,
            "backend": self.backend,
            "skills_mode": self.skills_mode,
            "created": self.created,
            "busy": self.busy,
            "target": target.public() if target else None,
        }


TARGETS: dict[str, Target] = {}
CONVERSATIONS: dict[str, Conversation] = {}
APPROVALS: dict[str, dict[str, Any]] = {}


# --------------------------------------------------------------------------- helpers

def _error(message: str, status: int = 400) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status)


def _safe_filename(name: str) -> str:
    base = Path(str(name or "")).name
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base).lstrip(".")
    return base[:120] or "upload"


def _rea_installed() -> bool:
    entry = ROOT / ".rea-runtime" / "node_modules" / "rea-agents" / "scripts" / "rea.mjs"
    return entry.is_file()


def _scanner_specs(target: "Target", backend: str) -> tuple[list[Any], dict[str, Any] | None]:
    """Scanner tools for a file or a whole project folder (refreshes the folder summary)."""
    return agent.scanner_specs_for(target.path, backend)


def _make_approver(conversation: Conversation, emit: Callable[[str, dict], None]):
    """Return a blocking approver; the client guard waits in a worker thread."""

    def approve(tool_name: str, parameters: str, custom_rule: str) -> bool:
        approval_id = uuid.uuid4().hex
        entry = {"event": threading.Event(), "approved": False, "conversation": conversation.id}
        APPROVALS[approval_id] = entry
        emit("approval", {
            "id": approval_id,
            "tool": tool_name,
            "parameters": parameters,
            "rule": custom_rule,
            "timeout": APPROVAL_TIMEOUT_SECONDS,
        })
        entry["event"].wait(APPROVAL_TIMEOUT_SECONDS)
        APPROVALS.pop(approval_id, None)
        approved = bool(entry["approved"])
        emit("approval_result", {"id": approval_id, "approved": approved})
        return approved

    return approve


def _reject_pending_approvals(conversation_id: str) -> None:
    for entry in list(APPROVALS.values()):
        if entry["conversation"] == conversation_id:
            entry["approved"] = False
            entry["event"].set()


# --------------------------------------------------------------------------- agent turn

def _emit_message(emit: Callable[[str, dict], None], item: Any) -> None:
    """Show one agent message: an answer or tool calls, or a tool result."""
    if isinstance(item, AIMessage):
        calls = list(getattr(item, "tool_calls", None) or [])
        emit("message", {"text": agent.message_text(item), "final": not calls})
        for call in calls:
            emit("tool_call", {"id": call.get("id"), "name": call.get("name"), "args": call.get("args", {})})
        emit("status", {"text": "Running " + ", ".join(c.get("name", "tool") for c in calls) if calls else ""})
    elif isinstance(item, ToolMessage):
        emit("tool_result", {"id": item.tool_call_id, "name": item.name, "content": agent.message_text(item),
                             "failed": agent.tool_failed(item)})
        emit("status", {"text": "Reading results"})


async def _run_turn(conversation: Conversation, message: str, emit: Callable[[str, dict], None], *,
                    intent: str | None = None, user_note: str | None = None) -> None:
    target = TARGETS.get(conversation.target_id)
    if target is None or not target.path.exists():
        emit("error", {"message": "The target file is no longer available. Start a new analysis."})
        return

    try:
        model_cfg = agent.load_model_config()
    except (FileNotFoundError, ValueError) as exc:
        emit("error", {"message": str(exc)})
        return

    try:
        if target.path.is_dir():
            emit("status", {"text": "Indexing project files"})
        specs, repo_summary = await asyncio.to_thread(_scanner_specs, target, conversation.backend)
    except ValueError as exc:
        emit("error", {"message": f"Registry error: {exc}"})
        return
    if repo_summary is not None:
        target.repo = repo_summary
    if conversation.backend == "static" and not specs:
        emit("error", {"message": "The scanners cannot read any file in this target."})
        return

    system_prompt, sections = agent.build_system_prompt(target.path, conversation.backend, specs, repo_summary,
                                                        report_format=None if intent in planning.DRAFTS else WEB_FORMAT)
    conversation.last_prompt = None

    rounds = agent.tool_round_budget(None, conversation.backend)
    invoke_config = {
        "configurable": {
            "target_file": str(target.path),
            "repo_languages": (repo_summary or {}).get("languages"),
            "debug": False,
            "debug_log_dir": None,
            "auto_approve": False,
            "approver": _make_approver(conversation, emit),
            "semgrep_config": None,
        },
        "recursion_limit": 2 * rounds + 1,
    }

    turn = agent.Turn([HumanMessage(content=message)], rounds, user_note=user_note, skills_mode=conversation.skills_mode)
    emit("status", {"text": "Thinking"})
    common = {"model_cfg": model_cfg, "specs": specs, "system_prompt": system_prompt,
              "history": conversation.history, "backend": conversation.backend, "target": target.path}
    events = (planning.plan_turn(turn, **common) if intent in planning.DRAFTS
              else agent.run_turn(turn, **common, invoke_config=invoke_config))
    try:
        async with aclosing(events):
            async for event, data in events:
                if event in ("status", "token"):
                    emit(event, {"text": data})
                elif event == "plan":
                    emit("plan", {"id": uuid.uuid4().hex, "text": data})
                elif event == "guidance":
                    sections.append(agent.guidance_section(data))
                    system_prompt += "\n\n" + data
                elif event == "skills":
                    emit("skills", {"skills": data})   # guides in this turn's prompt; load_skill calls show as tool cards
                elif event == "tools":
                    views = agent.model_tool_views(specs, target.path, conversation.backend, provider_tools=data)
                    conversation.last_prompt = {"sections": sections, "prompt": system_prompt, "at": time.time(),
                                                "tools": views}
                elif event == "plan_request":
                    instructions, tools = data
                    section = {"id": "plan", "title": "Plan mode", "text": instructions,
                               "source": "planning.py", "separator": "\n\n"}
                    conversation.last_prompt = {"sections": [*sections, section], "at": time.time(),
                                                "prompt": system_prompt + section["separator"] + instructions,
                                                "tools": agent.tool_views(tools), "planning": True}
                elif event == "message":
                    _emit_message(emit, data)
    except asyncio.CancelledError:
        _reject_pending_approvals(conversation.id)
        conversation.history.extend(turn.history()[0])
        raise
    except Exception as exc:
        # The web consumer can fail while the provider generator is suspended.
        turn.error = context_handoff.unwrap(exc)
        turn.completed = False

    if turn.error is not None:
        emit("error", {"message": f"Tool-round limit ({rounds}) reached. Partial tool output is shown above."
                       if turn.round_limit_hit else turn.error_text[:500]})
    kept, work = turn.history()
    conversation.history.extend(kept)
    if work and work["results"]:
        emit("handoff", {**work, "rounds": rounds})

    actual_prompt = (conversation.last_prompt or {}).get("prompt", system_prompt)
    chars, tokens = agent.estimate_context_size(actual_prompt, conversation.history)
    emit("context", {"characters": chars, "tokens": tokens, "model": model_cfg.get("model")})


# --------------------------------------------------------------------------- routes

async def index(request: Request) -> Response:
    return FileResponse(WEB_DIR / "index.html", headers={"Cache-Control": "no-store"})


async def get_tools(request: Request) -> JSONResponse:
    """Everything the agent can run, for the Tools panel; marks what fits the selected target."""
    import tool_catalog

    target = TARGETS.get(request.query_params.get("target_id", ""))
    if target is None and request.query_params.get("conversation_id"):
        conversation = CONVERSATIONS.get(request.query_params["conversation_id"])
        target = TARGETS.get(conversation.target_id) if conversation else None
    catalog = await asyncio.to_thread(tool_catalog.build_catalog, target)
    catalog["target"] = target.public() if target else None
    return JSONResponse(catalog)


def _engines_payload(readiness: dict | None = None) -> dict[str, Any]:
    import rea_engines

    saved = rea_engines.read_settings()
    return {
        "engines": rea_engines.local_status(),
        "jdk": rea_engines.jdk_status(),
        "settings": {key: saved.get(key, "") for key in rea_engines.SETTINGS},
        "effective": rea_engines.effective_settings(),
        "labels": rea_engines.SETTINGS,
        "providers": list(rea_engines.PROVIDERS),
        "readiness": readiness if readiness is not None else rea_engines._READINESS_CACHE.get("value"),
        "rea_installed": _rea_installed(),
    }


async def get_engines(request: Request) -> JSONResponse:
    return JSONResponse(await asyncio.to_thread(_engines_payload))


async def check_engines(request: Request) -> JSONResponse:
    """Start REA briefly and report its own readiness verdict for each engine."""
    import rea_engines

    if not _rea_installed():
        return _error("REA is not installed. Run setup_rea.ps1 first.", 409)
    readiness = await rea_engines.rea_readiness(force=True)
    return JSONResponse(await asyncio.to_thread(_engines_payload, readiness))


async def save_engines(request: Request) -> JSONResponse:
    import rea_engines

    body = await request.json()
    values = body.get("settings") if isinstance(body, dict) else None
    if not isinstance(values, dict):
        return _error("Send a settings object.")
    try:
        await asyncio.to_thread(rea_engines.save_settings, {str(k): str(v or "") for k, v in values.items()})
    except ValueError as exc:
        return _error(str(exc))
    except OSError as exc:
        return _error(f"Could not write {rea_engines.CONFIG_FILE_NAME}: {exc}", 500)
    rea_engines.clear_readiness_cache()
    return JSONResponse(await asyncio.to_thread(_engines_payload))


async def install_status(request: Request) -> JSONResponse:
    import engine_installer

    return JSONResponse(engine_installer.status())


async def install_engines(request: Request) -> JSONResponse:
    """Install Ghidra and/or JADX with setup_rea_engines.ps1 (fixed script, fixed options)."""
    import engine_installer
    import rea_engines

    if not _rea_installed():
        return _error("REA is not installed. Run setup_rea.ps1 first.", 409)
    body = await request.json()
    engines = body.get("engines") if isinstance(body, dict) else None
    if not isinstance(engines, list) or not all(isinstance(item, str) for item in engines):
        return _error("Send a list of engines.")
    try:
        return JSONResponse(engine_installer.start(engines, dry_run=body.get("dry_run") is True,
                                                   on_finish=rea_engines.clear_readiness_cache))
    except ValueError as exc:
        return _error(str(exc))
    except RuntimeError as exc:
        return _error(str(exc), 409)


async def cancel_install(request: Request) -> JSONResponse:
    import engine_installer

    return JSONResponse({"cancelled": engine_installer.cancel(), **engine_installer.status()})


async def get_architecture(request: Request) -> JSONResponse:
    import architecture

    return JSONResponse(await asyncio.to_thread(
        architecture.build, approval_timeout=APPROVAL_TIMEOUT_SECONDS, rea_installed=_rea_installed()))


async def get_pipeline(request: Request) -> JSONResponse:
    """Prompts, model-facing tools, per-run stages and trace for a conversation or target."""
    import pipeline_view

    params = request.query_params
    conversation = CONVERSATIONS.get(params.get("conversation_id", ""))
    skills_mode = conversation.skills_mode if conversation else params.get("skills_mode", "auto")
    if skills_mode not in audit_skills.MODES:
        return _error("Unknown skills mode.")
    if conversation is not None:
        target, backend, sent = TARGETS.get(conversation.target_id), conversation.backend, conversation.last_prompt
    else:
        target, backend, sent = TARGETS.get(params.get("target_id", "")), params.get("backend", "static"), None
    if target is None:
        return _error("Choose a target or open a conversation first.", 404)
    if backend not in BACKENDS:
        return _error("Unknown backend.")
    try:
        rea_tools = None
        if not sent and backend != "static" and _rea_installed():
            rea_tools = await agent.rea_catalog(target.path)
        view = await asyncio.to_thread(
            pipeline_view.build, target.path, backend, report_format=WEB_FORMAT, rea_tools=rea_tools,
            approval_timeout=APPROVAL_TIMEOUT_SECONDS, sent=sent, repo_summary=target.repo, skills_mode=skills_mode,
        )
    except Exception as exc:
        return _error(f"Could not describe this run: {context_handoff.unwrap(exc)}")
    if conversation is not None:
        view["conversation"] = {"id": conversation.id, "title": conversation.title,
                                "trace": [event for event in conversation.events if event["type"] in
                                          ("user", "plan", "tool_call", "tool_result", "approval", "approval_result", "message", "error")]}
    return JSONResponse(view)


async def get_config(request: Request) -> JSONResponse:
    return JSONResponse({
        **_settings_payload(),
        "rea_installed": _rea_installed(),
        "extensions": sorted(EXTENSION_MAP),
        "backends": list(BACKENDS),
        "max_upload_bytes": MAX_UPLOAD_BYTES,
    })


def _settings_payload() -> dict[str, Any]:
    """Model settings for the browser. The API key itself is never sent back."""

    cfg = model_config.read_model_config()
    problem = model_config.settings_problem(cfg["base_url"], cfg["model"], cfg["api_key"])
    return {
        "configured": problem is None,
        "problem": problem,
        "base_url": cfg["base_url"],
        "model": cfg["model"],
        "has_key": bool(cfg["api_key"]),
        "key_hint": model_config.key_hint(cfg["api_key"]),
        "is_local": model_config.is_local_url(cfg["base_url"]),
    }


def _requested_settings(body: dict[str, Any]) -> tuple[str, str, str | None]:
    """Read base URL, model, and key from a request; None means keep the saved key."""

    base_url = str(body.get("base_url") or "").strip().rstrip("/")
    model = str(body.get("model") or "").strip()
    if body.get("clear_key") is True:
        key: str | None = ""
    else:
        typed = str(body.get("api_key") or "").strip()
        key = typed or None
    return base_url, model, key


_DISK_BUILD: dict[str, Any] = {}


def _disk_build() -> str:
    """Fingerprint of the code currently on disk (cached briefly; hashing ~30 files is cheap)."""
    if time.monotonic() - _DISK_BUILD.get("at", -999) > 5:
        try:
            _DISK_BUILD.update(value=_build_id(), at=time.monotonic())
        except OSError:
            _DISK_BUILD.update(value=BUILD_ID, at=time.monotonic())
    return _DISK_BUILD["value"]


async def get_version(request: Request) -> JSONResponse:
    # The browser compares these: if the files changed after this server started,
    # the page asks you to restart, instead of new pages failing against old code.
    disk = await asyncio.to_thread(_disk_build)
    return JSONResponse({"app": APP_ID, "build": BUILD_ID, "disk_build": disk, "stale": disk != BUILD_ID})


async def shutdown_server(request: Request) -> JSONResponse:
    """Let a newer copy of this app replace this one. Refused while an analysis runs."""

    if SERVER is None:
        return _error("This server was not started by web_app.main().", 409)
    if any(conversation.busy for conversation in CONVERSATIONS.values()):
        return _error("An analysis is still running.", 409)
    import engine_installer

    if engine_installer.is_running():
        return _error("An engine installation is still running.", 409)
    SERVER.should_exit = True
    return JSONResponse({"ok": True})


async def get_settings(request: Request) -> JSONResponse:
    return JSONResponse(_settings_payload())


async def save_settings(request: Request) -> JSONResponse:
    base_url, model, key = _requested_settings(await request.json())
    try:
        model_config.save_model_config(base_url, model, key)
    except ValueError as exc:
        return _error(str(exc))
    except OSError as exc:
        return _error(f"Could not write {model_config.CONFIG_FILE_NAME}: {exc}", 500)
    return JSONResponse(_settings_payload())


def _probe_model(base_url: str, model: str, api_key: str) -> dict[str, Any]:
    """Send one tiny tool-enabled chat request, as a real analysis would."""

    from openai import APIConnectionError, APIStatusError, APITimeoutError, OpenAI

    client = OpenAI(base_url=base_url, api_key=api_key or model_config.NO_KEY_PLACEHOLDER, timeout=30, max_retries=0)
    probe_tool = {
        "type": "function",
        "function": {
            "name": "connection_check",
            "description": "Unused tool that verifies the model accepts tool definitions.",
            "parameters": {"type": "object", "properties": {}},
        },
    }
    started = time.perf_counter()
    try:
        response = client.chat.completions.create(
            model=model,
            messages=[{"role": "user", "content": "Reply with the single word OK."}],
            tools=[probe_tool],
            max_tokens=16,
        )
    except APIStatusError as exc:
        detail = exc.message
        try:
            body = exc.response.json()
            detail = (body.get("error") or {}).get("message") or body.get("message") or detail
        except Exception:
            pass
        hint = {
            401: " Check the API key.",
            403: " The key is not allowed to use this model.",
            404: " Check the base URL and model name.",
        }.get(exc.status_code, "")
        if exc.status_code == 400 and "tool" in str(detail).lower():
            hint = " This model does not support tool calling, which the agent needs."
        return {"ok": False, "error": f"HTTP {exc.status_code}: {detail}{hint}"}
    except APITimeoutError:
        return {"ok": False, "error": "Timed out after 30 seconds."}
    except APIConnectionError as exc:
        return {"ok": False, "error": f"Could not connect to {base_url}: {exc.__cause__ or exc}"}
    except Exception as exc:
        return {"ok": False, "error": " ".join(str(exc).split())[:300] or exc.__class__.__name__}

    finally:
        client.close()

    reply = ""
    if response.choices:
        message = response.choices[0].message
        reply = (message.content or "").strip() or ("(tool call)" if message.tool_calls else "")
    return {
        "ok": True,
        "model": response.model or model,
        "latency_ms": round((time.perf_counter() - started) * 1000),
        "reply": reply[:80],
    }


async def test_settings(request: Request) -> JSONResponse:
    base_url, model, key = _requested_settings(await request.json())
    api_key = model_config.read_model_config()["api_key"] if key is None else key
    problem = model_config.settings_problem(base_url, model, api_key)
    if problem:
        return JSONResponse({"ok": False, "error": problem})
    result = await asyncio.to_thread(_probe_model, base_url, model, api_key)
    if api_key and not result["ok"]:
        result["error"] = result["error"].replace(api_key, "[key]")
    return JSONResponse(result)


async def upload_target(request: Request) -> JSONResponse:
    form = await request.form(max_files=1)
    upload = form.get("file")
    if upload is None or not hasattr(upload, "read"):
        return _error("No file was uploaded.")
    name = _safe_filename(getattr(upload, "filename", ""))
    target_id = uuid.uuid4().hex
    directory = UPLOAD_DIR / target_id
    directory.mkdir(parents=True, exist_ok=True)
    destination = directory / name
    total = 0
    try:
        with destination.open("wb") as handle:
            while True:
                chunk = await upload.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_UPLOAD_BYTES:
                    raise OverflowError
                handle.write(chunk)
    except OverflowError:
        shutil.rmtree(directory, ignore_errors=True)
        return _error(f"File is larger than {MAX_UPLOAD_BYTES // (1024 * 1024)} MB.", 413)
    finally:
        await upload.close()

    target = Target(target_id, destination, name, detect_language(name), "upload", total)
    TARGETS[target_id] = target
    return JSONResponse(target.public())


async def path_target(request: Request) -> JSONResponse:
    body = await request.json()
    raw = str(body.get("path", "")).strip().strip('"')
    if not raw:
        return _error("Enter a file or folder path.")
    path = Path(raw).expanduser()
    if not path.is_absolute():
        return _error("Use an absolute path.")
    path = path.resolve()
    if not path.exists():
        return _error("That path does not exist.")
    if not (path.is_file() or path.is_dir()):
        return _error("Choose a regular file or a folder.")
    language = detect_language(str(path)) if path.is_file() else None
    repo = None
    if path.is_dir():
        from scanner_repo import collect_files

        try:
            repo = (await asyncio.to_thread(collect_files, path)).summary()
        except Exception as exc:
            return _error(f"Could not index that folder: {' '.join(str(exc).split())[:200]}")
    target = Target(
        uuid.uuid4().hex, path, path.name or str(path), language, "path",
        path.stat().st_size if path.is_file() else None, repo,
    )
    TARGETS[target.id] = target
    return JSONResponse(target.public())


async def list_conversations(request: Request) -> JSONResponse:
    items = sorted(CONVERSATIONS.values(), key=lambda c: c.created, reverse=True)
    return JSONResponse([c.summary() for c in items])


async def get_conversation(request: Request) -> JSONResponse:
    conversation = CONVERSATIONS.get(request.path_params["conversation_id"])
    if conversation is None:
        return _error("Conversation not found.", 404)
    return JSONResponse({**conversation.summary(), "events": conversation.events})


async def delete_conversation(request: Request) -> JSONResponse:
    conversation = CONVERSATIONS.pop(request.path_params["conversation_id"], None)
    if conversation is not None:
        _reject_pending_approvals(conversation.id)
    return JSONResponse({"ok": True})


async def resolve_approval(request: Request) -> JSONResponse:
    body = await request.json()
    entry = APPROVALS.get(str(body.get("id", "")))
    if entry is None:
        return _error("This approval request has expired.", 404)
    entry["approved"] = body.get("approved") is True
    entry["event"].set()
    return JSONResponse({"ok": True})


async def chat(request: Request) -> Response:
    body = await request.json()
    note = str(body.get("message", "")).strip()
    intent = body.get("plan")
    if intent is not None and intent not in planning.INTENTS:
        return _error("Unknown plan step.")
    plan = str(body.get("plan_text") or "").strip()
    if intent in (planning.REVISE, planning.RUN) and not plan:
        return _error("The plan is empty.")
    message = planning.request_text(intent, note, plan) if intent else note
    if not message:
        return _error("Type a message first.")
    if len(message) > 20000:
        return _error("Message is too long (20,000 characters maximum).")

    conversation = CONVERSATIONS.get(str(body.get("conversation_id") or ""))
    skills_mode = body.get("skills_mode", conversation.skills_mode if conversation else "auto")
    if skills_mode not in audit_skills.MODES:
        return _error("Unknown skills mode.")
    if conversation and skills_mode != conversation.skills_mode:
        return _error("Start a new chat to change skills mode.")
    plan_id = body.get("plan_id")
    if plan_id and (conversation is None or intent not in (planning.REVISE, planning.RUN)):
        return _error("Select a plan in this conversation first.")
    if conversation is None:
        target = TARGETS.get(str(body.get("target_id") or ""))
        if target is None:
            return _error("Choose a target file first.")
        backend = str(body.get("backend") or "static")
        if backend not in BACKENDS:
            return _error("Unknown backend.")
        if backend != "static" and not _rea_installed():
            return _error("REA is not installed. Run setup_rea.ps1, or use the static backend.")
        if backend == "static" and target.path.is_file() and target.language is None:
            return _error(
                "The static scanners need a source file with one of these extensions: "
                + ", ".join(sorted(EXTENSION_MAP)) + ", or a project folder. Use the REA or combined backend for binaries."
            )
        if backend == "static" and target.path.is_dir() and not (target.repo or {}).get("files"):
            return _error("That folder has no text files the scanners can read.")
        title = message if len(message) <= 60 else message[:57] + "..."
        conversation = Conversation(uuid.uuid4().hex, target.id, backend, f"{target.name}: {title}", time.time(),
                                    skills_mode=skills_mode)
        CONVERSATIONS[conversation.id] = conversation

    if conversation.busy:
        return _error("This conversation is still running.", 409)
    if plan_id:
        draft = next((event for event in conversation.events
                      if event["type"] == "plan" and event.get("id") == plan_id), None)
        if draft is None or draft.get("submitted"):
            return _error("This plan is unavailable or was already submitted.", 409)
        draft.update(submitted=intent, submitted_text=plan)
    conversation.busy = True

    loop = asyncio.get_running_loop()
    queue: asyncio.Queue = asyncio.Queue()

    def emit(kind: str, data: dict) -> None:
        if kind not in ("token", "status"):
            conversation.events.append({"type": kind, **data})
        loop.call_soon_threadsafe(queue.put_nowait, (kind, data))

    emit("user", {"text": planning.shown_text(intent, note) if intent else note})
    queue.put_nowait(("conversation", conversation.summary()))

    async def runner() -> None:
        try:
            await _run_turn(conversation, message, emit, intent=intent, user_note=note)
        except Exception as exc:
            # Failures during setup must also reach the SSE client before done.
            cause = context_handoff.unwrap(exc)
            emit("error", {"message": " ".join(str(cause).split())[:500] or type(cause).__name__})
        finally:
            conversation.busy = False
            loop.call_soon_threadsafe(queue.put_nowait, ("done", {}))

    task = asyncio.create_task(runner())

    async def stream():
        try:
            while True:
                kind, data = await queue.get()
                yield {"event": kind, "data": json.dumps(data, ensure_ascii=False)}
                if kind == "done":
                    break
        finally:
            if not task.done():
                task.cancel()

    return EventSourceResponse(stream(), ping=15)


# --------------------------------------------------------------------------- safety

class LocalOnlyMiddleware(BaseHTTPMiddleware):
    """Block DNS-rebinding and cross-site requests to this local tool."""

    async def dispatch(self, request: Request, call_next):
        host = (request.headers.get("host") or "").rsplit(":", 1)[0].lower()
        if host not in LOOPBACK_HOSTS:
            return _error("Host not allowed.", 403)
        if request.method not in ("GET", "HEAD"):
            # A custom header forces a CORS preflight, which this server never approves.
            if request.headers.get("x-agent-ui") != "1":
                return _error("Missing UI header.", 403)
            origin = request.headers.get("origin")
            if origin and (urlparse(origin).hostname or "").lower() not in LOOPBACK_HOSTS:
                return _error("Cross-origin request blocked.", 403)
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            "frame-src 'self' about: blob: data:; object-src 'none'; base-uri 'none'",
        )
        return response


def create_app() -> Starlette:
    routes = [
        Route("/", index),
        Route("/api/config", get_config),
        Route("/api/tools", get_tools),
        Route("/api/architecture", get_architecture),
        Route("/api/pipeline", get_pipeline),
        Route("/api/rea/engines", get_engines),
        Route("/api/rea/engines/check", check_engines, methods=["POST"]),
        Route("/api/rea/engines", save_engines, methods=["POST"]),
        Route("/api/rea/engines/install", install_status),
        Route("/api/rea/engines/install", install_engines, methods=["POST"]),
        Route("/api/rea/engines/install/cancel", cancel_install, methods=["POST"]),
        Route("/api/version", get_version),
        Route("/api/shutdown", shutdown_server, methods=["POST"]),
        Route("/api/settings", get_settings),
        Route("/api/settings", save_settings, methods=["POST"]),
        Route("/api/settings/test", test_settings, methods=["POST"]),
        Route("/api/targets/upload", upload_target, methods=["POST"]),
        Route("/api/targets/path", path_target, methods=["POST"]),
        Route("/api/conversations", list_conversations),
        Route("/api/conversations/{conversation_id}", get_conversation),
        Route("/api/conversations/{conversation_id}", delete_conversation, methods=["DELETE"]),
        Route("/api/approvals", resolve_approval, methods=["POST"]),
        Route("/api/chat", chat, methods=["POST"]),
        Mount("/static", StaticFiles(directory=WEB_DIR), name="static"),
    ]
    return Starlette(routes=routes, middleware=[Middleware(LocalOnlyMiddleware)])


app = create_app()


def _port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(1)
        return probe.connect_ex(("127.0.0.1", port)) == 0


def _request(port: int, path: str, method: str = "GET") -> tuple[int, dict]:
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", method=method,
        headers={"X-Agent-UI": "1", "Content-Type": "application/json"},
        data=b"{}" if method == "POST" else None,
    )
    try:
        with urllib.request.urlopen(request, timeout=3) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as exc:
        try:
            body = json.loads(exc.read() or b"{}")
        except ValueError:
            body = {}
        return exc.code, body
    except (urllib.error.URLError, OSError, ValueError):
        return 0, {}


def _existing_instance(port: int) -> str:
    """Classify whatever listens on the port: free, current, stale, outdated, or other."""

    if not _port_in_use(port):
        return "free"
    status, body = _request(port, "/api/version")
    if status == 200 and body.get("app") == APP_ID:
        return "current" if body.get("build") == BUILD_ID else "stale"
    status, body = _request(port, "/api/config")
    if status == 200 and "extensions" in body and "backends" in body:
        return "outdated"  # an early version of this app, before /api/version existed
    return "other"


def _replace_stale(port: int) -> str | None:
    """Ask an older copy to exit; return an error message, or None once the port is free."""

    status, body = _request(port, "/api/shutdown", "POST")
    if status != 200:
        return body.get("error") or f"it answered HTTP {status}"
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if not _port_in_use(port):
            return None
        time.sleep(0.25)
    return "it did not stop within 10 seconds"


def main() -> int:
    global SERVER
    parser = argparse.ArgumentParser(description="Local web chat for the code-audit agent.")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--open", action="store_true", help="Open the UI in the default browser.")
    args = parser.parse_args()

    url = f"http://127.0.0.1:{args.port}"
    state = _existing_instance(args.port)
    if state == "current":
        print(f"Code Audit Agent is already running at {url} with this code; opening it.", file=sys.stderr)
        if args.open:
            webbrowser.open(url)
        return 0
    if state == "stale":
        print("An older copy of Code Audit Agent is running on this port; replacing it...", file=sys.stderr)
        problem = _replace_stale(args.port)
        if problem:
            print(f"Could not replace it: {problem}. Close its window, or use --port {args.port + 1}.", file=sys.stderr)
            return 1
    elif state == "outdated":
        print(
            f"An older copy of Code Audit Agent is still running on port {args.port}, and it is too old to be\n"
            "replaced automatically. Close its window (the one that started the UI), or end that\n"
            "python.exe in Task Manager, then start again. Or run on another port: --port "
            f"{args.port + 1}",
            file=sys.stderr,
        )
        return 1
    elif state == "other":
        print(f"Port {args.port} is used by another program. Start with --port {args.port + 1}.", file=sys.stderr)
        return 1

    import uvicorn

    SERVER = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=args.port, log_level="warning"))
    print(f"Code-audit chat running at {url}  (Ctrl+C to stop)", file=sys.stderr)
    if args.open:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    SERVER.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
