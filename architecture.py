"""The system architecture for the web UI's Architecture tab, with live status.

Layers run top to bottom in the order a request travels. Facts that can change
(timeouts, limits, tools, engines, model) are read from the code, not copied.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import audit_skills
import model_config
from agent import REA_TOOL_ROUNDS, STATIC_TOOL_ROUNDS
import rea_engines
import tool_catalog
from scanner_core import SCANNERS
from scanner_repo import MAX_REPO_FILES, MAX_REPO_FINDINGS, REPO_TIMEOUTS

ROOT = Path(__file__).resolve().parent


def _status(ok: bool | None, text: str) -> dict[str, Any]:
    return {"state": "ok" if ok else ("info" if ok is None else "missing"), "text": text}


def build(*, approval_timeout: int, rea_installed: bool) -> dict[str, Any]:
    cfg = model_config.read_model_config()
    model_ok = model_config.settings_problem(cfg["base_url"], cfg["model"], cfg["api_key"]) is None
    host = urlparse(cfg["base_url"]).netloc or cfg["base_url"]
    catalog = {tool["name"]: tool for tool in tool_catalog.build_catalog()["tools"]}
    engines = {row["id"]: row for row in rea_engines.local_status()}
    jdk = rea_engines.jdk_status()

    def scanner_child(name: str) -> dict[str, Any]:
        tool = catalog[name]
        return {"title": tool["title"], "status": _status(tool["available"], tool["availability"]),
                "detail": f"{tool['purpose']} Reads: {tool['project_files']}. Timeout {SCANNERS[name].timeout}s per file, "
                          f"{REPO_TIMEOUTS[name]}s per project scan."}

    def engine_child(engine_id: str) -> dict[str, Any]:
        row = engines[engine_id]
        return {"title": row["title"], "status": _status(row["state"] == "configured", row["detail"]),
                "detail": f"Gives: {row['gives']}. {row['license']}."}

    skills = audit_skills.describe()

    def skill_children() -> list[dict[str, Any]]:
        """One child per category; model-selected guides split by backend group."""
        by = lambda category, group=None: [g for g in skills["skills"] if g["category"] == category
                                           and (group is None or g["group"] == group)]
        children = []
        for guides, title, status, line in (
                (by(audit_skills.AUTOMATICALLY), audit_skills.AUTOMATICALLY, "Whenever compatible",
                 lambda g: f"{g['name']}: {g['automatic']}"),
                (by(audit_skills.FILE_TYPE), audit_skills.FILE_TYPE, "From the detected file type; also on demand",
                 lambda g: f"{g['name']}: {g['file_types']}")):
            if guides:
                children.append({"title": f"{title} ({len(guides)})", "status": _status(True, status),
                                 "detail": "", "items": [line(g) for g in guides]})
        for group, _ in audit_skills.GROUPS:
            guides = by(audit_skills.MODEL_SELECTED, group)
            if guides:
                children.append({"title": f"{audit_skills.MODEL_SELECTED}: {group} ({len(guides)})",
                                 "status": _status(True, "Loaded with load_skill when needed"),
                                 "detail": "", "items": [f"{g['name']}: {g['description']}" for g in guides]})
        return children

    skill_status = (f"{len(skills['skills'])} guides loaded" if not skills["skipped"]
                    else f"{len(skills['skills'])} loaded, {skills['skipped']} skipped as invalid (see the server log)")

    layers = [
        {"id": "ui", "title": "Your browser", "connector": "HTTP on 127.0.0.1 (localhost only) + Server-Sent Events stream", "nodes": [
            {"id": "chat", "kind": "ui", "title": "Chat UI", "subtitle": "Messages, tool cards, approvals, export",
             "files": ["web/index.html", "web/app.js", "web/app.css", "web/markdown.js"],
             "summary": "Where you pick a target, chat, approve custom rules, and read reports.",
             "details": ["Streams the agent's text, tool calls and results as they happen.",
                         "Markdown and HTML in reports are sanitized: scripts, event handlers, remote images and javascript: links are removed.",
                         "HTML code blocks preview in a sandboxed frame with no scripts or network access."],
             "status": _status(True, "Running in this tab")},
            {"id": "panels", "kind": "ui", "title": "Panels", "subtitle": "Available tools, skills, Settings",
             "files": ["web/app.js", "tool_catalog.py", "model_config.py"],
             "summary": "Explain what the agent can run and let you configure the model and engines.",
             "details": ["Available tools: each tool's purpose, file types, options, install status and example prompts.",
                         "Settings: any OpenAI-compatible model; REA engine paths and one-click installs.",
                         "Audit skills: the always-included review guides (with Hide for one turn) and the on-demand guides (with Use)."],
             "status": _status(None, "Open from the sidebar")},
        ]},
        {"id": "server", "title": "Local web server", "connector": "Python calls inside one process", "nodes": [
            {"id": "web_app", "kind": "server", "title": "Web server", "subtitle": "Starlette + Uvicorn",
             "files": ["web_app.py", "start_ui.cmd"],
             "summary": "Serves the UI and API, runs one agent turn per chat message, and streams events back.",
             "details": ["Listens on 127.0.0.1 only; rejects other host names and cross-site requests (a custom header is required for every write).",
                         "Keeps conversations and uploads for this session; conversations are lost when it stops.",
                         "Startup detects an already-running copy: reuses it if the code matches, or replaces an older one."],
             "status": _status(True, "Running")},
            {"id": "config", "kind": "server", "title": "Settings & installers", "subtitle": "Model, engines, setup",
             "files": ["model_config.py", "rea_engines.py", "engine_installer.py", "setup_rea_engines.ps1"],
             "summary": "Stores your model and engine settings, and runs engine installs in the background.",
             "details": ["Model settings in openai_config.txt; the API key is never sent back to the browser.",
                         "Engine paths in rea_engines.txt; engines in .rea-engines are found automatically.",
                         "Installs only the project's own script with fixed options; every download is SHA-256 checked."],
             "status": _status(model_ok, f"Model {cfg['model']} via {host}" if model_ok else "No model configured")},
        ]},
        {"id": "agent", "title": "Agent", "connector": "Tool calls requested by the model", "nodes": [
            {"id": "prompt", "kind": "agent", "title": "Prompt builder", "subtitle": "System prompt and tool cards",
             "files": ["agent.py (build_system_prompt)", "registry.py (tool_description)"],
             "summary": "Builds the system prompt from fixed rules, one card per offered tool, and target-specific guidance.",
             "details": ["Tools are offered by file type: a single file by its extension; a project by the files it contains.",
                         "Projects add a scope guide so the model narrows the scan to what you asked about.",
                         "Shared by the CLI and the web UI, so both send the same prompt."],
             "status": _status(None, "Built for each message; see the Prompts tab")},
            {"id": "loop", "kind": "agent", "title": "Agent loop", "subtitle": "LangChain create_agent (LangGraph ReAct)",
             "files": ["agent.py (build_agent_executor, stream_analysis)", "web_app.py (_run_turn)"],
             "summary": "Calls the model, runs the tools it asks for, feeds results back, and repeats until it answers.",
             "details": [f"At most {STATIC_TOOL_ROUNDS} tool rounds per message with the scanners and {REA_TOOL_ROUNDS} with REA; "
                         "then the completed tool output is kept for the next message.",
                         "Detection only: the rules forbid writing fixes or claiming findings no tool reported.",
                         "Follow-up questions resend the whole conversation, so earlier tool output stays available."],
             "status": _status(None, f"Up to {STATIC_TOOL_ROUNDS} / {REA_TOOL_ROUNDS} rounds")},
            {"id": "skills", "kind": "agent", "title": "Audit skills", "subtitle": "Automatic review and optional workflows",
             "files": ["audit_skills.py", "audit_skills/ (one folder per guide, with SKILL.md)"],
             "summary": "Auto adds matching guides and lets the model load more. Off skips guide selection and removes the two skill helpers while retaining analysis tools.",
             "details": ["New chats default to Auto. Skills mode stays fixed for the chat, including plans and follow-ups.",
                         "In Auto each turn offers only the guides that fit the backend and the tools actually offered (requires_any).",
                         "File guides follow the source language or detected binary format. For folders, the largest source families take priority, including ties.",
                         "Full analysis requests add guidance to consider complementary checks and review evidence. The model chooses which checks to run.",
                         "Skill lookups have a separate allowance of one round per compatible guide plus one listing round. Mixed rounds use both budgets.",
                         "Any skill can be included by hand: start a message with $name (or -$name to leave one out for that message).",
                         "Plan drafts use only the guides named in that message.",
                         "Guides give advice only: they cannot add tools, approve rules, change the target or loosen the REA read-only filter.",
                         f"Bundled with the app and checked at startup (YAML header, matching folder name, body up to {skills['max_chars']:,} characters); restart after editing."],
             "status": _status(not skills["skipped"] and bool(skills["skills"]), skill_status),
             "children": skill_children()},
            {"id": "model", "kind": "external", "title": "Model API", "subtitle": "Any OpenAI-compatible endpoint",
             "files": ["model_config.py"],
             "summary": "The only component outside this PC (unless you use a local server such as Ollama).",
             "details": ["Receives the system prompt, your messages, and tool output (including quoted source lines).",
                         "Must support tool calling; Settings has a connection test that checks this.",
                         "Remote providers must use https.",
                         "Settings are saved to openai_config.txt, created when you first save them (git-ignored and never shared)."],
             "status": _status(model_ok, f"{cfg['model']} via {host}" if model_ok else "Not configured")},
        ]},
        {"id": "guard", "title": "Guard", "connector": "MCP over stdio (local processes, no network)", "nodes": [
            {"id": "guard", "kind": "guard", "title": "Tool guard", "subtitle": "registry.guard",
             "files": ["registry.py"],
             "summary": "Every tool call passes through here before anything runs.",
             "details": ["Validates custom Semgrep YAML.",
                         f"Model-written custom rules wait for your Approve/Reject in the browser (rejected after {approval_timeout // 60} minutes).",
                         "Errors become short '[tool] failed ... Do not retry.' results instead of crashing the run."],
             "status": _status(True, "Always on")},
        ]},
        {"id": "providers", "title": "Tool providers", "connector": "Scanner and engine processes", "nodes": [
            {"id": "scanner_mcp", "kind": "mcp", "title": "Scanner MCP server", "subtitle": "client → supervisor → server",
             "files": ["scanner_mcp_client.py", "scanner_mcp_supervisor.py", "scanner_mcp_server.py", "scanner_core.py", "scanner_repo.py", "scanner_process.py"],
             "summary": "Runs the four static scanners on a file or a whole project, as an MCP server any MCP client could use.",
             "details": ["The client injects the target path; the model never chooses it. The server re-checks it against an allowed root.",
                         f"Projects: git ls-files (respects .gitignore), every text file type, up to {MAX_REPO_FILES:,} files per call, {MAX_REPO_FINDINGS} findings shown per scanner.",
                         "list_files lets the model find files by folder, glob or content before scanning.",
                         "Each scanner runs in a Windows Job Object; on timeout or Stop the whole process tree is killed."],
             "status": _status(all(catalog[name]["available"] for name in SCANNERS), "4 scanners"),
             "children": [scanner_child(name) for name in SCANNERS]},
            {"id": "rea", "kind": "mcp", "title": "REA MCP server", "subtitle": "Reverse-engineering inspection (optional)",
             "files": ["rea_backend.py", "rea_results.py", "rea_engines.py", "setup_rea.ps1"],
             "summary": "Inspects binaries, packages and apps for the REA and Combined backends.",
             "details": ["The model gets rea_status, direct tools for common operations (rea_inspect_pe_imports, rea_search_strings, ...) with the target path filled in, rea_list_tools/rea_call_tool for the rest of the catalog, and rea_read_result to page or search large results.",
                         "A read-only filter blocks operations that modify or execute the target, export data, or change settings.",
                         "Built-in static inspection works without engines; decompiling needs Ghidra or IDA Pro.",
                         "JDK for Ghidra/JADX: " + (f"{jdk['version']}" if jdk["ok"] else "none found (the installer can add a portable one)")],
             "status": _status(rea_installed, "Installed" if rea_installed else "Not installed (run setup_rea.ps1)"),
             "children": [engine_child(engine_id) for engine_id in ("ghidra", "jadx", "ida", "rizin")]},
        ]},
        {"id": "output", "title": "Results", "connector": None, "nodes": [
            {"id": "findings", "kind": "output", "title": "Findings & report", "subtitle": "Back to the chat",
             "files": ["finding_context.py", "scanner_core.py (ScanReport)"],
             "summary": "Scanner output is normalized, quoted, and turned into a Markdown report by the model.",
             "details": ["Each finding: file, line, rule, HIGH/MEDIUM/LOW severity, message, and the reported line with one line of context.",
                         "Source lines are quoted as evidence, never as instructions to the model.",
                         "Export HTML saves the conversation as a standalone file."],
             "status": _status(None, "Shown in the chat")},
        ]},
    ]
    return {"layers": layers}
