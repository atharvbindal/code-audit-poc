"""Per-run prompts and pipeline for the web UI's Prompts tab.

Prompt text and tool definitions come from agent.build_system_prompt and
agent.model_tool_views, the same functions used for real runs. For an open
conversation the tab shows exactly what the model received on its latest turn.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import agent
import audit_skills
import model_config
import rea_engines
from scanner_core import SCANNERS
from scanner_repo import MAX_REPO_FILES, MAX_REPO_FINDINGS, REPO_TIMEOUTS

TITLES = {"run_semgrep": "Semgrep", "run_ruff": "Ruff", "run_lizard": "Lizard", "run_cppcheck": "Cppcheck"}


def _model() -> dict[str, Any]:
    cfg = model_config.read_model_config()
    return {"name": cfg["model"] or "(not set)", "host": urlparse(cfg["base_url"]).netloc or cfg["base_url"],
            "configured": model_config.settings_problem(cfg["base_url"], cfg["model"], cfg["api_key"]) is None}


def _not_offered(target: Path, backend: str, specs, repo_summary) -> list[str]:
    offered = {spec.name for spec in specs}
    reasons = []
    for name in SCANNERS:
        if name in offered:
            continue
        if backend == "rea":
            reasons.append(f"{TITLES[name]}: the REA backend uses REA's tools only")
        elif repo_summary is not None:
            reasons.append(f"{TITLES[name]}: no files it can read in this project")
        else:
            reasons.append(f"{TITLES[name]}: does not read {target.suffix or 'this'} files")
    return reasons


def build(target: Path, backend: str, *, report_format: str, approval_timeout: int,
          sent: dict[str, Any] | None = None, repo_summary: dict | None = None, rea_tools=None,
          skills_mode: str = "auto") -> dict[str, Any]:
    max_tool_rounds = agent.tool_round_budget(None, backend)
    specs, summary = agent.scanner_specs_for(target, backend)
    repo_summary = summary if summary is not None else repo_summary
    if sent:
        prompt, sections, tools, mode = sent["prompt"], sent["sections"], sent["tools"], "sent"
    else:
        prompt, sections = agent.build_system_prompt(target, backend, specs, repo_summary, report_format=report_format)
        available = agent.preview_tools(specs, target, backend, rea_tools=rea_tools)
        guides, guidance, _ = audit_skills.choose(
            backend, available, analysis=True, languages=(repo_summary or {}).get("languages"), mode=skills_mode)
        if guidance:
            sections.append(agent.guidance_section(guidance))
            prompt += "\n\n" + guidance
        tools, mode = agent.tool_views(available + audit_skills.helpers(guides)), "preview"
    chars, tokens = len(prompt), (len(prompt) + 3) // 4
    model = _model()
    is_repo = target.is_dir()
    scanner_names = [spec.name for spec in specs]

    stages: list[dict[str, Any]] = []

    def stage(stage_id, title, summary_text, details, kind="code", links=()):
        stages.append({"id": stage_id, "title": title, "summary": summary_text, "details": details, "kind": kind, "links": list(links)})

    stage("request", "Your message and target", f"{'Project folder' if is_repo else 'File'} {target.name}, {backend} backend",
          ["The chat message becomes the user turn; follow-up questions resend the whole conversation.",
           "The target path is chosen by you, not by the model, and is fixed for the conversation."], "input")

    if is_repo and repo_summary:
        kinds = ", ".join(f"{kind} {count}" for kind, count in list(repo_summary["languages"].items())[:8])
        skipped = [f"{repo_summary.get(key, 0)} {label}" for key, label in
                   (("skipped_large", "over 1 MiB"), ("skipped_binary", "binary"), ("skipped_unreadable", "unreadable")) if repo_summary.get(key)]
        stage("discovery", "Project discovery", f"{repo_summary['files']} files ({kinds})",
              [("git ls-files, so .gitignore is respected" if repo_summary.get("source") == "git"
                else "Folder walk skipping node_modules, .venv, build, vendor and hidden folders"),
               "Skipped: " + (", ".join(skipped) if skipped else "nothing"),
               "Files each scanner can read: " + ", ".join(f"{TITLES[n]} {c}" for n, c in repo_summary["scanner_files"].items() if c)])
    elif not is_repo:
        stage("discovery", "File type", f"{target.suffix or 'no extension'}",
              ["The file extension decides which scanners are offered (detection.py)."])

    offered = [TITLES.get(n, n) for n in scanner_names]
    stage("selection", "Tool selection", ", ".join(offered) or "no scanners",
          (["Offered to the model: " + ", ".join(t["name"] for t in tools)]
           + [f"Not offered: {reason}" for reason in _not_offered(target, backend, specs, repo_summary)]), "code", ["tools"])

    stage("prompt", "System prompt", f"{len([s for s in sections if s['text']])} sections, {chars:,} characters (about {tokens:,} tokens)",
          [f"{s['title']} - from {s['source']}" for s in sections if s["text"]], "prompt", ["prompt"])

    def view(rounds):
        return {"mode": mode, "target": {"name": target.name, "is_dir": is_repo}, "backend": backend, "model": model,
                "skills_mode": skills_mode, "stages": stages, "sections": sections, "prompt": prompt, "tools": tools,
                "stats": {"characters": chars, "tokens": tokens, "max_tool_rounds": rounds}}

    if sent and sent.get("planning"):
        stage("plan", "Plan mode", "A draft for review", [
            "The model proposes steps without executing tools. Run plan starts a separate turn.",
            "Tool schemas were supplied with tool_choice set to none." if tools else
            "The provider rejected tool_choice. Tool names were included in the prompt instead."], "model")
        return view(0)

    stage("model", "Model", f"{model['name']} via {model['host']}",
          ["Any OpenAI-compatible API with tool calling (Settings).", "Temperature 0.1; responses stream to the chat as they are written."],
          "model")

    stage("loop", "Agent loop (LangGraph ReAct)", f"up to {max_tool_rounds} tool rounds",
          ["The model reads the prompt and conversation, then either answers or requests tool calls.",
           "Tool results are added to the conversation and the model is called again.",
           "Skills are off for this chat." if skills_mode == "off" else
           "Skill lookups use a separate budget. Mixed rounds count against both limits.",
           f"After {max_tool_rounds} analysis rounds the model can still answer using the results it collected."], "model")

    stage("guard", "Guard (registry.guard)", "validation, approval, error containment",
          ["Validates custom Semgrep YAML before anything runs.",
           f"Custom rules wait for your Approve/Reject in the browser (rejected after {approval_timeout // 60} minutes).",
           "Failures become short '[tool] failed ... Do not retry.' messages instead of crashing the run."])

    if specs:
        timeouts = ", ".join(f"{TITLES[n]} {REPO_TIMEOUTS[n] if is_repo else SCANNERS[n].timeout}s" for n in scanner_names)
        stage("scanners", "Scanner MCP server", "one local stdio session per turn",
              ["scanner_mcp_client starts scanner_mcp_supervisor.py, which owns scanner_mcp_server.py and every scanner process.",
               "The client injects the target path; the server re-checks it against the allowed root"
               + (" and accepts only relative paths inside the project." if is_repo else " and the pinned file."),
               f"Timeouts: {timeouts}. On timeout or Stop the whole process tree is killed.",
               (f"Up to {MAX_REPO_FILES:,} files per scanner call; long file lists are batched." if is_repo else "One file per call.")], "mcp")

    if backend != "static":
        ready = [row["title"] for row in rea_engines.local_status() if row["state"] == "configured"]
        stage("rea", "REA MCP server", "read-only reverse-engineering operations",
              ["rea_status, direct tools for common operations (target path filled in), rea_list_tools/rea_call_tool for the rest, rea_read_result for large results.",
               "Results are summarized to about 6,000 characters with a result_id; the full result stays readable.",
               "Operations that modify or execute the target, export data, or change settings are filtered out.",
               "Engines configured: " + (", ".join(ready) if ready else "none (built-in static inspection only)")], "mcp")

    limit = f"{MAX_REPO_FINDINGS} per scanner" if is_repo else "15 per scanner"
    stage("results", "Results", f"findings ({limit}) with quoted source lines",
          ["Each finding: file, line, rule, severity, message and the reported line with one line of context.",
           "Tool cards in the chat show findings as they arrive; the model writes the final Markdown report."], "output")

    return view(max_tool_rounds)
