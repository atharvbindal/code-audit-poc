"""What the agent can run, described for people (the web UI's Tools panel).

Purpose, options, and languages come from the registered ToolSpecs, so the
panel can't drift from what the model is actually given. Only display text and
example prompts live here.
"""
from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import audit_skills
import rea_engines
from registry import _schema_for
from scanner_core import executable
from tools import ALL_TOOLS

ROOT = Path(__file__).resolve().parent

DISPLAY = {
    "run_semgrep": {
        "title": "Semgrep",
        "category": "Security patterns",
        "executable": "semgrep",
        "project_files": "Every text file: code in 30+ languages, YAML, JSON, Dockerfiles, Terraform, configs",
        "examples": [
            "Run a Semgrep security scan",
            "Check for hardcoded secrets and API keys",
            "Run an OWASP Top 10 scan and group the findings by category",
            "Write a custom Semgrep rule that finds every call to eval()",
        ],
        "notes": "Presets download rules from the Semgrep registry, so they need internet access. "
                 "Custom rules written by the agent wait for your approval before they run.",
    },
    "run_ruff": {
        "title": "Ruff (security rules)",
        "category": "Python security",
        "executable": "ruff",
        "project_files": "Python files (.py, .pyi)",
        "examples": [
            "Check the Python code for insecure functions with Ruff",
            "Look for subprocess calls with shell=True",
        ],
        "notes": "Uses Ruff's S (bandit) rule family. Never applies fixes.",
    },
    "run_lizard": {
        "title": "Lizard",
        "category": "Complexity metrics",
        "executable": "lizard",
        "project_files": "About 64 languages, including PHP, Kotlin, Rust, Swift, Go, Java, C# and SQL",
        "examples": [
            "Which functions are the most complex?",
            "List the hardest functions to maintain in src/",
        ],
        "notes": "Reports function length and cyclomatic complexity, not vulnerabilities.",
    },
    "run_cppcheck": {
        "title": "Cppcheck",
        "category": "C/C++ bugs",
        "executable": "cppcheck",
        "project_files": "C and C++ sources and headers (.c, .cpp, .h, .hpp, ...)",
        "examples": [
            "Check the C code for memory leaks and out-of-bounds access",
            "Find undefined behavior in the C++ files",
        ],
        "notes": "Finds memory errors, undefined behavior, and portability issues.",
    },
}
LANGUAGE_NAMES = {"csharp": "C#", "cpp": "C++", "javascript": "JavaScript", "typescript": "TypeScript"}


def _installed(name: str) -> bool:
    found = executable(name)
    return Path(found).is_file() or shutil.which(found) is not None


def _rea_installed() -> bool:
    return (ROOT / ".rea-runtime" / "node_modules" / "rea-agents" / "scripts" / "rea.mjs").is_file()


def _options(spec) -> list[dict[str, Any]]:
    """Model-facing options from the tool's own schema (injected config is never included)."""
    schema = spec.tool.tool_call_schema.model_json_schema() if hasattr(spec.tool, "tool_call_schema") else _schema_for(spec.tool)
    definitions = schema.get("$defs", {})
    options = []
    for name, details in schema.get("properties", {}).items():
        choices = details.get("enum")
        reference = details.get("$ref") or next((item.get("$ref") for item in details.get("allOf", []) if isinstance(item, dict)), None)
        if choices is None and reference:
            choices = definitions.get(reference.rsplit("/", 1)[-1], {}).get("enum")
        options.append({
            "name": name,
            "description": details.get("description", ""),
            "choices": choices,
            "default": details.get("default"),
            "repo_only": name == "paths",
        })
    return options


def _applies(name: str, target: Any) -> tuple[bool | None, str]:
    """Whether a tool can work on the selected target, with a short reason."""
    if target is None:
        return None, ""
    if target.path.is_dir():
        repo = target.repo or {}
        count = (repo.get("scanner_files") or {}).get(name, 0)
        return (count > 0), (f"{count} file{'s' if count != 1 else ''} in this project" if count else "no matching files in this project")
    spec = next(spec for spec in ALL_TOOLS if spec.name == name)
    if target.language in spec.languages:
        return True, f"reads {LANGUAGE_NAMES.get(target.language, target.language.capitalize())} files"
    return False, "does not read this file type"


def build_catalog(target: Any = None) -> dict[str, Any]:
    tools = []
    for spec in ALL_TOOLS:
        display = DISPLAY.get(spec.name, {})
        available = _installed(display["executable"]) if "executable" in display else True
        applies, applies_note = _applies(spec.name, target)
        tools.append({
            "name": spec.name,
            "title": display.get("title", spec.name),
            "category": display.get("category", "Scanner"),
            "group": "Scanners",
            "purpose": spec.purpose,
            "when": spec.when_to_call,
            "not_for": spec.when_not_to_call.strip(),
            "file_languages": sorted(LANGUAGE_NAMES.get(lang, lang.capitalize()) for lang in spec.languages),
            "project_files": display.get("project_files", ""),
            "options": _options(spec),
            "examples": display.get("examples", []),
            "notes": display.get("notes", ""),
            "available": available,
            "availability": "Installed" if available else f"Not installed: {display.get('executable')} was not found",
            "applies": applies,
            "applies_note": applies_note,
            "backends": ["static", "combined"],
        })

    is_dir = target is not None and target.path.is_dir()
    tools.append({
        "name": "list_repo_files",
        "title": "Project file search",
        "category": "Scoping",
        "group": "Helpers",
        "purpose": "Finds files in a project folder by folder, glob, or text content, so a scan can be limited to what you asked about.",
        "when": "project folders, when the request names an area, a file type, or a concern",
        "not_for": "single-file targets",
        "file_languages": [],
        "project_files": "Every text file in the project (respects .gitignore)",
        "options": [
            {"name": "pattern", "description": "File, folder, or glob such as 'src/api' or '**/*.php'.", "choices": None, "default": "", "repo_only": True},
            {"name": "contains", "description": "Case-insensitive text to search for inside files.", "choices": None, "default": "", "repo_only": True},
        ],
        "examples": [
            "Only scan the files that mention password",
            "Scan just the src/api folder for injection issues",
            "Check the deployment config files for secrets",
        ],
        "notes": "Runs automatically when you name part of a project; the scanners then receive only those files.",
        "available": True,
        "availability": "Built in",
        "applies": (is_dir if target is not None else None),
        "applies_note": ("available for this project" if is_dir else "only for project folders") if target is not None else "",
        "backends": ["static", "combined"],
    })

    rea = _rea_installed()
    tools.append({
        "name": "rea",
        "title": "REA (reverse-engineering inspection)",
        "category": "Binaries and apps",
        "group": "Optional provider",
        "purpose": "Read-only inspection of binaries, packages, and application folders, such as PE imports and bundled JavaScript.",
        "when": "executables, libraries, Electron or other packaged apps",
        "not_for": "modifying or running the target",
        "file_languages": [],
        "project_files": "Binaries, packages, source files, and application folders",
        "options": [],
        "examples": [
            "List the imports of this executable",
            "Inspect this packaged app's JavaScript for risky behavior",
            "Decompile the function that handles login and explain what it checks",
            "Find where this binary calls CreateProcess or WinExec",
            "Which functions reference the string 'password'?",
        ],
        "notes": "Choose the REA or Combined backend to use it. Operations that change or execute the target are blocked. "
                 "Decompiling native code needs Ghidra or IDA Pro (see Engines below).",
        "engines": rea_engines.local_status(),
        "available": rea,
        "availability": "Installed" if rea else "Not installed: run setup_rea.ps1",
        "applies": None,
        "applies_note": "needs the REA or Combined backend",
        "backends": ["rea", "combined"],
    })
    return {"tools": tools, "skills": audit_skills.describe()["skills"]}
