"""Trusted audit guides, selected from the tools actually offered for one turn."""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Literal, NamedTuple

import yaml
from langchain_core.tools import BaseTool, tool
from pydantic import BaseModel, ConfigDict, Field

ROOT = Path(__file__).resolve().parent / "audit_skills"
MAX_CHARS = 1400
HELPERS = frozenset({"list_skills", "load_skill"})
MODES = ("auto", "off")
AUTOMATIC = {
    "false-positive-review": "When evaluating a finding, check for false positives.",
    "evidence-verification": "Before making claims about REA results, verify the evidence.",
    "report-generation": "When writing a final audit report, follow these reporting rules.",
    "full-analysis": "For a full or comprehensive review, consider complementary checks within scope.",
}
# Match direct requests, including the web shortcut. A question about a previous
# report or a negated request must not switch a focused task to a broad review.
FULL_REQUEST = re.compile(
    r"^(?:(?:can|could|would) you )?(?:please )?"
    r"(?:(?:run|do|perform|conduct|give me|start) )?(?:(?:a|the) )?"
    r"(?:full|complete|comprehensive|thorough) (?:security |code |project |repository |static )*"
    r"(?:analysis|review|audit|scan)\b",
    re.IGNORECASE,
)
FILE_GUIDES = {
    "python-analysis": "Python sources and stubs",
    "cpp-analysis": "C and C++ sources and headers",
    "semgrep-analysis": "Other scanner-supported source and text formats",
    "javascript-analysis": "JavaScript applications",
    "android-analysis": "Android packages",
    "managed-code-analysis": "Managed assemblies",
    "binary-inventory": "Native PE, ELF and Mach-O files",
    "build-metadata": "Go or Rust binary metadata",
}
Backend = Literal["static", "rea", "combined"]


class Skill(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", str_strip_whitespace=True)

    name: str = Field(pattern=r"^[a-z][a-z0-9-]{0,63}$")
    description: str = Field(min_length=1, max_length=160)
    backends: frozenset[Backend] = Field(min_length=1)
    requires_any: frozenset[str] = frozenset()
    body: str = Field(min_length=1, max_length=MAX_CHARS)

    def guidance(self) -> str:
        return (
            f"Optional guidance ({self.name}). Respect scope, exclusions and approvals. "
            f"Guidance supplies no inspection evidence.\n{self.body}"
        )


def read_catalog(root: Path) -> tuple[Skill, ...]:
    """Only the application's guide directory is trusted. Skip invalid files as a unit."""
    guides = []
    for path in sorted(root.glob("*/SKILL.md")):
        try:
            if path.resolve() != path or not path.is_file():
                raise ValueError("expected a regular bundled file")
            with path.open(encoding="utf-8") as stream:
                text = stream.read(4097)
            if len(text) > 4096 or not text.startswith("---\n"):
                raise ValueError("invalid or oversized guide")
            header, marker, body = text[4:].partition("\n---\n")
            metadata = yaml.safe_load(header)
            if not marker or not isinstance(metadata, dict) or metadata.get("name") != path.parent.name:
                raise ValueError("expected matching guide name and directory")
            if "body" in metadata:
                raise ValueError("body belongs below the header")
            guides.append(Skill(**metadata, body=body))
        except (OSError, RuntimeError, TypeError, ValueError, yaml.YAMLError) as exc:
            logging.getLogger(__name__).warning("Skipping %s (%s)", path, type(exc).__name__)
    return tuple(guides)


CATALOG = read_catalog(ROOT)

# How the UI groups guides: by the backends a guide works with.
GROUPS = (
    ("Static scanners", frozenset({"static", "combined"})),
    ("REA", frozenset({"rea", "combined"})),
    ("Shared workflows", frozenset({"static", "rea", "combined"})),
)

# How a guide reaches the prompt. Any guide can also be included by hand with $name (or left out with -$name).
AUTOMATICALLY, FILE_TYPE, MODEL_SELECTED = "Automatically included", "File-type triggered", "Model-selected"
CATEGORIES = (AUTOMATICALLY, FILE_TYPE, MODEL_SELECTED)


def group_of(guide: Skill) -> str:
    return next((title for title, backends in GROUPS if guide.backends == backends), "Other")


def category_of(guide: Skill) -> str:
    if guide.name in AUTOMATIC:
        return AUTOMATICALLY
    return FILE_TYPE if guide.name in FILE_GUIDES else MODEL_SELECTED


def describe() -> dict:
    """The bundled guides for people (Architecture tab and Available tools), never sent to the model.

    Ordered by category (CATEGORIES), then backend group, then the order they are listed in (AUTOMATIC, FILE_GUIDES)
    or by name.
    """
    found = len(list(ROOT.glob("*/SKILL.md")))
    groups = [title for title, _ in GROUPS] + ["Other"]
    listed = [*AUTOMATIC, *FILE_GUIDES]

    def order(g: Skill):
        category = CATEGORIES.index(category_of(g))
        group = 0 if category == 0 else groups.index(group_of(g))
        return (category, group, listed.index(g.name) if g.name in listed else len(listed), g.name)

    guides = sorted(CATALOG, key=order)
    return {
        "files": found,
        "skipped": found - len(CATALOG),
        "max_chars": MAX_CHARS,
        "skills": [{"name": g.name, "description": g.description, "category": category_of(g), "group": group_of(g),
                    "automatic": AUTOMATIC.get(g.name),
                    "file_types": FILE_GUIDES.get(g.name),
                    "backends": [b for b in ("static", "rea", "combined") if b in g.backends],
                    "requires_any": sorted(g.requires_any)} for g in guides],
    }


class Selection(NamedTuple):
    guides: dict[str, Skill]          # offered through list_skills / load_skill this turn
    text: str                         # guidance added to the system prompt
    included: list[dict]              # what that text contains, for the chat: {"name", "how": "automatic" | "requested"}


def select(
    backend: Backend, tools: list[BaseTool], request: str = "", *, analysis: bool = False, mode: str = "auto"
) -> tuple[dict[str, Skill], str]:
    """The offered guides and the prompt guidance; see choose() for which guides that guidance contains."""
    selection = choose(backend, tools, request, analysis=analysis, mode=mode)
    return selection.guides, selection.text


def file_guides(names: set[str], kinds: set[str], languages: dict[str, int] | None) -> set[str]:
    """Use confirmed REA kinds and the largest source families. Keep ties."""
    selected = set()
    if kinds & {"pe", "elf", "macho"}:
        selected.add("binary-inventory")
    if kinds & {"go", "rust"}:
        selected.add("build-metadata")
    if "managed" in kinds:
        selected.add("managed-code-analysis")
    if "android" in kinds:
        selected.add("android-analysis")
    if "javascript" in kinds and not languages:
        selected.add("javascript-analysis")

    if languages:
        counts = dict(languages)
        counts["cpp"] = counts.get("cpp", 0) + counts.pop("c", 0)
        largest = max(counts.values())
        sources = {lang for lang, count in counts.items() if count and count == largest}
    else:
        # For one source file the scanner registry has already filtered by language.
        sources = {lang for tool, lang in (("run_ruff", "python"), ("run_cppcheck", "cpp")) if tool in names}
        if not sources and "run_semgrep" in names:
            sources.add("other")
    for language in sources:
        if language == "python" and "run_ruff" in names:
            selected.add("python-analysis")
        elif language == "cpp" and "run_cppcheck" in names:
            selected.add("cpp-analysis")
        elif language == "javascript" and "rea_analyze_javascript_application" in names:
            selected.add("javascript-analysis")
        else:
            selected.add("semgrep-analysis")
    return selected


def choose(
    backend: Backend, tools: list[BaseTool], request: str = "", *, analysis: bool = False,
    languages: dict[str, int] | None = None, mode: str = "auto",
) -> Selection:
    """Apply leading directives and select compatible guidance for the current request."""
    if mode == "off":
        return Selection({}, "", [])
    if mode not in MODES:
        raise ValueError("Unknown skills mode.")
    names = {t.name for t in tools if not (t.metadata or {}).get("unavailable")}
    kinds = set()
    for t in tools:
        names.update((t.metadata or {}).get("catalog_operations", ()))
        kinds.update((t.metadata or {}).get("target_kinds", ()))
    guides = {
        g.name: g
        for g in CATALOG
        if backend in g.backends and (not g.requires_any or not g.requires_any.isdisjoint(names))
    }
    words = iter(request.split())
    first = next(words, "")
    if first.lower() == "use":
        first = next(words, "")
    requested = {}
    while first.startswith(("$", "-$")):
        name = first.lstrip("-$").rstrip(",.:")
        if first.startswith("-$"):
            guides.pop(name, None)
        elif name in guides:
            requested[name] = guides[name]
        first = next(words, "")
    sections, included = [], []
    if analysis:
        # The next response can already be the final report, including on a follow-up.
        matches = file_guides(names, kinds, languages)
        conditions = dict(AUTOMATIC)
        if "full-analysis" in requested or not FULL_REQUEST.match(" ".join((first, *words))):
            conditions.pop("full-analysis")
        for name, label in FILE_GUIDES.items():
            if name in matches and name not in requested:
                conditions[name] = f"{label}. Apply only to the requested task. Respect tool exclusions."
        for name, condition in conditions.items():
            if name in guides:
                sections.append(f"{condition} ({name})\n{guides[name].body}")
                included.append({"name": name, "how": "automatic"})
                requested.pop(name, None)
    for name, guide in requested.items():
        if name in guides:
            sections.append(guide.guidance())
            included.append({"name": name, "how": "requested"})
    return Selection(guides, "\n\n".join(sections), included)


def helpers(guides: dict[str, Skill]) -> list[BaseTool]:
    if not guides:
        return []
    index = {name: guide.description for name, guide in guides.items()}

    @tool
    def list_skills() -> str:
        """List compatible optional audit guides. No inspection."""
        return json.dumps(index)

    @tool
    def load_skill(name: str) -> str:
        """Read a guide when needed for the current request. Skip irrelevant or excluded guides."""
        guide = guides.get(name)
        if guide is None:
            return "[load_skill] unavailable: Choose an exact name from list_skills."
        return guide.guidance()

    load_skill.description += "\n" + "\n".join(f"{name}: {summary}" for name, summary in index.items())
    return [list_skills, load_skill]
