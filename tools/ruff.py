"""Client-side ruff schema and policy; execution is through scanner MCP."""
from __future__ import annotations

from typing import Annotated

from langchain_core.runnables import RunnableConfig
from langchain_core.tools import InjectedToolArg, tool
from pydantic import Field

from registry import ToolSpec
from scanner_core import RUFF_SEVERITY_MAP
from scanner_core import _format_ruff_results as _format_ruff_results
from scanner_mcp_client import call_from_config

_RUFF_TIMEOUT_SECONDS = 60
_MAX_FINDINGS = 15
_RUFF_SEVERITY_MAP = RUFF_SEVERITY_MAP


@tool
async def run_ruff(
    paths: Annotated[
        list[str],
        Field(
            description=(
                "Repository targets only: files, folders, or glob patterns relative to the "
                "repository root (for example ['src/auth', '**/*.php']). Leave empty to scan "
                "every file this scanner supports. Not allowed for single-file targets."
            )
        ),
    ] = [],
    config: Annotated[RunnableConfig, InjectedToolArg] = None,
) -> str:
    """Find Python security issues with Ruff's S rules."""

    return await call_from_config("run_ruff", {"paths": list(paths or [])}, config)


RUFF = ToolSpec(
    name="run_ruff",
    purpose="Find Python security issues with Ruff's security rules.",
    when_to_call="Python security vulnerabilities and insecure coding practices",
    when_not_to_call="non-Python files, code complexity, formatting, or general Semgrep pattern matching",
    languages={"python"},
    tool=run_ruff,
    accepts_custom_config=False,
    custom_validator=None,
    severity_map=_RUFF_SEVERITY_MAP,
    max_findings=_MAX_FINDINGS,
    timeout=_RUFF_TIMEOUT_SECONDS,
    usage_guide=(
        "Use for Python security checks from Ruff's S rule family. It has no "
        "model-facing parameters and never applies fixes; the target Python file "
        "is supplied by runtime configuration."
    ),
)


__all__ = ["RUFF", "run_ruff"]
