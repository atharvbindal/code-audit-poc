"""Client-side cppcheck schema and policy; execution is through scanner MCP."""
from __future__ import annotations

from typing import Annotated

from langchain_core.runnables import RunnableConfig
from langchain_core.tools import InjectedToolArg, tool
from pydantic import Field

from registry import ToolSpec
from scanner_core import CPPCHECK_SEVERITY_MAP
from scanner_core import _format_cppcheck_results as _format_cppcheck_results
from scanner_mcp_client import call_from_config

_CPPCHECK_TIMEOUT_SECONDS = 60
_MAX_FINDINGS = 15
_CPPCHECK_SEVERITY_MAP = CPPCHECK_SEVERITY_MAP


@tool
async def run_cppcheck(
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
    """Find bugs, memory leaks, undefined behavior, and security issues in C/C++ code."""

    return await call_from_config("run_cppcheck", {"paths": list(paths or [])}, config)


CPPCHECK = ToolSpec(
    name="run_cppcheck",
    purpose="Find bugs, memory leaks, undefined behavior, and style/portability issues in C and C++ code.",
    when_to_call="C or C++ source files for static analysis of memory management, undefined behavior, pointer safety, and portability",
    when_not_to_call="non-C/C++ files, cyclomatic complexity metrics, or general Semgrep pattern matching",
    languages={"c", "cpp"},
    tool=run_cppcheck,
    accepts_custom_config=False,
    custom_validator=None,
    severity_map=_CPPCHECK_SEVERITY_MAP,
    max_findings=_MAX_FINDINGS,
    timeout=_CPPCHECK_TIMEOUT_SECONDS,
    usage_guide=(
        "Use for static analysis of C and C++ files. Detects bugs, memory leaks, "
        "pointer errors, and undefined behavior. It has no model-facing parameters; "
        "the target file is supplied by runtime configuration."
    ),
)


__all__ = ["CPPCHECK", "run_cppcheck"]
