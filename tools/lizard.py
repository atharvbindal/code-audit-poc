"""Client-side lizard schema and policy; execution is through scanner MCP."""
from __future__ import annotations

from typing import Annotated

from langchain_core.runnables import RunnableConfig
from langchain_core.tools import InjectedToolArg, tool
from pydantic import Field

from registry import ToolSpec
from scanner_core import (
    LIZARD_SEVERITY_MAP,
)
from scanner_core import _complexity_severity as _complexity_severity
from scanner_core import _format_lizard_results as _format_lizard_results
from scanner_mcp_client import call_from_config

_LIZARD_TIMEOUT_SECONDS = 60
_MAX_FINDINGS = 15
_SEVERITY_MAP = LIZARD_SEVERITY_MAP


@tool
async def run_lizard(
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
    """Measure function-level complexity in the configured source file or repository."""

    return await call_from_config("run_lizard", {"paths": list(paths or [])}, config)


LIZARD = ToolSpec(
    name="run_lizard",
    purpose="Measure function-level code complexity and structural metrics.",
    when_to_call="complexity, maintainability, function-level metrics",
    when_not_to_call="security vulnerabilities ",
    languages={"python", "javascript", "java", "c", "cpp", "csharp", "go", "ruby"},
    tool=run_lizard,
    accepts_custom_config=False,
    custom_validator=None,
    severity_map=_SEVERITY_MAP,
    max_findings=_MAX_FINDINGS,
    timeout=_LIZARD_TIMEOUT_SECONDS,
)


__all__ = ["LIZARD", "run_lizard"]
