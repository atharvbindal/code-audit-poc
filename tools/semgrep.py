"""Client-side semgrep schema and policy; execution is through scanner MCP."""
from __future__ import annotations

from typing import Annotated

from langchain_core.runnables import RunnableConfig
from langchain_core.tools import InjectedToolArg, tool
from pydantic import Field

from registry import ToolSpec
from scanner_core import (
    SEMGREP_SEVERITY_MAP,
    SemgrepPreset,
    validate_custom_rule_yaml,
)
from scanner_core import _format_semgrep_findings as _format_semgrep_findings
from scanner_mcp_client import call_from_config

_SEMGREP_TIMEOUT_SECONDS = 120


@tool
async def run_semgrep(
    preset: Annotated[
        SemgrepPreset,
        Field(
            description=(
                "Select a built-in Semgrep preset. Use AUTO for the default scan, "
                "SECURITY_AUDIT for security auditing, OWASP_TOP_10 for OWASP checks, "
                "or SECRETS for secret detection."
            )
        ),
    ] = SemgrepPreset.AUTO,
    custom_rule_yaml: Annotated[
        str,
        Field(
            description=(
                "Optional custom Semgrep YAML. It must be a mapping with a rules list; "
                "each rule normally includes id, languages, message, severity, and a "
                "pattern or pattern-either. Leave empty to use the selected preset."
            )
        ),
    ] = "",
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
    """Find security vulnerabilities in the configured source file or repository."""

    return await call_from_config("run_semgrep", {"preset": preset.value, "custom_rule_yaml": custom_rule_yaml, "paths": list(paths or [])}, config)


SEMGREP = ToolSpec(
    name="run_semgrep",
    purpose="Find security vulnerabilities with Semgrep pattern matching.",
    when_to_call="security vulnerabilities: injections, hardcoded secrets, OWASP flaws",
    when_not_to_call="style, formatting, complexity or code metrics (that is run_lizard)",
    languages={"python", "javascript", "typescript", "go", "java", "c", "cpp", "csharp", "ruby"},
    tool=run_semgrep,
    accepts_custom_config=True,
    custom_validator=validate_custom_rule_yaml,
    severity_map=SEMGREP_SEVERITY_MAP,
    max_findings=15,
    timeout=_SEMGREP_TIMEOUT_SECONDS,
    usage_guide=(
        "Use preset AUTO unless a specific preset is requested. For custom_rule_yaml, "
        "provide valid Semgrep YAML with a top-level rules list; do not pass plain "
        "source text or a URL as the pattern."
    ),
)


__all__ = ["SEMGREP", "SemgrepPreset", "run_semgrep"]
