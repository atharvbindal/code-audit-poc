"""Shared tool contracts, safety guards, selection, and debug support."""

from __future__ import annotations

import asyncio
import subprocess
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any

from langchain_core.runnables import RunnableConfig
from langchain_core.tools import BaseTool, StructuredTool

from scanner_core import (
    InputRejected,
    ToolError,
    ToolFailure,
    ToolTimeout,
    ToolUnavailable,
)

Severity = str
SEVERITIES = {"HIGH", "MEDIUM", "LOW"}
_DEBUG_MAX_CHARS = 4000
_GUARDED: dict[int, BaseTool] = {}


@dataclass(frozen=True)
class ToolSpec:
    """Metadata and runtime contract for one analysis tool."""

    name: str
    purpose: str
    when_to_call: str
    when_not_to_call: str
    languages: set[str]
    tool: BaseTool
    accepts_custom_config: bool
    custom_validator: Callable[[str], str | None] | None
    severity_map: Mapping[str, str]
    max_findings: int = 15
    timeout: int = 60
    custom_config_param: str = "custom_rule_yaml"
    usage_guide: str = ""


def _target_file_from_config(config: RunnableConfig | None) -> Path:
    """Read and validate the single target path from runtime configuration."""

    if config is not None and not isinstance(config, dict):
        raise ValueError("RunnableConfig must be a mapping.")

    configurable = (config or {}).get("configurable", {})
    if not isinstance(configurable, dict):
        raise ValueError("The RunnableConfig 'configurable' value must be a mapping.")

    target_file = configurable.get("target_file")
    if not isinstance(target_file, str) or not target_file.strip():
        raise ValueError(
            "No target file was supplied. Set config['configurable']['target_file']."
        )

    path = Path(target_file).expanduser().resolve()
    if not path.is_file():
        raise ValueError(f"The configured target file does not exist: {target_file}")

    from detection import EXTENSION_MAP

    if path.suffix.lower() not in EXTENSION_MAP:
        allowed = ", ".join(sorted(EXTENSION_MAP))
        suffix = path.suffix or "<none>"
        raise ValueError(
            f"Unsupported target file type '{suffix}'. "
            f"Allowed extensions: {allowed}."
        )

    return path


def _schema_for(tool: BaseTool) -> dict[str, Any]:
    """Return a JSON-schema-like mapping for a LangChain tool."""

    schema = getattr(tool, "args_schema", None)
    if schema is None:
        return {}
    if hasattr(schema, "model_json_schema"):
        return schema.model_json_schema()
    if hasattr(schema, "schema"):
        return schema.schema()
    return {}


def _parameter_text(tool: BaseTool) -> str:
    """Render model-facing parameters from the tool's argument schema."""

    schema = _schema_for(tool)
    properties = schema.get("properties", {})
    definitions = schema.get("$defs") or schema.get("definitions") or {}
    if not properties:
        return "none"

    rendered = []
    for name, details in properties.items():
        details = details if isinstance(details, dict) else {}
        description = details.get("description", "")
        enum = details.get("enum")
        if enum is None:
            reference = details.get("$ref", "")
            definition_name = reference.rsplit("/", 1)[-1]
            definition = definitions.get(definition_name, {})
            enum = definition.get("enum") if isinstance(definition, dict) else None
        if enum is None:
            all_of = details.get("allOf", [])
            if isinstance(all_of, list):
                for item in all_of:
                    if not isinstance(item, dict):
                        continue
                    reference = item.get("$ref", "")
                    definition_name = reference.rsplit("/", 1)[-1]
                    definition = definitions.get(definition_name, {})
                    if isinstance(definition, dict) and definition.get("enum"):
                        enum = definition["enum"]
                        break
        enum_text = (
            f"; choose one of {', '.join(str(value) for value in enum)}"
            if enum
            else ""
        )
        rendered.append(f"{name}: {description}{enum_text}".rstrip())
    return "; ".join(rendered)


def tool_description(spec: ToolSpec) -> str:
    """Build the tool schema description from the same fields as its card."""

    custom = (
        " Optional custom config; invalid input is rejected."
        if spec.accepts_custom_config
        else ""
    )
    guide = f" Guide: {spec.usage_guide}" if spec.usage_guide else ""
    return (
        f"{spec.purpose} Call when: {spec.when_to_call}. "
        f"Do NOT call for: {spec.when_not_to_call}. "
        f"Parameters: {_parameter_text(spec.tool)}.{custom}{guide} "
        f"Returns: top {spec.max_findings} findings — line, rule, severity, message, quoted source context."
    )


def render_tool_cards(specs: list[ToolSpec]) -> str:
    """Render compact model-facing cards for the selected tools."""

    return "\n\n".join(
        f"### {spec.name}\n{tool_description(spec)}"
        for spec in specs
    )


def select_tools(specs: list[ToolSpec], language: str) -> list[ToolSpec]:
    """Select tools that declare support for the detected language."""

    return [guard(spec) for spec in specs if language in spec.languages]


def register_tools(specs: list[ToolSpec]) -> list[ToolSpec]:
    """Validate and centrally guard every tool before it is exported."""

    validate_registry(specs)
    return [guard(spec) for spec in specs]


def validate_registry(specs: list[ToolSpec]) -> None:
    """Fail fast when the tool registry violates its shared contracts."""

    names = [spec.name for spec in specs]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        raise ValueError(f"Duplicate tool names: {', '.join(duplicates)}")

    for spec in specs:
        if spec.accepts_custom_config and spec.custom_validator is None:
            raise ValueError(
                f"Tool '{spec.name}' accepts custom config without a validator."
            )
        if spec.accepts_custom_config:
            properties = _schema_for(spec.tool).get("properties", {})
            if spec.custom_config_param not in properties:
                raise ValueError(
                    f"Tool '{spec.name}' accepts custom config but its args schema has no "
                    f"parameter '{spec.custom_config_param}'."
                )
        invalid_keys = [
            key for key in spec.severity_map
            if key != str(key).strip().upper()
        ]
        if invalid_keys:
            raise ValueError(
                f"Tool '{spec.name}' has invalid severity-map keys: "
                f"{', '.join(repr(key) for key in invalid_keys)}."
            )
        invalid_severities = set(spec.severity_map.values()) - SEVERITIES
        if invalid_severities:
            raise ValueError(
                f"Tool '{spec.name}' has invalid shared severities: "
                f"{', '.join(sorted(invalid_severities))}."
            )

    from detection import EXTENSION_MAP

    languages = set().union(*(spec.languages for spec in specs)) if specs else set()
    mapped_languages = set(EXTENSION_MAP.values())
    missing = languages - mapped_languages
    extra = mapped_languages - languages
    if missing:
        raise ValueError(
            f"Languages without extensions: {', '.join(sorted(missing))}"
        )
    if extra:
        raise ValueError(
            f"Extensions map declares unregistered languages: "
            f"{', '.join(sorted(extra))}"
        )


def _configurable(config: RunnableConfig | None) -> dict[str, Any]:
    value = (config or {}).get("configurable", {})
    return value if isinstance(value, dict) else {}


def _debug_dir(config: RunnableConfig | None) -> Path | None:
    configurable = _configurable(config)
    if not configurable.get("debug"):
        return None
    return Path(str(configurable.get("debug_log_dir") or "log")).expanduser().resolve()


def reset_debug_logs(specs: list[ToolSpec], log_dir: Path | None) -> None:
    """Overwrite the dedicated debug files at the beginning of a run."""

    if log_dir is None:
        return
    log_dir.mkdir(parents=True, exist_ok=True)
    for spec in specs:
        file_names = [
            f"{spec.name}_raw.log",
            f"{spec.name}_formatted.log",
        ]
        if spec.accepts_custom_config:
            file_names.append(f"{spec.name}_custom_rule.log")
        for file_name in file_names:
            (log_dir / file_name).write_text("", encoding="utf-8")


def append_debug_log(
    config: RunnableConfig | None,
    tool_name: str,
    output_kind: str,
    content: str,
) -> None:
    """Append raw or formatted output to a tool-keyed debug file."""

    log_dir = _debug_dir(config)
    if log_dir is None:
        return

    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / f"{tool_name}_{output_kind}.log"
    timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
    text = str(content) if content else "<empty>"
    if len(text) > _DEBUG_MAX_CHARS:
        text = text[:_DEBUG_MAX_CHARS] + "\n...[truncated]"
    with log_path.open("a", encoding="utf-8") as debug_file:
        debug_file.write(
            f"\n{'=' * 80}\n"
            f"[{timestamp}] {tool_name} - {output_kind}\n"
            f"{'=' * 80}\n"
            f"{text}\n"
        )


def map_severity(
    spec: ToolSpec,
    native: object,
    config: RunnableConfig | None = None,
) -> str:
    """Map a native severity, recording unknown values for diagnosis."""

    key = str(native).strip().upper()
    mapped = spec.severity_map.get(key)
    if mapped in SEVERITIES:
        return mapped
    append_debug_log(
        config,
        spec.name,
        "severity_fallback",
        f"unmapped native severity: {native!r}",
    )
    return "MEDIUM"


def _first_line(message: object) -> str:
    """Keep an exception message bounded and single-line."""

    text = " ".join(str(message).splitlines()).strip()
    return (text[:120] or "unknown error").strip()


def _format_parameters_for_display(
    spec: ToolSpec,
    kwargs: dict[str, Any],
) -> tuple[str, str | None]:
    """Format kwargs into a readable parameter string and extract any custom rule."""

    custom_rule = None
    if spec.accepts_custom_config:
        raw_val = kwargs.get(spec.custom_config_param)
        if isinstance(raw_val, str) and raw_val.strip():
            custom_rule = raw_val.strip()

    param_parts = []
    for key, value in kwargs.items():
        if spec.accepts_custom_config and key == spec.custom_config_param:
            continue
        # When a custom rule is provided, preset is ignored by the runner
        if custom_rule and key == "preset":
            continue
        if value is None:
            continue
        display_val = value.value if hasattr(value, "value") else value
        param_parts.append(f"{key}={display_val!r}")

    params_str = ", ".join(param_parts) if param_parts else "(none)"
    return params_str, custom_rule


def _interactive_stdin() -> bool:
    """On Windows, isatty also accepts NUL; require an actual console handle."""
    try:
        if not sys.stdin.isatty():
            return False
        if sys.platform == "win32":
            import ctypes
            import msvcrt
            from ctypes import wintypes

            mode = wintypes.DWORD()
            api = ctypes.WinDLL("kernel32", use_last_error=True)
            api.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
            api.GetConsoleMode.restype = wintypes.BOOL
            handle = msvcrt.get_osfhandle(sys.stdin.fileno())
            return bool(api.GetConsoleMode(handle, ctypes.byref(mode)))
        return True
    except (AttributeError, ImportError, OSError, ValueError):
        return False


def _read_user_choice() -> str:
    """Require an explicit yes on a real terminal; never read pipes or NUL."""
    if not _interactive_stdin():
        return "n"
    try:
        import msvcrt
        if sys.stdin.isatty():
            # Clear any pending characters
            while msvcrt.kbhit():
                msvcrt.getwch()
            while True:
                ch = msvcrt.getwch()
                if ch in ('\r', '\n'):
                    print("n (default)", file=sys.stderr, flush=True)
                    return "n"
                elif ch in ('y', 'Y'):
                    print("y", file=sys.stderr, flush=True)
                    return "y"
                elif ch in ('n', 'N'):
                    print("n", file=sys.stderr, flush=True)
                    return "n"
                elif ch == '\x03':  # Ctrl+C
                    print("^C", file=sys.stderr, flush=True)
                    raise KeyboardInterrupt
    except ImportError:
        pass
    except (OSError, AttributeError, ValueError):
        return "n"

    try:
        ans = input().strip().lower()
        return ans if ans else "n"
    except (EOFError, OSError, ValueError):
        return "n"


def _prompt_human_double_check(
    spec: ToolSpec,
    kwargs: dict[str, Any],
    config: RunnableConfig | None,
) -> bool:
    """Prompt the human reviewer to double-check and approve custom-rule tool execution."""

    configurable = _configurable(config)
    if configurable.get("auto_approve", False):
        return True

    params_summary, custom_rule = _format_parameters_for_display(spec, kwargs)
    if not custom_rule:
        return True

    # A non-terminal front end (for example the web UI) supplies its own approver.
    approver = configurable.get("approver")
    if callable(approver):
        try:
            return bool(approver(spec.name, params_summary, custom_rule))
        except Exception:
            return False

    if not _interactive_stdin():
        print(
            "Custom rule rejected: approval requires an interactive terminal. "
            "Use --yes only if you intend to approve custom rules automatically.",
            file=sys.stderr, flush=True,
        )
        return False

    border = "=" * 60
    print(f"\n{border}", file=sys.stderr, flush=True)
    print("[Human Double-Check] Custom Rule Execution Request", file=sys.stderr, flush=True)
    print(f"Tool:        {spec.name}", file=sys.stderr, flush=True)
    print(f"Parameters:  {params_summary}", file=sys.stderr, flush=True)
    print(f"Custom Rule ({spec.custom_config_param}):", file=sys.stderr, flush=True)
    for line in custom_rule.splitlines():
        print(f"  {line}", file=sys.stderr, flush=True)
    print(f"{border}\n", file=sys.stderr, flush=True)
    print(">>> ACTION REQUIRED: Custom rule execution requires your approval.", file=sys.stderr, flush=True)
    print(">>> Press [y] to Approve, [n] to Reject (Enter rejects): ", end="", file=sys.stderr, flush=True)

    choice = _read_user_choice()
    approved = choice in ("y", "yes")

    if approved:
        print(f"[Human Double-Check] Approved. Running {spec.name} with custom rule...\n", file=sys.stderr, flush=True)
    else:
        print("[Human Double-Check] Rejected. Custom rule execution cancelled.\n", file=sys.stderr, flush=True)
    return approved


def guard(spec: ToolSpec) -> ToolSpec:
    """Wrap a tool with validation, timeout, and error containment."""

    original = spec.tool
    coroutine = getattr(original, "coroutine", None)
    underlying = coroutine or getattr(original, "func", None)
    if underlying is None:
        raise ValueError(f"Tool '{spec.name}' does not expose an underlying function or coroutine.")
    existing = _GUARDED.get(id(underlying))
    if existing is not None:
        return spec if spec.tool is existing else replace(spec, tool=existing)
    description = tool_description(spec)

    def prepare(config, kwargs):
        custom_value = kwargs.get(spec.custom_config_param, "")
        has_custom_rule = (
            spec.accepts_custom_config
            and isinstance(custom_value, str)
            and bool(custom_value.strip())
        )
        if has_custom_rule:
            append_debug_log(config, spec.name, "custom_rule", custom_value)
        if has_custom_rule and spec.custom_validator is not None:
            try:
                reason = spec.custom_validator(custom_value)
            except Exception as exc:
                reason = _first_line(exc)
            if reason:
                clean_reason = _first_line(reason).rstrip(".")
                return None, _guarded_result(
                    spec,
                    config,
                    f"[{spec.name}] rejected input: {clean_reason}. "
                    "You may fix the input and call again, or omit the parameter.",
                )

        if has_custom_rule and not _prompt_human_double_check(spec, kwargs, config):
            return None, _guarded_result(
                spec,
                config,
                f"[{spec.name}] cancelled: Execution rejected by human reviewer. Do not retry.",
            )

        run_config = dict(config or {})
        configurable = dict(_configurable(config))
        configurable["tool_timeout"] = spec.timeout
        run_config["configurable"] = configurable
        return run_config, None

    def guarded(config: RunnableConfig = None, **kwargs: Any) -> Any:
        run_config, rejected = prepare(config, kwargs)
        if rejected is not None:
            return rejected
        try:
            result = underlying(config=run_config, **kwargs)
            if not isinstance(result, str):
                result = str(result)
            return _guarded_result(spec, config, result)
        except (subprocess.TimeoutExpired, ToolTimeout):
            return _guarded_result(
                spec,
                config,
                f"[{spec.name}] failed: timeout after {spec.timeout}s. Do not retry.",
            )
        except (FileNotFoundError, ToolUnavailable):
            return _guarded_result(
                spec,
                config,
                f"[{spec.name}] unavailable: dependency not installed. Do not retry.",
            )
        except Exception as exc:
            return _guarded_result(
                spec,
                config,
                f"[{spec.name}] failed: {_first_line(exc)}. Do not retry.",
            )

    async def guarded_async(config: RunnableConfig = None, **kwargs: Any) -> Any:
        # The browser approver waits on an Event; keep its UI event loop free
        # to receive the user's approval/rejection. No scanner runs in this thread.
        if callable(_configurable(config).get("approver")):
            run_config, rejected = await asyncio.to_thread(prepare, config, kwargs)
        else:
            run_config, rejected = prepare(config, kwargs)
        if rejected is not None:
            return rejected
        try:
            result = await coroutine(config=run_config, **kwargs)
            return _guarded_result(spec, config, str(result))
        except (subprocess.TimeoutExpired, ToolTimeout, TimeoutError):
            return _guarded_result(spec, config, f"[{spec.name}] failed: timeout after {spec.timeout}s. Do not retry.")
        except (FileNotFoundError, ToolUnavailable):
            return _guarded_result(spec, config, f"[{spec.name}] unavailable: dependency not installed. Do not retry.")
        except Exception as exc:
            return _guarded_result(spec, config, f"[{spec.name}] failed: {_first_line(exc)}. Do not retry.")

    wrapped = StructuredTool.from_function(
        func=guarded if coroutine is None else None,
        coroutine=guarded_async if coroutine is not None else None,
        name=spec.name,
        description=description,
        args_schema=getattr(original, "args_schema", None),
    )
    _GUARDED[id(underlying)] = wrapped
    _GUARDED[id(wrapped.coroutine or wrapped.func)] = wrapped
    return replace(spec, tool=wrapped)


def _guarded_result(
    spec: ToolSpec,
    config: RunnableConfig | None,
    result: str,
) -> str:
    append_debug_log(config, spec.name, "formatted", result)
    return result


__all__ = [
    "InputRejected",
    "ToolError",
    "ToolFailure",
    "ToolSpec",
    "ToolTimeout",
    "ToolUnavailable",
    "append_debug_log",
    "guard",
    "map_severity",
    "register_tools",
    "render_tool_cards",
    "reset_debug_logs",
    "select_tools",
    "tool_description",
    "validate_registry",
]
