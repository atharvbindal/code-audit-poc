"""Persistent MCP transport for static scanners; fixed paths stay client-injected."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import tempfile
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from scanner_core import SCANNERS
from scanner_repo import REPO_TIMEOUTS

LIST_TOOL = "list_files"


class ScannerBackend:
    def __init__(self, session, target: Path, control: Path, definitions):
        self.session = session
        self.target = target.resolve()
        self.is_repo = self.target.is_dir()
        self.control = control
        self.definitions = {item.name: item for item in definitions}
        self.lock = asyncio.Lock()
        self.broken = False
        self.stop_confirmed = False

    async def stop(self):
        self.broken = True
        (self.control / "stop").touch()
        for _ in range(100):
            if (self.control / "stopped").exists():
                self.stop_confirmed = True
                return
            await asyncio.sleep(0.02)

    async def call(self, name: str, arguments: dict[str, Any], *, read_timeout: float | None = None) -> str:
        if name not in SCANNERS or name not in self.definitions:
            return f"[{name}] unavailable: scanner is not registered. Do not retry."
        arguments = {key: value for key, value in arguments.items() if not (key == "paths" and not value)}
        allowed = {"preset", "custom_rule_yaml"} if name == "run_semgrep" else set()
        if self.is_repo:
            allowed.add("paths")
        elif "paths" in arguments:
            return f"[{name}] rejected input: paths only apply when the target is a repository folder; omit it."
        if set(arguments) - allowed:
            return f"[{name}] rejected input: only scanner options are accepted; target paths are fixed by the client."
        async with self.lock:
            if self.broken:
                return f"[{name}] unavailable: scanner MCP session ended. Do not retry."
            limit = REPO_TIMEOUTS[name] if self.is_repo else SCANNERS[name].timeout
            timeout = read_timeout if read_timeout is not None else limit + 15
            try:
                result = await self.session.call_tool(name, {**arguments, "path": str(self.target)}, read_timeout_seconds=timedelta(seconds=timeout))
                if result.isError:
                    text = "\n".join(item.text for item in result.content if getattr(item, "type", None) == "text")
                    text = " ".join(text.split())[:600]
                    marker = text.find(f"[{name}]")
                    return text[marker:] if marker >= 0 else f"[{name}] failed: {text}. Do not retry."
                payload = result.structuredContent
                if payload is None:
                    payload = json.loads(next(item.text for item in result.content if getattr(item, "type", None) == "text"))
                if not isinstance(payload, dict) or payload.get("tool") != name or Path(payload.get("path", "")).resolve() != self.target or not isinstance(payload.get("report"), str):
                    raise ValueError("invalid scanner MCP response identity or report")
                return payload["report"]
            except asyncio.CancelledError:
                await self.stop()
                raise
            except Exception as exc:
                await self.stop()
                message = " ".join(str(exc).split())[:300] or type(exc).__name__
                return f"[{name}] failed: scanner MCP connection ended ({message}); server shutdown requested. Do not retry."


    async def list_repo_files(self, pattern: str = "", contains: str = "", limit: int = 50) -> str:
        if not self.is_repo:
            return "[list_repo_files] unavailable: the target is a single file."
        async with self.lock:
            if self.broken:
                return "[list_repo_files] unavailable: scanner MCP session ended. Do not retry."
            try:
                result = await self.session.call_tool(
                    LIST_TOOL, {"path": str(self.target), "pattern": pattern, "contains": contains, "limit": limit},
                    read_timeout_seconds=timedelta(seconds=120),
                )
            except Exception as exc:
                await self.stop()
                return f"[list_repo_files] failed: scanner MCP connection ended ({' '.join(str(exc).split())[:200]}). Do not retry."
        if result.isError:
            text = " ".join(" ".join(item.text for item in result.content if getattr(item, "type", None) == "text").split())[:400]
            marker = text.find("[list_files]")
            return text[marker:] if marker >= 0 else f"[list_repo_files] failed: {text}"
        payload = result.structuredContent or {}
        payload.pop("root", None)  # the model never needs the absolute location
        return json.dumps(payload, ensure_ascii=True)

    def langchain_tools(self) -> list[Any]:
        """Repository-only helper tools for the agent."""
        if not self.is_repo or LIST_TOOL not in self.definitions:
            return []
        from langchain_core.tools import tool

        backend = self

        @tool
        async def list_repo_files(pattern: str = "", contains: str = "", limit: int = 50) -> str:
            """List supported source files in the repository being audited.

            pattern: optional file, folder, or glob relative to the repository root
            (for example 'src/api', '**/*.py', 'auth*'). contains: optional
            case-insensitive text to search for inside files (for example 'password'
            or 'subprocess'). limit: 1 to 200 results. Use this to find the files
            that match the user's request, then pass them as paths to the scanners.
            """
            return await backend.list_repo_files(pattern, contains, max(1, min(int(limit), 200)))

        return [list_repo_files]


async def call_from_config(name: str, arguments: dict[str, Any], config) -> str:
    values = (config or {}).get("configurable", {})
    backend = values.get("scanner_backend")
    if not isinstance(backend, ScannerBackend):
        raise ValueError("Scanner tools require the active scanner MCP session.")
    configured = values.get("target_file")
    if not configured or Path(configured).expanduser().resolve() != backend.target:
        raise ValueError("Configured scanner target differs from the MCP session target.")
    return await backend.call(name, arguments)


@asynccontextmanager
async def connect_scanners(target: Path, *, semgrep_config: Path | None = None, debug_log_dir: Path | None = None, root: Path | None = None, allowed_root: Path | None = None, timeout_cap: float | None = None):
    target = target.expanduser().resolve(strict=True)
    root = root or Path(__file__).resolve().parent
    default_root = target if target.is_dir() else target.parent
    arguments = ["-B", str(root / "scanner_mcp_supervisor.py"), "--allowed-root", str(allowed_root or default_root), "--target", str(target)]
    if semgrep_config is not None:
        arguments += ["--semgrep-config", str(semgrep_config)]
    if debug_log_dir is not None:
        arguments += ["--debug-log-dir", str(debug_log_dir)]
    if timeout_cap is not None:
        arguments += ["--timeout-cap", str(timeout_cap)]
    with tempfile.TemporaryDirectory(prefix="scanner-mcp-control-") as directory:
        control = Path(directory)
        env = dict(os.environ)
        env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env.get("PATH", "")
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["SCANNER_MCP_CONTROL_DIR"] = str(control)
        params = StdioServerParameters(command=sys.executable, args=arguments, env=env, cwd=str(root))
        backend = None
        try:
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=30)) as session:
                    await session.initialize()
                    page = await session.list_tools()
                    definitions = list(page.tools)
                    while page.nextCursor:
                        page = await session.list_tools(cursor=page.nextCursor)
                        definitions.extend(page.tools)
                    names = {item.name for item in definitions}
                    # list_files is optional: without it the repository file list is simply not offered.
                    if names not in (set(SCANNERS), set(SCANNERS) | {LIST_TOOL}):
                        raise ValueError("Scanner MCP server advertised an unexpected tool catalog.")
                    backend = ScannerBackend(session, target, control, definitions)
                    try:
                        yield backend
                    finally:
                        await backend.stop()
        finally:
            (control / "stop").touch()


async def _diagnose(target: Path) -> None:
    async with connect_scanners(target) as backend:
        print("Scanner MCP connected: " + ", ".join(backend.definitions))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verify the local scanner MCP connection without a model request or scan.")
    parser.add_argument("--file", type=Path, required=True, help="Existing source file to pin for the connection check.")
    args = parser.parse_args()
    asyncio.run(_diagnose(args.file))
