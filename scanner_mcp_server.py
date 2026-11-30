"""One local stdio MCP server for the four static-analysis scanners."""
from __future__ import annotations

import argparse
import os
import signal
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError as McpToolError
from mcp.server.fastmcp.server import Settings
from mcp.types import ToolAnnotations

from detection import detect_language
from scanner_core import SCANNERS, InputRejected, ToolError, scan
from scanner_repo import REPO_TIMEOUTS, list_files, scan_repository


class ScannerService:
    def __init__(self, allowed_root: Path, *, target: Path | None = None, semgrep_config: Path | None = None, debug_log_dir: Path | None = None, timeout_cap: float | None = None):
        self.allowed_root = allowed_root.expanduser().resolve(strict=True)
        if not self.allowed_root.is_dir():
            raise ValueError("Allowed root must be an existing directory.")
        self.target = target.expanduser().resolve(strict=True) if target is not None else None
        if self.target is not None and (not (self.target.is_file() or self.target.is_dir()) or not self.target.is_relative_to(self.allowed_root)):
            raise ValueError("Pinned target must be a file or folder inside the allowed root.")
        self.semgrep_config = semgrep_config.expanduser().resolve(strict=True) if semgrep_config is not None else None
        self.debug_log_dir = debug_log_dir.expanduser().resolve() if debug_log_dir is not None else None
        if timeout_cap is not None and (timeout_cap <= 0 or timeout_cap > 600):
            raise ValueError("Server timeout cap must be greater than zero and no greater than 600 seconds.")
        self.timeout_cap = timeout_cap

    def validate_path(self, name: str, value: str) -> Path:
        path = Path(value).expanduser()
        if not path.is_absolute():
            raise InputRejected("path must be absolute")
        try:
            path = path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise InputRejected("target file does not exist or cannot be resolved") from exc
        if not path.is_relative_to(self.allowed_root):
            raise InputRejected("target is outside the allowed root")
        if self.target is not None and path != self.target:
            raise InputRejected("target differs from this session's pinned target")
        if path.is_dir():
            return path
        if not path.is_file() or detect_language(str(path)) not in SCANNERS[name].languages:
            raise InputRejected("scanner does not support the target file")
        return path

    def list_repo(self, path: str, *, pattern: str = "", contains: str = "", limit: int = 100) -> dict[str, Any]:
        try:
            target = Path(path).expanduser()
            if not target.is_absolute():
                raise InputRejected("path must be absolute")
            target = target.resolve(strict=True)
            if not target.is_dir() or not target.is_relative_to(self.allowed_root):
                raise InputRejected("path must be a folder inside the allowed root")
            if self.target is not None and target != self.target:
                raise InputRejected("target differs from this session's pinned target")
            return list_files(target, pattern=pattern, contains=contains, limit=limit)
        except (InputRejected, OSError, ValueError) as exc:
            raise McpToolError(f"[list_files] rejected input: {exc}.") from exc

    def _log(self, name: str, kind: str, value: str):
        if self.debug_log_dir is None:
            return
        self.debug_log_dir.mkdir(parents=True, exist_ok=True)
        text = str(value)[:4000]
        with (self.debug_log_dir / f"{name}_{kind}.log").open("a", encoding="utf-8") as file:
            file.write(f"\n[{datetime.now().astimezone().isoformat(timespec='seconds')}] {name} - {kind}\n{text}\n")

    def execute(self, name: str, path: str, *, preset: str = "auto", custom_rule_yaml: str = "", paths: list[str] | None = None) -> dict[str, Any]:
        """Never prompt or print; all failures cross the MCP error boundary."""
        try:
            target = self.validate_path(name, path)
            log = lambda kind, value: self._log(name, kind, value)  # noqa: E731
            if target.is_dir():
                limit = REPO_TIMEOUTS[name]
                timeout = min(limit, self.timeout_cap or limit)
                result = scan_repository(name, target, paths=paths, timeout=timeout, preset=preset, custom_rule_yaml=custom_rule_yaml, semgrep_config=self.semgrep_config, log=log)
            else:
                if paths:
                    raise InputRejected("paths only apply when the target is a repository folder")
                timeout = min(SCANNERS[name].timeout, self.timeout_cap or SCANNERS[name].timeout)
                result = scan(name, target, timeout=timeout, preset=preset, custom_rule_yaml=custom_rule_yaml, semgrep_config=self.semgrep_config, log=log)
            return result.to_wire()
        except InputRejected as exc:
            raise McpToolError(f"[{name}] rejected input: {exc}.") from exc
        except subprocess.TimeoutExpired as exc:
            raise McpToolError(f"[{name}] failed: timeout; scanner process tree stopped. Do not retry.") from exc
        except FileNotFoundError as exc:
            raise McpToolError(f"[{name}] unavailable: dependency not installed. Do not retry.") from exc
        except (ToolError, OSError, ValueError) as exc:
            message = " ".join(str(exc).split())[:300] or "unknown error"
            raise McpToolError(f"[{name}] failed: {message}. Do not retry.") from exc


def create_server(service: ScannerService) -> FastMCP:
    # SDK 1.29 defines Settings before FastMCP; resolve its forward annotation
    # now that both classes are available instead of emitting startup warnings.
    Settings.model_rebuild()
    server = FastMCP("Agent static scanners", log_level="ERROR")

    @server.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=True))
    def run_semgrep(path: str, preset: Literal["auto", "p/security-audit", "p/owasp-top-ten", "p/secrets"] = "auto", custom_rule_yaml: str = "", paths: list[str] | None = None) -> dict[str, Any]:
        """Scan one source file, or a repository folder, with Semgrep; custom YAML overrides pinned local rules, then the preset. For folders, paths limits the scan to files, folders, or globs relative to the folder. Registry presets use the network. Custom-rule approval belongs to the calling client."""
        return service.execute("run_semgrep", path, preset=preset, custom_rule_yaml=custom_rule_yaml, paths=paths)

    @server.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False))
    def run_ruff(path: str, paths: list[str] | None = None) -> dict[str, Any]:
        """Run Ruff's Python security checks against one source file or a repository folder (optionally limited by relative paths/globs)."""
        return service.execute("run_ruff", path, paths=paths)

    @server.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False))
    def run_lizard(path: str, paths: list[str] | None = None) -> dict[str, Any]:
        """Measure function complexity for one source file or a repository folder (optionally limited by relative paths/globs)."""
        return service.execute("run_lizard", path, paths=paths)

    @server.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False))
    def run_cppcheck(path: str, paths: list[str] | None = None) -> dict[str, Any]:
        """Run Cppcheck against one C/C++ source file or a repository folder (optionally limited by relative paths/globs)."""
        return service.execute("run_cppcheck", path, paths=paths)

    @server.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False))
    def list_files(path: str, pattern: str = "", contains: str = "", limit: int = 100) -> dict[str, Any]:
        """List supported source files in a repository folder. pattern is a relative file, folder, or glob; contains is a case-insensitive text search. Respects .gitignore when the folder is a git repository."""
        return service.list_repo(path, pattern=pattern, contains=contains, limit=limit)

    return server


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allowed-root", type=Path, required=True)
    parser.add_argument("--target", type=Path, help="Optionally pin this session to exactly one target.")
    parser.add_argument("--semgrep-config", type=Path)
    parser.add_argument("--debug-log-dir", type=Path)
    parser.add_argument("--timeout-cap", type=float, help="Optional lower process deadline; maximum 600 seconds.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if os.name != "nt":
        # The supervisor requests graceful termination on POSIX so the active
        # run_scanner finally block kills and reaps its separate process group.
        def stop(_signum, _frame):
            raise SystemExit(0)
        signal.signal(signal.SIGTERM, stop)
    create_server(ScannerService(args.allowed_root, target=args.target, semgrep_config=args.semgrep_config, debug_log_dir=args.debug_log_dir, timeout_cap=args.timeout_cap)).run(transport="stdio")


if __name__ == "__main__":
    main()
