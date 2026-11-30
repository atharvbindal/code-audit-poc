"""Bounded, quoted source evidence for scanner-reported locations."""

from __future__ import annotations

import json
from pathlib import Path


def read_source_lines(target: Path) -> list[str] | None:
    try:
        if target.stat().st_size > 4 * 1024 * 1024:
            return None
        return target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None


def source_context(target: Path, line, source_lines: list[str] | None, reported_path: str | None = None) -> str:
    """Quote one neighboring line on each side; never infer or relocate a match."""
    if reported_path:
        reported = Path(reported_path)
        # CLI diagnostics may use a basename or a path relative to the CLI cwd.
        matches = reported.resolve() == target.resolve() if reported.is_absolute() or reported.parent != Path(".") else reported.name == target.name
        if not matches:
            return "  source unavailable: scanner location is outside the selected target"
    try:
        row = int(line)
    except (TypeError, ValueError):
        return "  source unavailable: scanner did not report a valid line"
    if source_lines is None:
        return "  source unavailable: target could not be read or exceeds the 4 MiB context limit"
    if not 1 <= row <= len(source_lines):
        return "  source unavailable: reported line is outside the target file"
    lines = []
    for index in range(max(1, row - 1), min(len(source_lines), row + 1) + 1):
        source = source_lines[index - 1]
        quoted = json.dumps(source[:240], ensure_ascii=True)
        marker = " (reported)" if index == row else ""
        truncated = " [truncated]" if len(source) > 240 else ""
        lines.append(f"  source line {index}{marker}: {quoted}{truncated}")
    return "\n".join(lines)
