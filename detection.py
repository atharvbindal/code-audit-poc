"""Source-file language detection for the analysis agent."""

from __future__ import annotations

from pathlib import Path
from typing import Optional


EXTENSION_MAP: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".ts": "typescript",
    ".go": "go",
    ".java": "java",
    ".c": "c",
    ".cpp": "cpp",
    ".cs": "csharp",
    ".rb": "ruby",
}


def detect_language(path: str) -> Optional[str]:
    """Return the canonical language for a file path, if supported."""

    return EXTENSION_MAP.get(Path(path).suffix.lower())


__all__ = ["EXTENSION_MAP", "detect_language"]
