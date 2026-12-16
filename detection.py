"""Source-file language detection for the analysis agent."""

from __future__ import annotations

from pathlib import Path
from typing import Optional


RUFF_EXTENSIONS = {".py", ".pyi"}
CPPCHECK_EXTENSIONS = {".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hh", ".hpp", ".hxx", ".h++", ".ipp", ".tpp", ".inl"}

EXTENSION_MAP: dict[str, str] = {
    **dict.fromkeys(RUFF_EXTENSIONS, "python"),
    **dict.fromkeys(CPPCHECK_EXTENSIONS, "cpp"),
    **dict.fromkeys((".js", ".jsx", ".mjs", ".cjs"), "javascript"),
    **dict.fromkeys((".ts", ".tsx"), "typescript"),
    ".go": "go",
    ".java": "java",
    ".c": "c",
    ".cs": "csharp",
    ".rb": "ruby",
}


def detect_language(path: str) -> Optional[str]:
    """Return the canonical language for a file path, if supported."""

    return EXTENSION_MAP.get(Path(path).suffix.lower())


__all__ = ["EXTENSION_MAP", "detect_language", "RUFF_EXTENSIONS", "CPPCHECK_EXTENSIONS"]
