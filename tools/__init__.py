"""The central registry for all analysis tools."""

from .cppcheck import CPPCHECK
from .lizard import LIZARD
from .ruff import RUFF
from .semgrep import SEMGREP

ALL_TOOLS = [SEMGREP, LIZARD, RUFF, CPPCHECK]


__all__ = ["ALL_TOOLS", "CPPCHECK", "LIZARD", "RUFF", "SEMGREP"]
