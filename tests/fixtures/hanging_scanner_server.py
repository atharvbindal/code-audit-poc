"""Deliberately blocked fixture for MCP supervisor regression tests only."""
import os
import subprocess
import sys
import time
from pathlib import Path

from mcp.server.fastmcp import FastMCP

server = FastMCP("Agent static scanners", log_level="ERROR")


@server.tool()
def run_lizard(path: str) -> dict:
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    Path(os.environ["SCANNER_MCP_TEST_PID_FILE"]).write_text(f"{os.getpid()} {child.pid}", encoding="utf-8")
    time.sleep(30)
    return {}


@server.tool()
def run_semgrep(path: str) -> dict:
    return {}


@server.tool()
def run_ruff(path: str) -> dict:
    return {}


@server.tool()
def run_cppcheck(path: str) -> dict:
    return {}


server.run(transport="stdio")
