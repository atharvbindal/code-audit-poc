"""Run setup_rea_engines.ps1 in the background for the web UI's Install button.

Only the fixed project script runs, with arguments chosen from a fixed list.
Its STEP / PROGRESS / DONE lines become a status the browser polls.
"""
from __future__ import annotations

import os
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
SCRIPT = ROOT / "setup_rea_engines.ps1"
INSTALLABLE = ("ghidra", "jadx")
MAX_LOG_LINES = 300

_lock = threading.Lock()
_state: dict[str, Any] = {"running": False, "dry_run": False, "engines": [], "log": [], "step": "", "progress": None,
                          "exit_code": None, "message": "", "started": None, "finished": None}
_process: subprocess.Popen | None = None


def status() -> dict[str, Any]:
    with _lock:
        return {**_state, "log": list(_state["log"][-40:])}


def is_running() -> bool:
    with _lock:
        return bool(_state["running"])


def _arguments(engines: list[str], dry_run: bool) -> list[str]:
    args = []
    if "ghidra" not in engines:
        args.append("-SkipGhidra")
    if "jadx" in engines:
        args.append("-Jadx")
    if dry_run:
        args.append("-DryRun")
    return args


def _handle_line(line: str) -> None:
    text = line.rstrip()
    if not text:
        return
    with _lock:
        if text.startswith("PROGRESS "):
            parts = text.split(" ", 4)
            try:
                _state["progress"] = {"percent": int(parts[1]), "done_mb": int(parts[2]), "total_mb": int(parts[3]),
                                      "file": parts[4] if len(parts) > 4 else ""}
            except (IndexError, ValueError):
                pass
            return
        if text.startswith("STEP "):
            _state["step"] = text[5:]
            _state["progress"] = None
        elif text.startswith("DONE "):
            _state["message"] = text[5:]
        _state["log"].append(text)
        del _state["log"][:-MAX_LOG_LINES]


def _run(command: list[str], on_finish) -> None:
    global _process
    exit_code = -1
    try:
        _process = subprocess.Popen(
            command, cwd=str(ROOT), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace",
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        for line in _process.stdout:
            _handle_line(line)
        exit_code = _process.wait()
    except OSError as exc:
        _handle_line(f"Could not start PowerShell: {exc}")
    finally:
        with _lock:
            _state.update(running=False, exit_code=exit_code, finished=time.time(), progress=None)
            if exit_code != 0 and not _state["message"]:
                errors = [line for line in _state["log"] if line.strip() and not line.startswith(("STEP", "  "))]
                _state["message"] = (errors[-1] if errors else "The installer stopped with an error.")[:300]
        _process = None
        if on_finish:
            on_finish()


def start(engines: list[str], *, dry_run: bool = False, on_finish=None) -> dict[str, Any]:
    chosen = [engine for engine in INSTALLABLE if engine in set(engines)]
    if not chosen or len(chosen) != len(set(engines)):
        raise ValueError("Choose engines from: " + ", ".join(INSTALLABLE))
    if not SCRIPT.is_file():
        raise ValueError("setup_rea_engines.ps1 is missing from the project folder.")
    with _lock:
        if _state["running"]:
            raise RuntimeError("An installation is already running.")
        _state.update(running=True, dry_run=dry_run, engines=chosen, log=[], step="Starting", progress=None, exit_code=None,
                      message="", started=time.time(), finished=None)
    command = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPT), *_arguments(chosen, dry_run)]
    threading.Thread(target=_run, args=(command, on_finish), daemon=True).start()
    return status()


def cancel() -> bool:
    process = _process
    if process is None or process.poll() is not None:
        return False
    process.kill()  # partial downloads are re-verified (and re-fetched) on the next run
    _handle_line("Cancelled by the user.")
    with _lock:
        _state["message"] = "Cancelled. Run the installer again to resume."
    return True
