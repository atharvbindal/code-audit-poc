"""Own the scanner MCP server and all children without touching protocol bytes."""
from __future__ import annotations

import os
import signal
import subprocess
import sys
from pathlib import Path

from scanner_process import _WindowsJob


def main() -> int:
    control = Path(os.environ["SCANNER_MCP_CONTROL_DIR"])
    command = [sys.executable, "-B", str(Path(__file__).with_name("scanner_mcp_server.py")), *sys.argv[1:]]
    job = _WindowsJob() if os.name == "nt" else None
    process = None
    assigned = False

    def stop(*_):
        if process is None:
            return
        if job is not None and assigned:
            job.close()
        elif os.name != "nt":
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
        if process.poll() is None:
            process.kill()

    if os.name != "nt":
        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
    try:
        process = subprocess.Popen(command, stdin=sys.stdin, stdout=sys.stdout, stderr=sys.stderr, start_new_session=os.name != "nt", creationflags=(subprocess.CREATE_NO_WINDOW | 0x4) if os.name == "nt" else 0)
        if job is not None:
            job.assign(process.pid)
            assigned = True
            job.resume(process.pid)
        while process.poll() is None:
            if (control / "stop").exists():
                stop()
                break
            try:
                process.wait(timeout=0.1)
            except subprocess.TimeoutExpired:
                pass
        return process.wait()
    finally:
        stop()
        if process is not None:
            process.wait()
        if job is not None:
            job.close()
        (control / "stopped").touch()


if __name__ == "__main__":
    raise SystemExit(main())
