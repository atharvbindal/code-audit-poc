import ctypes
import os
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import scanner_process
from scanner_process import run_scanner


def running(pid):
    if os.name == "nt":
        from ctypes import wintypes
        api = ctypes.WinDLL("kernel32", use_last_error=True)
        api.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        api.OpenProcess.restype = wintypes.HANDLE
        api.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        api.WaitForSingleObject.restype = wintypes.DWORD
        api.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = api.OpenProcess(0x00100000, False, pid)
        if not handle:
            return False
        try:
            return api.WaitForSingleObject(handle, 2000) == 258
        finally:
            api.CloseHandle(handle)
    try:
        status = Path(f"/proc/{pid}/stat")
        if status.exists() and status.read_text().split()[2] == "Z":
            return False
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


class ProcessTests(unittest.TestCase):
    def test_scanner_receives_eof_on_stdin_and_captured_unicode(self):
        result = run_scanner([sys.executable, "-X", "utf8", "-c", "import sys; print(repr(sys.stdin.read())); print('caf\\u00e9')"], timeout=5)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.splitlines(), ["''", "café"])

    def test_timeout_kills_parent_and_descendant_before_returning(self):
        script = (
            "import os, subprocess, sys, time; "
            "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], "
            "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); "
            "print(str(os.getpid()) + ' ' + str(child.pid), flush=True); time.sleep(30)"
        )
        started = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired) as raised:
            run_scanner([sys.executable, "-c", script], timeout=1)
        pids = [int(value) for value in raised.exception.output.strip().split()]
        self.assertEqual(len(pids), 2)
        for pid in pids:
            self.assertFalse(running(pid), f"Process {pid} survived scanner timeout")
        self.assertLess(time.monotonic() - started, 10)

    def test_success_also_closes_background_descendants(self):
        script = (
            "import subprocess, sys; "
            "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], "
            "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); "
            "print(child.pid, flush=True)"
        )
        result = run_scanner([sys.executable, "-c", script], timeout=5)
        self.assertEqual(result.returncode, 0)
        self.assertFalse(running(int(result.stdout.strip())))

    def test_missing_command_and_invalid_deadline(self):
        with self.assertRaises(FileNotFoundError):
            run_scanner([str(Path.cwd() / "missing-scanner-command.exe")], timeout=5)
        with self.assertRaises(ValueError):
            run_scanner([sys.executable], timeout=0)

    @unittest.skipUnless(os.name == "nt", "Windows Job Object admission")
    def test_admission_or_resume_failure_reaps_suspended_process(self):
        for method in ("assign", "resume"):
            processes = []
            original = subprocess.Popen

            def launch(*args, **kwargs):
                process = original(*args, **kwargs)
                processes.append(process)
                return process

            with self.subTest(method=method), patch.object(scanner_process._WindowsJob, method, side_effect=OSError("fixture admission failure")), patch.object(scanner_process.subprocess, "Popen", launch):
                with self.assertRaisesRegex(OSError, "fixture admission failure"):
                    run_scanner([sys.executable, "-c", "import time; time.sleep(30)"], timeout=5)
            self.assertEqual(len(processes), 1)
            self.assertFalse(running(processes[0].pid))


if __name__ == "__main__":
    unittest.main()
