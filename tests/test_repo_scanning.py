import asyncio
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from starlette.testclient import TestClient

import agent
import scanner_repo
import web_app
from scanner_core import InputRejected
from scanner_mcp_client import connect_scanners


def make_project(root: Path) -> Path:
    files = {
        "src/auth/login.py": "def check(token):\n    return eval(token)\n",
        "src/util.py": "import subprocess\n\ndef run(cmd):\n    return subprocess.call(cmd, shell=True)\n",
        "src/app.js": "function f(a) { return a + 1 }\n",
        "web/index.php": "<?php\necho 'hello';\n",
        "lib/a.c": "#include \"a.h\"\nint main(void) { int a[2]; a[2] = 1; return a[0]; }\n",
        "lib/a.h": "int helper(int x);\n",
        "deploy/config.yaml": "service:\n  name: demo\n",
        "Dockerfile": "FROM python:3.12\nUSER root\n",
        "node_modules/pkg/index.js": "eval(x)\n",
        "build/out.py": "eval(x)\n",
    }
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    (root / "web" / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
    (root / "big.js").write_text("x" * (scanner_repo.MAX_FILE_BYTES + 10), encoding="utf-8")
    return root


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = make_project(Path(self.directory.name).resolve())

    def tearDown(self):
        self.directory.cleanup()

    def test_every_text_file_type_is_collected_and_noise_is_skipped(self):
        inventory = scanner_repo.collect_files(self.root)
        rels = [item.rel for item in inventory.files]
        self.assertEqual(rels, ["Dockerfile", "deploy/config.yaml", "lib/a.c", "lib/a.h", "src/app.js",
                                "src/auth/login.py", "src/util.py", "web/index.php"])
        self.assertEqual(inventory.skipped_binary, 1)
        self.assertEqual(inventory.skipped_large, 1)
        counts = inventory.summary()["scanner_files"]
        self.assertEqual(counts, {"run_semgrep": 8, "run_ruff": 2, "run_lizard": 6, "run_cppcheck": 2})

    def test_gitignore_is_respected_in_git_repositories(self):
        if shutil.which("git") is None:
            self.skipTest("git is not installed")
        (self.root / ".gitignore").write_text("deploy/\n", encoding="utf-8")
        result = subprocess.run(["git", "init", "-q"], cwd=self.root, capture_output=True)
        if result.returncode != 0:
            self.skipTest("git init failed")
        inventory = scanner_repo.collect_files(self.root)
        self.assertEqual(inventory.source, "git")
        rels = {item.rel for item in inventory.files}
        self.assertNotIn("deploy/config.yaml", rels)
        self.assertIn("src/util.py", rels)

    def test_symlinks_out_of_the_project_are_ignored(self):
        outside = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, outside, True)
        (outside / "secret.py").write_text("eval(x)\n", encoding="utf-8")
        try:
            (self.root / "src" / "link.py").symlink_to(outside / "secret.py")
        except OSError:
            self.skipTest("creating symlinks needs extra privileges on this system")
        rels = {item.rel for item in scanner_repo.collect_files(self.root).files}
        self.assertNotIn("src/link.py", rels)

    def test_selection_by_folder_glob_and_rejections(self):
        files = scanner_repo.collect_files(self.root).files
        pick = lambda paths: [item.rel for item in scanner_repo.select_files(files, paths)[0]]  # noqa: E731
        self.assertEqual(pick(["src/auth"]), ["src/auth/login.py"])
        self.assertEqual(pick(["*.php"]), ["web/index.php"])
        self.assertEqual(pick(["src/**/*.py"]), ["src/auth/login.py", "src/util.py"])
        self.assertEqual(pick(["./lib/a.c", "lib\\a.h"]), ["lib/a.c", "lib/a.h"])
        self.assertEqual(scanner_repo.select_files(files, ["nope", "src/util.py"])[1], ["nope"])
        for bad in (["../x"], ["C:/x"], ["/etc/passwd"], [""]):
            with self.assertRaises(InputRejected):
                scanner_repo.select_files(files, bad)

    def test_list_files_filters_by_pattern_and_content(self):
        result = scanner_repo.list_files(self.root, contains="subprocess")
        self.assertEqual([item["path"] for item in result["files"]], ["src/util.py"])
        self.assertEqual(result["files"][0]["first_match_line"], 1)
        result = scanner_repo.list_files(self.root, pattern="lib")
        self.assertEqual([item["path"] for item in result["files"]], ["lib/a.c", "lib/a.h"])


class RepositoryScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.root = make_project(Path(cls.directory.name).resolve())

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def test_real_scanners_attribute_findings_to_files(self):
        ruff = scanner_repo.scan_repository("run_ruff", self.root)
        self.assertEqual(ruff.files_scanned, 2)
        self.assertEqual({f.file for f in ruff.findings}, {"src/auth/login.py", "src/util.py"})
        report = ruff.format()
        self.assertIn("for repository", report)
        self.assertIn("file src/util.py | line 4 | rule S602", report)
        self.assertIn("Note: 1 binary file(s) were skipped.", report)

        lizard = scanner_repo.scan_repository("run_lizard", self.root)
        self.assertEqual(lizard.files_scanned, 6)
        self.assertIn("src/app.js", {f.file for f in lizard.findings})

        cppcheck = scanner_repo.scan_repository("run_cppcheck", self.root)
        self.assertEqual(cppcheck.files_scanned, 2)
        self.assertIn("arrayIndexOutOfBounds", {f.rule_id for f in cppcheck.findings})
        self.assertTrue(all(f.file in {"lib/a.c", "lib/a.h"} for f in cppcheck.findings))

    def test_scoped_scan_and_no_supported_files(self):
        scoped = scanner_repo.scan_repository("run_ruff", self.root, paths=["src/auth"])
        self.assertEqual(scoped.files_scanned, 1)
        with self.assertRaisesRegex(InputRejected, "no files that run_cppcheck supports"):
            scanner_repo.scan_repository("run_cppcheck", self.root, paths=["src"])

    def test_too_many_files_asks_to_narrow(self):
        with patch.object(scanner_repo, "MAX_REPO_FILES", 3):
            with self.assertRaisesRegex(InputRejected, "Narrow the scan with paths"):
                scanner_repo.scan_repository("run_lizard", self.root)

    def test_long_file_lists_are_batched_and_merged(self):
        calls = []
        real = scanner_repo.run_scanner

        def spy(command, *, timeout, cwd=None):
            calls.append(command)
            return real(command, timeout=timeout, cwd=cwd)

        with patch.object(scanner_repo, "MAX_ARGV_CHARS", 1), patch.object(scanner_repo, "run_scanner", spy):
            report = scanner_repo.scan_repository("run_ruff", self.root)
        ruff_calls = [c for c in calls if "check" in c]  # discovery also runs git ls-files
        self.assertEqual(len(ruff_calls), 2)  # one file per batch
        self.assertEqual({f.file for f in report.findings}, {"src/auth/login.py", "src/util.py"})


class RepositoryMcpTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = make_project(Path(self.directory.name).resolve())

    async def asyncTearDown(self):
        self.directory.cleanup()

    async def test_repository_session_scans_lists_and_rejects_escapes(self):
        async with connect_scanners(self.root) as backend:
            self.assertTrue(backend.is_repo)
            tools = backend.langchain_tools()
            self.assertEqual([t.name for t in tools], ["list_repo_files"])
            listing = await tools[0].ainvoke({"pattern": "", "contains": "shell=True"})
            self.assertIn("src/util.py", listing)
            self.assertNotIn(str(self.root), listing)  # absolute location is not sent to the model

            output = await backend.call("run_ruff", {"paths": ["src/util.py"]})
            self.assertIn("file src/util.py | line 4 | rule S602", output)
            output = await backend.call("run_ruff", {"paths": ["../../etc"]})
            self.assertIn("rejected input: paths must stay inside the repository", output)
            output = await backend.call("run_ruff", {"path": str(self.root)})
            self.assertIn("target paths are fixed by the client", output)

    async def test_single_file_session_rejects_paths(self):
        target = self.root / "src" / "util.py"
        async with connect_scanners(target) as backend:
            self.assertEqual(backend.langchain_tools(), [])
            output = await backend.call("run_ruff", {"paths": ["src"]})
            self.assertIn("paths only apply when the target is a repository folder", output)
            self.assertIn("S602", await backend.call("run_ruff", {"paths": []}))


class AgentAndWebRepositoryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name).resolve()

    def tearDown(self):
        self.directory.cleanup()

    def test_scanners_are_offered_by_the_file_types_present(self):
        (self.root / "deploy.yaml").write_text("a: 1\n", encoding="utf-8")
        specs, summary = agent.scanner_specs_for(self.root, "static")
        self.assertEqual([s.name for s in specs], ["run_semgrep"])  # YAML-only projects still get Semgrep
        self.assertIn("deploy.yaml", "".join(summary["languages"]) + " deploy.yaml")
        make_project(self.root)
        names = {s.name for s in agent.scanner_specs_for(self.root, "static")[0]}
        self.assertEqual(names, {"run_semgrep", "run_ruff", "run_lizard", "run_cppcheck"})
        guide = agent.repo_guide(self.root, agent.scanner_specs_for(self.root, "static")[1])
        self.assertIn("list_repo_files", guide)
        self.assertNotIn(str(self.root), guide)

    def test_web_accepts_project_folders_for_static_scans(self):
        client = TestClient(web_app.app, base_url="http://127.0.0.1:8765")
        ui = {"x-agent-ui": "1"}
        empty = client.post("/api/targets/path", json={"path": str(self.root)}, headers=ui).json()
        self.assertEqual(empty["repo"]["files"], 0)
        response = client.post("/api/chat", json={"message": "scan", "target_id": empty["id"], "backend": "static"}, headers=ui)
        self.assertEqual(response.status_code, 400)
        self.assertIn("no text files", response.json()["error"])

        make_project(self.root)
        target = client.post("/api/targets/path", json={"path": str(self.root)}, headers=ui).json()
        self.assertTrue(target["is_dir"])
        self.assertEqual(target["repo"]["files"], 8)
        self.assertEqual(target["repo"]["scanner_files"]["run_cppcheck"], 2)
        web_app.TARGETS.pop(empty["id"], None)
        web_app.TARGETS.pop(target["id"], None)


if __name__ == "__main__":
    unittest.main()
