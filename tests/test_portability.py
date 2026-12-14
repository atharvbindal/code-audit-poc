"""Checks that a fresh PC, or a copied project folder, sets up cleanly."""
import ast
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path, PurePosixPath
from unittest.mock import patch

import rea_engines
import scanner_repo

ROOT = Path(__file__).resolve().parents[1]
# Import name -> distribution name, for packages whose names differ.
DISTRIBUTIONS = {"yaml": "pyyaml", "multipart": "python-multipart", "sse_starlette": "sse-starlette",
                 "langchain_core": "langchain-core", "langchain_openai": "langchain-openai",
                 "lizard_languages": "lizard"}
PROJECT_MODULES = {path.stem for path in ROOT.glob("*.py")} | {"tools", "tests"}


def requirement_names(path: Path) -> set[str]:
    names = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            names.add(re.split(r"[<>=!~;\[ ]", line, maxsplit=1)[0].lower())
    return names


class DependencyTests(unittest.TestCase):
    def test_every_third_party_import_is_declared(self):
        declared = requirement_names(ROOT / "requirements.txt")
        stdlib = set(sys.stdlib_module_names)
        missing = {}
        for source in [*ROOT.glob("*.py"), *(ROOT / "tools").glob("*.py")]:
            if source.name == "semgrep_test_eval.py":
                continue  # deliberately unrunnable scanner sample
            for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    names = [node.module]
                else:
                    continue
                for name in names:
                    top = name.split(".")[0]
                    if top in stdlib or top in PROJECT_MODULES or top == "__future__":
                        continue
                    if DISTRIBUTIONS.get(top, top).lower().replace("_", "-") not in declared:
                        missing.setdefault(top, source.name)
        self.assertEqual(missing, {}, "Imported but not in requirements.txt")

    def test_lock_file_pins_every_declared_package(self):
        lock = requirement_names(ROOT / "requirements.lock")
        self.assertEqual(requirement_names(ROOT / "requirements.txt") - lock, set())
        for line in (ROOT / "requirements.lock").read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.startswith("#"):
                self.assertRegex(line, r"^[A-Za-z0-9_.\-]+==\S+$")

    def test_start_ui_checks_the_packages_it_needs(self):
        script = (ROOT / "start_ui.cmd").read_text(encoding="utf-8")
        imports = re.search(r'set "IMPORTS=import ([^"]+)"', script).group(1)
        self.assertTrue({"starlette", "uvicorn", "sse_starlette", "yaml", "langchain", "mcp"} <= {name.strip() for name in imports.split(",")})
        self.assertIn("-c requirements.lock", script)


class GlobMatcherTests(unittest.TestCase):
    PATHS = ["a.py", "src/a.py", "src/x/b.py", "lib/a.c", "web/index.php", "a/b/c/d.js", "Dockerfile", "x/src/a.py"]
    PATTERNS = ["*.py", "src/*.py", "src/**/*.py", "**/*.py", "src/**", "lib/?.c", "web/[ai]ndex.php",
                "[!a]*.py", "**", "x/**/a.py", "Dock*", "a/**/d.js", "**/c/*.js"]

    def test_examples(self):
        match = scanner_repo._matches
        self.assertTrue(match("src/x/b.py", "*.py"))           # no "/" -> any depth
        self.assertTrue(match("src/x/b.py", "src/**/*.py"))
        self.assertTrue(match("src/a.py", "src/**/*.py"))      # ** may be zero folders
        self.assertFalse(match("src/x/b.py", "src/*.py"))      # * stays within one folder
        self.assertFalse(match("lib/ab.c", "lib/?.c"))

    @unittest.skipUnless(hasattr(PurePosixPath, "full_match"), "reference behaviour needs Python 3.13+")
    def test_same_as_python_313_full_match(self):
        for pattern in self.PATTERNS:
            for path in self.PATHS:
                pure = PurePosixPath(path)
                expected = pure.full_match(pattern) if "/" in pattern else (pure.full_match(pattern) or pure.match(pattern))
                self.assertEqual(scanner_repo._matches(path, pattern), expected, (pattern, path))


class CopiedFolderTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name).resolve()
        self.engines = self.root / ".rea-engines"
        self.config = self.root / "rea_engines.txt"
        self.patches = [patch.object(rea_engines, "ENGINES_DIR", self.engines), patch.object(rea_engines, "CONFIG_PATH", self.config),
                        patch.object(rea_engines, "_detect_rizin", lambda: None)]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in self.patches:
            item.stop()
        self.directory.cleanup()

    def make_ghidra(self):
        folder = self.engines / "ghidra_12.1.4_PUBLIC" / "Ghidra"
        folder.mkdir(parents=True)
        (folder / "application.properties").write_text("application.version=12.1.4\n", encoding="utf-8")
        return folder.parent

    def make_jdk(self):
        jdk = self.engines / "jdk-21.0.13+9"
        (jdk / "bin").mkdir(parents=True)
        (jdk / "bin" / "javac.exe").write_bytes(b"")
        (jdk / "release").write_text('JAVA_VERSION="21.0.13"\n', encoding="utf-8")
        return jdk

    def test_stale_paths_from_another_pc_give_way_to_local_engines(self):
        local = self.make_ghidra()
        self.config.write_text("GHIDRA_INSTALL_DIR=C:\\Users\\someone-else\\project\\.rea-engines\\ghidra_12.1.4_PUBLIC\n", encoding="utf-8")
        self.assertEqual(rea_engines.engine_env()["GHIDRA_INSTALL_DIR"], str(local))

    def test_existing_saved_path_still_wins(self):
        self.make_ghidra()
        other = self.root / "elsewhere"
        other.mkdir()
        rea_engines.save_settings({"GHIDRA_INSTALL_DIR": str(other)})
        self.assertEqual(rea_engines.engine_env()["GHIDRA_INSTALL_DIR"], str(other))

    def test_portable_jdk_is_used_only_without_a_usable_java_home(self):
        jdk = self.make_jdk()
        with patch.dict("os.environ", {"JAVA_HOME": ""}):
            self.assertEqual(rea_engines.engine_env()["JAVA_HOME"], str(jdk))
            self.assertTrue(rea_engines.jdk_status()["ok"])
        system = self.root / "system-jdk"
        system.mkdir()
        (system / "release").write_text('JAVA_VERSION="21.0.2"\n', encoding="utf-8")
        with patch.dict("os.environ", {"JAVA_HOME": str(system)}):
            self.assertNotIn("JAVA_HOME", rea_engines.engine_env())  # REA inherits the system JDK
        old = self.root / "jdk-17"
        old.mkdir()
        (old / "release").write_text('JAVA_VERSION="17.0.9"\n', encoding="utf-8")
        with patch.dict("os.environ", {"JAVA_HOME": str(old)}):
            self.assertEqual(rea_engines.engine_env()["JAVA_HOME"], str(jdk))  # too old: use the portable one


class LinuxInstallerTests(unittest.TestCase):
    """setup_linux.sh and start_ui.sh stay in step with the Windows installers."""

    def setUp(self):
        self.setup = (ROOT / "setup_linux.sh").read_text(encoding="utf-8")
        self.start = (ROOT / "start_ui.sh").read_text(encoding="utf-8")

    def pin(self, name):
        return re.search(rf"^{name}=(\S+)$", self.setup, re.MULTILINE).group(1)

    def test_scripts_are_strict_bash_with_lf_endings(self):
        for name in ("setup_linux.sh", "start_ui.sh"):
            raw = (ROOT / name).read_bytes()
            self.assertTrue(raw.startswith(b"#!/usr/bin/env bash\n"), name)
            self.assertIn(b"set -euo pipefail", raw, name)
            self.assertNotIn(b"\r", raw, name)
        self.assertIn("*.sh text eol=lf", (ROOT / ".gitattributes").read_text(encoding="utf-8"))

    def test_versions_match_the_windows_installers(self):
        windows_rea = (ROOT / "setup_rea.ps1").read_text(encoding="utf-8")
        windows_engines = (ROOT / "setup_rea_engines.ps1").read_text(encoding="utf-8")
        self.assertIn(f"$NodeVersion = '{self.pin('NODE_VERSION')}'", windows_rea)
        self.assertIn(f"$ReaVersion = '{self.pin('REA_VERSION')}'", windows_rea)
        self.assertIn(f"$GhidraSeries = '{self.pin('GHIDRA_SERIES')}'", windows_engines)
        self.assertIn(f"jadx-headless-mcp {self.pin('JADX_VERSION')}", (ROOT / "rea_engines.py").read_text(encoding="utf-8"))
        for arch in ("X64", "ARM64"):
            self.assertRegex(self.pin(f"NODE_SHA256_{arch}"), r"^[0-9a-f]{64}$")

    def test_installs_node_where_the_backend_looks(self):
        self.assertIn("node=$runtime/node_modules/node/bin/node", self.setup)
        self.assertIn('"node_modules" / "node" / "bin" / "node"', (ROOT / "rea_backend.py").read_text(encoding="utf-8"))

    def test_checks_the_same_imports_as_start_ui_cmd(self):
        windows = re.search(r'set "IMPORTS=(import [^"]+)"', (ROOT / "start_ui.cmd").read_text(encoding="utf-8")).group(1)
        self.assertIn(f'imports="${{START_UI_IMPORTS:-{windows}}}"', self.setup)

    def test_launcher_honours_no_browser(self):
        self.assertIn("NO_BROWSER", self.start)
        self.assertIn("web_app.py", self.start)

    def release_info(self, kind, payload):
        """Run the script's own metadata parser on a sample, offline."""
        code = re.search(r"<<'PY'\n(.*?)\nPY\n", self.setup, re.DOTALL).group(1)
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "sample"
            source.write_text(payload, encoding="utf-8")
            return subprocess.run([sys.executable, "-IB", "-", kind, str(source), "12.1", "0.7.1"],
                                  input=code, capture_output=True, text=True)

    def test_metadata_parser_picks_the_newest_stable_ghidra_with_its_digest(self):
        digest = "a" * 64
        releases = [
            {"tag_name": "Ghidra_12.1.4_build", "prerelease": False, "draft": False, "body": "", "assets": [
                {"name": "ghidra_12.1.4_PUBLIC_20260921.zip", "digest": "sha256:" + digest,
                 "browser_download_url": "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.4_build/ghidra_12.1.4_PUBLIC_20260921.zip"}]},
            {"tag_name": "Ghidra_12.1.9_build", "prerelease": True, "draft": False, "body": "", "assets": []},
            {"tag_name": "Ghidra_12.0_build", "prerelease": False, "draft": False, "body": "", "assets": []},
        ]
        result = self.release_info("ghidra", json.dumps(releases))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(), [digest, releases[0]["assets"][0]["browser_download_url"]])

    def test_metadata_parser_refuses_downloads_without_a_checksum(self):
        jdk = [{"binary": {"package": {"name": "OpenJDK21U-jdk_x64_linux_hotspot.tar.gz", "checksum": "",
                                       "link": "https://github.com/adoptium/x/OpenJDK21U-jdk_x64_linux_hotspot.tar.gz"}}}]
        result = self.release_info("jdk", json.dumps(jdk))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_metadata_parser_reads_reas_jadx_pin(self):
        digest = "b" * 64
        url = "https://github.com/example/jadx-headless-mcp/releases/download/v0.7.1/jadx-headless-mcp-0.7.1-all.jar"
        result = self.release_info("jadx", f'export const JADX = {{ version: "0.7.1", sha256: "{digest}", url: "{url}" }};')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(), [digest, url])

    def test_bash_accepts_both_scripts(self):
        bash = shutil.which("bash")
        if not bash or subprocess.run([bash, "-c", "true"], capture_output=True).returncode != 0:
            self.skipTest("bash is not available")
        for name in ("setup_linux.sh", "start_ui.sh"):
            result = subprocess.run([bash, "-n", str(ROOT / name)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, f"{name}: {result.stderr}")


if __name__ == "__main__":
    unittest.main()
