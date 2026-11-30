"""Repository scanning: file discovery, prompt-driven scoping, and multi-file scanner runs.

Imports neither LangChain nor MCP and never prompts or prints, like scanner_core.
Every path is resolved and must stay inside the repository root.
"""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from detection import detect_language  # labels only; repository scans are not limited to these
from finding_context import read_source_lines, source_context
from scanner_core import (
    SCANNERS,
    SEVERITY_RANK,
    Finding,
    InputRejected,
    Log,
    ScanReport,
    SemgrepPreset,
    ToolFailure,
    _complexity_severity,
    _declared_rule_id,
    _line,
    _log,
    _severity,
    custom_rule_ids,
    executable,
    validate_custom_rule_yaml,
)
from scanner_process import run_scanner

MAX_REPO_FILES = 10000         # files one scanner call may cover
MAX_FILE_BYTES = 1024 * 1024   # larger files (bundles, generated code) are skipped
MAX_CANDIDATES = 100000        # stop discovery on huge trees such as a whole drive
BINARY_SNIFF_BYTES = 8192
MAX_REPO_FINDINGS = 40
MAX_ARGV_CHARS = 24000         # stay well under the Windows 32,767-character command limit
REPO_TIMEOUTS = {"run_semgrep": 600, "run_ruff": 300, "run_lizard": 300, "run_cppcheck": 300}
MAX_LIST_RESULTS = 200
MAX_SEARCH_BYTES = 64 * 1024 * 1024
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", ".venv", "venv", "env",
    "__pycache__", ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "dist", "build",
    "out", "target", "vendor", "third_party", "site-packages", ".next", ".nuxt", "coverage",
    ".idea", ".vscode", "Pods", ".gradle", "bin", "obj",
}
GLOB_CHARS = set("*?[")
RUFF_EXTENSIONS = {".py", ".pyi"}
CPPCHECK_EXTENSIONS = {".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hh", ".hpp", ".hxx", ".h++", ".ipp", ".tpp", ".inl"}
_LIZARD_FALLBACK = {
    "c", "cc", "cpp", "cxx", "h", "hh", "hpp", "m", "mm", "java", "cs", "js", "jsx", "mjs", "cjs", "ts", "tsx",
    "py", "rb", "go", "swift", "kt", "kts", "php", "scala", "lua", "rs", "erl", "hrl", "dart", "vue", "sol",
    "sql", "zig", "gd", "f", "f90", "f95", "for", "pl", "pm", "r", "R", "fs", "fsx", "ml",
}
_lizard_extensions: set[str] | None = None
# Extensions whose type is known from the name, so discovery need not open the file.
# (On Windows every open can also trigger an antivirus scan, which makes sniffing slow.)
BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".icns", ".webp", ".tif", ".tiff", ".psd", ".pdf",
    ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".tar", ".zst", ".jar", ".war", ".ear", ".class",
    ".exe", ".dll", ".so", ".dylib", ".o", ".obj", ".a", ".lib", ".pyc", ".pyo", ".pyd", ".whl", ".egg",
    ".bin", ".dat", ".db", ".sqlite", ".sqlite3", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4",
    ".wav", ".ogg", ".flac", ".avi", ".mov", ".mkv", ".webm", ".iso", ".dmg", ".msi", ".apk", ".ipa",
    ".node", ".wasm", ".pdb", ".ilk", ".idb", ".pack", ".idx", ".keystore", ".jks", ".p12", ".pfx", ".der",
    ".npy", ".npz", ".pkl", ".pickle", ".pt", ".pth", ".onnx", ".h5", ".parquet", ".avro", ".xlsx", ".xls",
    ".docx", ".doc", ".pptx", ".ppt", ".odt", ".sketch", ".fig", ".blend", ".fbx", ".glb", ".unitypackage",
}
TEXT_EXTENSIONS = {
    ".py", ".pyi", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".go", ".java", ".c", ".cc", ".cpp", ".cxx",
    ".h", ".hh", ".hpp", ".hxx", ".cs", ".rb", ".php", ".kt", ".kts", ".swift", ".scala", ".rs", ".dart",
    ".lua", ".pl", ".pm", ".r", ".ex", ".exs", ".erl", ".hrl", ".clj", ".cljs", ".groovy", ".sol", ".vue",
    ".svelte", ".m", ".mm", ".ml", ".mli", ".fs", ".fsx", ".vb", ".sql", ".sh", ".bash", ".zsh", ".fish",
    ".ps1", ".psm1", ".bat", ".cmd", ".yaml", ".yml", ".json", ".jsonc", ".json5", ".toml", ".ini", ".cfg",
    ".conf", ".env", ".properties", ".xml", ".html", ".htm", ".xhtml", ".css", ".scss", ".sass", ".less",
    ".md", ".rst", ".txt", ".tf", ".tfvars", ".hcl", ".gradle", ".cmake", ".mk", ".proto", ".graphql",
    ".gql", ".jsonnet", ".libsonnet", ".tpl", ".j2", ".jinja", ".twig", ".erb", ".haml", ".ejs", ".hbs",
    ".mustache", ".cls", ".trigger", ".nix", ".dockerfile", ".csv", ".tsv", ".lock", ".gitignore",
}


def lizard_extensions() -> set[str]:
    """Extensions the installed Lizard can parse (without the dot)."""
    global _lizard_extensions
    if _lizard_extensions is None:
        try:
            from lizard_languages import languages
            found = {ext for language in languages() for ext in (getattr(language, "ext", None) or [])}
        except Exception:
            found = set()
        _lizard_extensions = found or set(_LIZARD_FALLBACK)
    return _lizard_extensions


def file_kind(rel: str) -> str:
    """A readable type label: the agent's language name, else the extension, else the file name."""
    language = detect_language(rel)
    if language:
        return language
    name = PurePosixPath(rel).name
    suffix = PurePosixPath(rel).suffix.lower()
    return suffix[1:] if suffix else name


def supports(name: str, item: "RepoFile") -> bool:
    """Which scanner can read which file. Semgrep takes every text file (generic and secret rules)."""
    suffix = PurePosixPath(item.rel).suffix
    if name == "run_semgrep":
        return True
    if name == "run_ruff":
        return suffix.lower() in RUFF_EXTENSIONS
    if name == "run_cppcheck":
        return suffix.lower() in CPPCHECK_EXTENSIONS
    extensions = lizard_extensions()
    return bool(suffix) and (suffix[1:] in extensions or suffix[1:].lower() in extensions)


@dataclass(frozen=True)
class RepoFile:
    rel: str          # posix path relative to the root
    path: Path        # resolved absolute path
    language: str     # type label, see file_kind()
    size: int


@dataclass(frozen=True)
class RepoInventory:
    root: Path
    files: list[RepoFile]
    source: str           # "git" or "walk"
    skipped_large: int
    truncated: bool
    skipped_binary: int = 0
    skipped_unreadable: int = 0

    def summary(self) -> dict[str, Any]:
        return {
            "files": len(self.files),
            "languages": dict(Counter(item.language for item in self.files).most_common(25)),
            "scanner_files": {name: sum(1 for item in self.files if supports(name, item)) for name in SCANNERS},
            "source": self.source,
            "skipped_large": self.skipped_large,
            "skipped_binary": self.skipped_binary,
            "skipped_unreadable": self.skipped_unreadable,
            "truncated": self.truncated,
        }


# --------------------------------------------------------------------------- discovery

def _git_candidates(root: Path) -> list[str] | None:
    """Tracked plus untracked-but-not-ignored files, so .gitignore is respected."""
    try:
        completed = run_scanner(
            [executable("git"), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            timeout=30, cwd=root,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0:
        return None  # not a repository, git missing, or an ownership warning
    return [item for item in completed.stdout.split("\0") if item]


def _walk_candidates(root: Path):
    for directory, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        base = Path(directory)
        for name in sorted(filenames):
            yield (base / name).relative_to(root).as_posix()


def collect_files(root: Path) -> RepoInventory:
    root = Path(root).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise InputRejected("repository target must be a folder")
    candidates = _git_candidates(root)
    source = "git"
    if candidates is None:
        candidates, source = _walk_candidates(root), "walk"
    files: list[RepoFile] = []
    seen: set[str] = set()
    skipped_large = 0
    skipped_binary = 0
    skipped_unreadable = 0
    truncated = False
    folders: dict[str, Path | None] = {}

    def folder(parent: str) -> Path | None:
        """Resolve each folder once; None when it leads outside the root (symlink or junction)."""
        if parent not in folders:
            try:
                resolved = (root / parent).resolve(strict=True) if parent else root
                folders[parent] = resolved if resolved.is_relative_to(root) and resolved.is_dir() else None
            except (OSError, RuntimeError):
                folders[parent] = None
        return folders[parent]

    for count, rel in enumerate(candidates):
        if count >= MAX_CANDIDATES:
            truncated = True
            break
        rel = rel.replace("\\", "/")
        pure = PurePosixPath(rel)
        if rel in seen or any(part in SKIP_DIRS for part in pure.parts[:-1]):
            continue
        suffix = pure.suffix.lower()
        try:
            base = folder(str(pure.parent) if str(pure.parent) != "." else "")
            if base is None:
                continue
            path = base / pure.name
            info = os.lstat(path)
            if stat.S_ISLNK(info.st_mode):
                path = path.resolve(strict=True)
                if not path.is_relative_to(root):
                    continue  # symlink pointing outside the repository
                info = os.stat(path)
            if not stat.S_ISREG(info.st_mode):
                continue
            size = info.st_size
            if suffix in BINARY_EXTENSIONS:
                skipped_binary += 1
                continue
            if size > MAX_FILE_BYTES:
                skipped_large += 1
                continue
            if suffix not in TEXT_EXTENSIONS:
                with path.open("rb") as handle:
                    if b"\0" in handle.read(BINARY_SNIFF_BYTES):
                        skipped_binary += 1
                        continue
        except PermissionError:
            skipped_unreadable += 1  # for example locked or quarantined by antivirus
            continue
        except (OSError, RuntimeError):
            continue
        seen.add(rel)
        files.append(RepoFile(rel, path, file_kind(rel), size))
    files.sort(key=lambda item: item.rel)
    return RepoInventory(root, files, source, skipped_large, truncated, skipped_binary, skipped_unreadable)


def _normalize_entry(entry: str) -> str:
    value = str(entry).strip().replace("\\", "/")
    while value.startswith("./"):
        value = value[2:]
    if not value:
        raise InputRejected("empty path in paths")
    if value.startswith("/") or re.match(r"^[A-Za-z]:", value):
        raise InputRejected("paths must be relative to the repository root")
    if ".." in PurePosixPath(value).parts:
        raise InputRejected("paths must stay inside the repository")
    return value.rstrip("/")


_GLOB_CACHE: dict[str, re.Pattern] = {}


def _glob_regex(pattern: str) -> re.Pattern:
    """Compile a gitignore-style glob: ** spans folders; *, ? and [..] stay within one name.

    Equivalent to PurePath.full_match, which only exists on Python 3.13+.
    """
    if pattern not in _GLOB_CACHE:
        out, i = [], 0
        while i < len(pattern):
            char = pattern[i]
            if pattern.startswith("**/", i):
                out.append("(?:[^/]+/)*")
                i += 3
            elif pattern.startswith("**", i):
                out.append(".*")
                i += 2
            elif char == "*":
                out.append("[^/]*")
                i += 1
            elif char == "?":
                out.append("[^/]")
                i += 1
            elif char == "[":
                end = pattern.find("]", i + 1)
                if end == -1:
                    out.append(re.escape(char))
                    i += 1
                else:
                    body = pattern[i + 1:end]
                    if body.startswith("!"):
                        body = "^" + body[1:]
                    out.append("[" + body.replace("\\", "\\\\") + "]")
                    i = end + 1
            else:
                out.append(re.escape(char))
                i += 1
        _GLOB_CACHE[pattern] = re.compile("".join(out) + r"\Z")
    return _GLOB_CACHE[pattern]


def _matches(rel: str, entry: str) -> bool:
    if GLOB_CHARS & set(entry):
        if _glob_regex(entry).match(rel):
            return True
        # A pattern without "/" (such as *.py) matches a file name at any depth.
        return "/" not in entry and bool(_glob_regex(entry).match(PurePosixPath(rel).name))
    return rel == entry or rel.startswith(entry + "/")


def select_files(files: list[RepoFile], paths: list[str] | None) -> tuple[list[RepoFile], list[str]]:
    """Return files matching the requested files, folders, or globs, plus entries that matched nothing."""
    if not paths:
        return list(files), []
    if not isinstance(paths, list) or len(paths) > 200:
        raise InputRejected("paths must be a list of at most 200 entries")
    entries = [_normalize_entry(entry) for entry in paths]
    chosen: dict[str, RepoFile] = {}
    unmatched = []
    for entry in entries:
        hits = [item for item in files if _matches(item.rel, entry)]
        if not hits:
            unmatched.append(entry)
        for item in hits:
            chosen.setdefault(item.rel, item)
    return sorted(chosen.values(), key=lambda item: item.rel), unmatched


# --------------------------------------------------------------------------- listing

def list_files(root: Path, *, pattern: str = "", contains: str = "", limit: int = 100) -> dict[str, Any]:
    """List supported source files, optionally filtered by a glob and/or text content."""
    if not 1 <= int(limit) <= MAX_LIST_RESULTS:
        raise InputRejected(f"limit must be between 1 and {MAX_LIST_RESULTS}")
    if len(contains) > 200:
        raise InputRejected("contains must be at most 200 characters")
    inventory = collect_files(root)
    files, _ = select_files(inventory.files, [pattern] if pattern.strip() else None)
    needle = contains.lower()
    results, matched, read_bytes, search_truncated = [], 0, 0, False
    for item in files:
        entry: dict[str, Any] = {"path": item.rel, "language": item.language, "size": item.size}
        if needle:
            if read_bytes > MAX_SEARCH_BYTES:
                search_truncated = True
                break
            try:
                text = item.path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            read_bytes += item.size
            hit = next((number for number, line in enumerate(text.splitlines(), 1) if needle in line.lower()), None)
            if hit is None:
                continue
            entry["first_match_line"] = hit
        matched += 1
        if len(results) < limit:
            results.append(entry)
    return {
        "root": str(inventory.root),
        "total_matches": matched,
        "returned": len(results),
        "files": results,
        "repository": inventory.summary(),
        "search_truncated": search_truncated,
    }


# --------------------------------------------------------------------------- scanning

def _command(name: str, *, rules: str | None, list_file: Path | None = None) -> list[str]:
    if name == "run_semgrep":
        # Explicit targets: every file in scope is scanned, including ones Semgrep would skip by default.
        return [executable("semgrep"), "--json", "--config", rules, "--"]
    if name == "run_ruff":
        return [executable("ruff"), "check", "--output-format", "json", "--select", "S", "--no-cache"]
    if name == "run_lizard":
        return [executable("lizard"), "--xml", "--input_file", str(list_file)]
    return [executable("cppcheck"), "-q", "--enable=all", "--inconclusive", "--suppress=missingIncludeSystem",
            "--suppress=checkersReport", "--xml", f"--file-list={list_file}"]


def _batches(base: list[str], rels: list[str]):
    batch, length = [], sum(len(part) + 3 for part in base)
    for rel in rels:
        size = len(rel) + 3
        if batch and length + size > MAX_ARGV_CHARS:
            yield batch
            batch, length = [], sum(len(part) + 3 for part in base)
        batch.append(rel)
        length += size
    if batch:
        yield batch


class _Resolver:
    """Map scanner-reported paths back to files in this scan; never outside the root."""

    def __init__(self, root: Path, chosen: list[RepoFile]):
        self.root = root
        self.by_rel = {item.rel: item for item in chosen}
        self.by_path = {os.path.normcase(str(item.path)): item for item in chosen}
        self.sources: dict[str, list[str] | None] = {}

    def file(self, reported: str | None) -> RepoFile | None:
        if not reported:
            return None
        text = str(reported).replace("\\", "/")
        if text in self.by_rel:
            return self.by_rel[text]
        path = Path(reported)
        try:
            path = (path if path.is_absolute() else self.root / path).resolve()
        except (OSError, RuntimeError):
            return None
        return self.by_path.get(os.path.normcase(str(path)))

    def finding(self, item: RepoFile, line, rule, severity, message) -> Finding:
        if item.rel not in self.sources:
            self.sources[item.rel] = read_source_lines(item.path)
        return Finding(
            _line(line), str(rule or "unknown"), severity,
            " ".join(str(message or "No message provided.").split()),
            source_context(item.path, line, self.sources[item.rel]), item.rel,
        )


def _parse_batch(name, completed, resolver: _Resolver, severity_map, declared, log, state) -> list[tuple]:
    """Return (sort_key, Finding) pairs for one scanner batch."""
    out = []
    if name in ("run_semgrep", "run_ruff"):
        try:
            payload = json.loads(completed.stdout)
        except ValueError as exc:
            raise ToolFailure("invalid or empty JSON output") from exc
        if completed.returncode not in ({0, 1} if name == "run_ruff" else {0}):
            raise ToolFailure(f"scanner exited with code {completed.returncode}")
        if name == "run_semgrep":
            if not isinstance(payload, dict) or not isinstance(payload.get("results", []), list):
                raise ToolFailure("invalid JSON structure")
            for error in payload.get("errors") or []:
                state["errors"] += 1
                for location in (error.get("spans") or []) if isinstance(error, dict) else []:
                    if isinstance(location, dict) and location.get("file"):
                        state["error_files"].add(str(location["file"]))
            for raw in payload.get("results", []):
                if not isinstance(raw, dict):
                    continue
                item = resolver.file(raw.get("path"))
                if item is None:
                    state["outside"] += 1
                    continue
                extra = raw.get("extra") if isinstance(raw.get("extra"), dict) else {}
                start = raw.get("start") if isinstance(raw.get("start"), dict) else {}
                severity = _severity(severity_map, extra.get("severity") or "INFO", log)
                rule = _declared_rule_id(str(raw.get("check_id") or "unknown"), declared)
                finding = resolver.finding(item, start.get("line", "?"), rule, severity, extra.get("message"))
                out.append(((SEVERITY_RANK[severity], item.rel, finding.line or 0), finding))
        else:
            if not isinstance(payload, list):
                raise ToolFailure("invalid JSON structure")
            for raw in payload:
                if not isinstance(raw, dict):
                    continue
                item = resolver.file(raw.get("filename"))
                if item is None:
                    state["outside"] += 1
                    continue
                location = raw.get("location") if isinstance(raw.get("location"), dict) else {}
                severity = _severity(severity_map, "SECURITY", log)
                finding = resolver.finding(item, location.get("row", "?"), raw.get("code"), severity, raw.get("message"))
                out.append(((SEVERITY_RANK[severity], item.rel, finding.line or 0), finding))
        return out

    if completed.returncode != 0:
        raise ToolFailure(f"scanner exited with code {completed.returncode}")
    if name == "run_lizard":
        xml_text = completed.stdout
    else:
        xml_text = completed.stderr if "<results" in completed.stderr else completed.stdout
        if "<results" not in xml_text:
            raise ToolFailure("scanner returned no valid XML output")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ToolFailure("invalid XML output") from exc

    if name == "run_lizard":
        for node in root.findall(".//measure[@type='Function']/item") or root.findall(".//item"):
            raw_name = node.attrib.get("name", "<unknown>")
            function, _, location = raw_name.rpartition(" at ")
            function = function or raw_name
            reported, _, line = location.rpartition(":")
            item = resolver.file(reported)
            if item is None:
                state["outside"] += 1
                continue
            values = [v.text.strip() if v.text else "?" for v in node.findall("value")]
            length = values[1] if len(values) > 1 else "?"
            metric = values[2] if len(values) > 2 else "?"
            try:
                complexity = int(float(metric))
            except (ValueError, OverflowError):
                raise ToolFailure("invalid function complexity in XML output") from None
            severity = _severity(severity_map, _complexity_severity(complexity), log)
            message = f"Function {function}; length {length} lines; cyclomatic complexity {metric}"
            out.append(((-complexity, item.rel, _line(line) or 0), resolver.finding(item, line, function, severity, message)))
        return out

    for node in root.findall(".//errors/error"):
        rule = node.attrib.get("id", "unknown")
        if rule in {"checkersReport", "missingIncludeSystem", "unmatchedSuppression"}:
            continue
        locations = node.findall("location")
        item, line = None, "?"
        for location in locations:
            item = resolver.file(location.attrib.get("file"))
            if item is not None:
                line = location.attrib.get("line", "?")
                break
        if item is None:
            state["outside"] += 1
            continue
        severity = _severity(severity_map, node.attrib.get("severity", "warning"), log)
        finding = resolver.finding(item, line, rule, severity, node.attrib.get("msg") or node.attrib.get("verbose"))
        out.append(((SEVERITY_RANK[severity], item.rel, finding.line or 0), finding))
    return out


def scan_repository(
    name: str,
    root: Path | str,
    *,
    paths: list[str] | None = None,
    timeout: float | None = None,
    preset: str = "auto",
    custom_rule_yaml: str = "",
    semgrep_config: Path | str | None = None,
    log: Log | None = None,
) -> ScanReport:
    """Run one scanner over the repository, or over the files/folders/globs in paths."""
    if name not in SCANNERS:
        raise InputRejected("unknown scanner")
    definition = SCANNERS[name]
    limit = REPO_TIMEOUTS[name]
    timeout = limit if timeout is None else timeout
    if not 0 < timeout <= limit:
        raise InputRejected(f"timeout must be positive and no greater than {limit}s")

    inventory = collect_files(Path(root))
    selected, unmatched = select_files(inventory.files, paths)
    chosen = [item for item in selected if supports(name, item)]
    if not chosen:
        scope = "the requested paths" if paths else "this repository"
        raise InputRejected(f"no files that {name} supports were found in {scope}")
    if len(chosen) > MAX_REPO_FILES:
        raise InputRejected(
            f"{len(chosen)} files are in scope; the limit is {MAX_REPO_FILES}. Narrow the scan with paths "
            "(folders or globs such as 'src/**/*.py'); list_repo_files shows what is available"
        )

    declared: set[str] | None = None
    with tempfile.TemporaryDirectory(prefix="scanner-rules-") as directory:
        rules = None
        if name == "run_semgrep":
            try:
                preset = SemgrepPreset(preset).value
            except ValueError:
                raise InputRejected("unknown Semgrep preset") from None
            if custom_rule_yaml.strip():
                problem = validate_custom_rule_yaml(custom_rule_yaml)
                if problem:
                    raise InputRejected(problem)
                declared = custom_rule_ids(custom_rule_yaml)
                rule_path = Path(directory) / "custom-rules.yaml"
                rule_path.write_text(custom_rule_yaml, encoding="utf-8")
                rules = str(rule_path)
            elif semgrep_config:
                rules = str(Path(semgrep_config).expanduser().resolve())
                if not Path(rules).exists():
                    raise InputRejected("configured Semgrep rules path does not exist")
            else:
                rules = preset

        rels = [item.rel for item in chosen]
        list_file = None
        if name in ("run_lizard", "run_cppcheck"):
            list_file = Path(directory) / "files.txt"
            list_file.write_text("\n".join(rels) + "\n", encoding="utf-8")
        base = _command(name, rules=rules, list_file=list_file)
        resolver = _Resolver(inventory.root, chosen)
        state = {"errors": 0, "error_files": set(), "outside": 0}
        pairs: list[tuple] = []
        deadline = time.monotonic() + timeout
        batches = [[]] if list_file is not None else list(_batches(base, rels))
        for batch in batches:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(base, timeout)
            completed = run_scanner(base + batch, timeout=remaining, cwd=inventory.root)
            _log(log, "raw", completed.stdout)
            if completed.stderr:
                _log(log, "raw", "STDERR\n" + completed.stderr)
            pairs.extend(_parse_batch(name, completed, resolver, definition.severity_map, declared, log, state))

    pairs.sort(key=lambda pair: pair[0])
    findings = [finding for _, finding in pairs]
    notes = []
    if findings:
        severities = Counter(finding.severity for finding in findings)
        notes.append("By severity: " + ", ".join(f"{level} {severities[level]}" for level in ("HIGH", "MEDIUM", "LOW") if severities[level]))
        top = Counter(finding.file for finding in findings).most_common(5)
        notes.append("Most findings: " + ", ".join(f"{file} ({count})" for file, count in top))
    if state["errors"]:
        notes.append(f"Note: Semgrep reported {state['errors']} analysis error(s) (for example unparsable files); results for those files may be incomplete.")
    if unmatched:
        notes.append("Note: these paths matched no supported files: " + ", ".join(unmatched[:10]))
    if inventory.skipped_large:
        notes.append(f"Note: {inventory.skipped_large} file(s) over {MAX_FILE_BYTES // 1024} KiB were skipped.")
    if inventory.skipped_binary:
        notes.append(f"Note: {inventory.skipped_binary} binary file(s) were skipped.")
    if inventory.skipped_unreadable:
        notes.append(f"Note: {inventory.skipped_unreadable} file(s) could not be read (permission denied, for example locked by antivirus) and were not scanned.")
    if inventory.truncated:
        notes.append(f"Note: file discovery stopped after {MAX_CANDIDATES} entries; use paths to scan specific folders.")
    return ScanReport(name, str(inventory.root), findings[:MAX_REPO_FINDINGS], len(findings), len(chosen), notes)
