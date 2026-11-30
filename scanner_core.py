"""Framework-independent scanner execution, parsing, and finding contracts.

This module imports neither LangChain nor MCP and never prompts or prints.
"""
from __future__ import annotations

import json
import re
import shutil
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

import yaml

from finding_context import read_source_lines, source_context
from scanner_process import run_scanner

SEMGREP_SEVERITY_MAP = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW", "CRITICAL": "HIGH", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "INVENTORY": "LOW", "EXPERIMENT": "LOW"}
RUFF_SEVERITY_MAP = {"SECURITY": "MEDIUM"}
LIZARD_SEVERITY_MAP = {"HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}
CPPCHECK_SEVERITY_MAP = {"ERROR": "HIGH", "WARNING": "MEDIUM", "PORTABILITY": "MEDIUM", "PERFORMANCE": "LOW", "STYLE": "LOW", "INFORMATION": "LOW"}
SEVERITY_RANK = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
Log = Callable[[str, str], None]


class ToolError(Exception):
    retryable = False


class ToolTimeout(ToolError):
    pass


class ToolUnavailable(ToolError):
    pass


class ToolFailure(ToolError):
    pass


class InputRejected(ToolError):
    retryable = True


class SemgrepPreset(str, Enum):
    AUTO = "auto"
    SECURITY_AUDIT = "p/security-audit"
    OWASP_TOP_10 = "p/owasp-top-ten"
    SECRETS = "p/secrets"


@dataclass(frozen=True)
class ScannerDefinition:
    name: str
    title: str
    languages: frozenset[str]
    severity_map: Mapping[str, str]
    timeout: int = 60
    max_findings: int = 15


SCANNERS = {
    "run_semgrep": ScannerDefinition("run_semgrep", "Semgrep findings", frozenset({"python", "javascript", "typescript", "go", "java", "c", "cpp", "csharp", "ruby"}), SEMGREP_SEVERITY_MAP, 120),
    "run_ruff": ScannerDefinition("run_ruff", "Ruff security findings", frozenset({"python"}), RUFF_SEVERITY_MAP),
    "run_lizard": ScannerDefinition("run_lizard", "Lizard findings", frozenset({"python", "javascript", "java", "c", "cpp", "csharp", "go", "ruby"}), LIZARD_SEVERITY_MAP),
    "run_cppcheck": ScannerDefinition("run_cppcheck", "Cppcheck findings", frozenset({"c", "cpp"}), CPPCHECK_SEVERITY_MAP),
}


@dataclass(frozen=True)
class Finding:
    line: int | None
    rule_id: str
    severity: str
    message: str
    source_context: str
    file: str | None = None  # repository scans: path relative to the repository root


@dataclass(frozen=True)
class ScanReport:
    tool: str
    path: str
    findings: list[Finding]
    total_findings: int
    files_scanned: int | None = None  # set only for repository scans
    notes: list[str] = field(default_factory=list)

    def format(self) -> str:
        if self.files_scanned is None:
            lines = [f"{SCANNERS[self.tool].title} for {Path(self.path).name}:"]
        else:
            lines = [f"{SCANNERS[self.tool].title} for repository {Path(self.path).name} ({self.files_scanned} files scanned):"]
        for finding in self.findings:
            prefix = f"file {finding.file} | " if finding.file else ""
            lines.append(f"{prefix}line {finding.line if finding.line is not None else '?'} | rule {finding.rule_id} | severity {finding.severity} | {finding.message}\n{finding.source_context}")
        if not self.findings:
            lines.append("No findings.")
        if self.total_findings > len(self.findings):
            lines.append(f"(showing {len(self.findings)} of {self.total_findings} findings)")
        lines.extend(self.notes)
        return "\n".join(lines)

    def to_wire(self) -> dict[str, Any]:
        return {**asdict(self), "report": self.format()}


def _log(log: Log | None, kind: str, text: str) -> None:
    if log:
        log(kind, text)


def _severity(mapping: Mapping[str, str], native: str, log: Log | None) -> str:
    result = mapping.get(str(native).strip().upper())
    if result in SEVERITY_RANK:
        return result
    _log(log, "severity_fallback", f"unmapped native severity: {native!r}")
    return "MEDIUM"


def _line(value) -> int | None:
    try:
        number = int(value)
        return number if number > 0 else None
    except (ValueError, TypeError, OverflowError):
        return None


def _finding(path: Path, source, line, rule, severity, message, reported_path=None) -> Finding:
    return Finding(_line(line), str(rule or "unknown"), severity, " ".join(str(message or "No message provided.").split()), source_context(path, line, source, reported_path))


def custom_rule_ids(value: str) -> set[str]:
    """Rule ids declared in validated custom Semgrep YAML."""
    parsed = yaml.safe_load(value)
    return {str(rule["id"]) for rule in parsed.get("rules", []) if isinstance(rule, dict) and rule.get("id")}


def _declared_rule_id(check_id: str, declared: set[str] | None) -> str:
    """Semgrep prefixes rule ids with the rule file's folder path; restore the declared id.

    Custom rules live in a random temporary folder, so the prefix would leak a local
    path and change on every run. Only exact ids or '<prefix>.<id>' are rewritten.
    """
    if not declared:
        return check_id
    matches = [rule for rule in declared if check_id == rule or check_id.endswith("." + rule)]
    return max(matches, key=len) if matches else check_id


def parse_semgrep(payload, path: Path, severity_map=SEMGREP_SEVERITY_MAP, max_findings=15, log=None, rule_ids: set[str] | None = None) -> ScanReport:
    if not isinstance(payload, dict) or not isinstance(payload.get("results", []), list):
        raise ToolFailure("invalid JSON structure")
    source = read_source_lines(path)
    findings = []
    for item in payload.get("results", []):
        if not isinstance(item, dict):
            continue
        start = item.get("start") if isinstance(item.get("start"), dict) else {}
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        rule = _declared_rule_id(str(item.get("check_id") or item.get("rule_id") or "unknown"), rule_ids)
        findings.append(_finding(path, source, start.get("line", "?"), rule, _severity(severity_map, extra.get("severity") or "INFO", log), extra.get("message"), item.get("path")))
    findings.sort(key=lambda item: SEVERITY_RANK[item.severity])
    return ScanReport("run_semgrep", str(path), findings[:max_findings], len(findings))


def parse_ruff(payload, path: Path, severity_map=RUFF_SEVERITY_MAP, max_findings=15, log=None) -> ScanReport:
    if not isinstance(payload, list):
        raise ToolFailure("invalid JSON structure")
    source = read_source_lines(path)
    findings = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        location = item.get("location") if isinstance(item.get("location"), dict) else {}
        findings.append(_finding(path, source, location.get("row", "?"), item.get("code"), _severity(severity_map, "SECURITY", log), item.get("message"), item.get("filename")))
    findings.sort(key=lambda item: (SEVERITY_RANK[item.severity], item.line or 0))
    return ScanReport("run_ruff", str(path), findings[:max_findings], len(findings))


def _complexity_severity(complexity: int) -> str:
    return "HIGH" if complexity > 25 else "MEDIUM" if complexity > 15 else "LOW"


def _xml(value):
    try:
        return ET.fromstring(value)
    except ET.ParseError as exc:
        raise ToolFailure("invalid XML output") from exc


def parse_lizard(value, path: Path, severity_map=LIZARD_SEVERITY_MAP, max_findings=15, log=None) -> ScanReport:
    root = _xml(value)
    functions = root.findall(".//measure[@type='Function']/item") or root.findall(".//item")
    source = read_source_lines(path)
    findings = []
    for item in functions:
        raw = item.attrib.get("name", "<unknown>")
        name, _, location = raw.rpartition(" at ")
        name = name or raw
        match = re.search(r":(\d+)$", location)
        line = match.group(1) if match else "?"
        values = [v.text.strip() if v.text else "?" for v in item.findall("value")]
        length = values[1] if len(values) > 1 else "?"
        metric = values[2] if len(values) > 2 else "?"
        try:
            complexity = int(float(metric))
        except (ValueError, OverflowError):
            raise ToolFailure("invalid function complexity in XML output") from None
        finding = _finding(path, source, line, name, _severity(severity_map, _complexity_severity(complexity), log), f"Function {name}; length {length} lines; cyclomatic complexity {metric}", location.rsplit(":", 1)[0] if match else None)
        findings.append((complexity, finding))
    findings.sort(key=lambda item: item[0], reverse=True)
    return ScanReport("run_lizard", str(path), [item[1] for item in findings[:max_findings]], len(findings))


def parse_cppcheck(value, path: Path, severity_map=CPPCHECK_SEVERITY_MAP, max_findings=15, log=None) -> ScanReport:
    root = _xml(value)
    source = read_source_lines(path)
    findings = []
    for item in root.findall(".//errors/error"):
        rule = item.attrib.get("id", "unknown")
        if rule in {"checkersReport", "missingIncludeSystem", "unmatchedSuppression"}:
            continue
        locations = item.findall("location")
        location = None
        for candidate in locations:
            reported = Path(candidate.attrib.get("file", ""))
            if reported.resolve() == path.resolve() or (reported.parent == Path(".") and reported.name == path.name):
                location = candidate
                break
        if location is None and locations:
            location = locations[0]
        line = location.attrib.get("line", "?") if location is not None else "?"
        reported_path = location.attrib.get("file") if location is not None else None
        findings.append(_finding(path, source, line, rule, _severity(severity_map, item.attrib.get("severity", "warning"), log), item.attrib.get("msg") or item.attrib.get("verbose"), reported_path))
    findings.sort(key=lambda item: (SEVERITY_RANK[item.severity], item.line or 0))
    return ScanReport("run_cppcheck", str(path), findings[:max_findings], len(findings))


def validate_custom_rule_yaml(value: str) -> str | None:
    try:
        parsed = yaml.safe_load(value)
    except yaml.YAMLError as exc:
        return f"invalid YAML: {' '.join(str(exc).split())[:100]}"
    if not isinstance(parsed, dict):
        return "custom config must be a YAML mapping"
    if not isinstance(parsed.get("rules"), list):
        return "custom config must contain a 'rules' list"
    return None


def executable(name: str) -> str:
    for candidate in (Path(sys.executable).parent / (name + ".exe"), Path(sys.executable).parent / name):
        if candidate.is_file():
            return str(candidate)
    return shutil.which(name) or name


def scan(name: str, path: Path | str, *, timeout: float | None = None, preset: str = "auto", custom_rule_yaml: str = "", semgrep_config: Path | str | None = None, log: Log | None = None) -> ScanReport:
    """Run one scanner and return structured findings; no transport/framework state."""
    if name not in SCANNERS:
        raise InputRejected("unknown scanner")
    path = Path(path).expanduser().resolve()
    from detection import detect_language
    definition = SCANNERS[name]
    if not path.is_file() or detect_language(str(path)) not in definition.languages:
        raise InputRejected("scanner does not support the selected source file")
    timeout = definition.timeout if timeout is None else timeout
    if not 0 < timeout <= definition.timeout:
        raise InputRejected(f"timeout must be positive and no greater than {definition.timeout}s")
    declared_ids: set[str] | None = None
    with tempfile.TemporaryDirectory(prefix="scanner-rules-") as directory:
        if name == "run_semgrep":
            try:
                preset = SemgrepPreset(preset).value
            except ValueError:
                raise InputRejected("unknown Semgrep preset") from None
            if custom_rule_yaml.strip():
                problem = validate_custom_rule_yaml(custom_rule_yaml)
                if problem:
                    raise InputRejected(problem)
                declared_ids = custom_rule_ids(custom_rule_yaml)
                rule_path = Path(directory) / "custom-rules.yaml"
                rule_path.write_text(custom_rule_yaml, encoding="utf-8")
                rules = str(rule_path)
            elif semgrep_config:
                rules = str(Path(semgrep_config).expanduser().resolve())
                if not Path(rules).is_file() and not Path(rules).is_dir():
                    raise InputRejected("configured Semgrep rules path does not exist")
            else:
                rules = preset
            command = [executable("semgrep"), "--json", "--config", rules, "--", str(path)]
        elif name == "run_ruff":
            command = [executable("ruff"), "check", "--output-format", "json", "--select", "S", "--no-cache", str(path)]
        elif name == "run_lizard":
            command = [executable("lizard"), "--xml", str(path)]
        else:
            command = [executable("cppcheck"), "-q", "--enable=all", "--inconclusive", "--suppress=missingIncludeSystem", "--suppress=checkersReport", "--xml", str(path)]
        completed = run_scanner(command, timeout=timeout)
    _log(log, "raw", completed.stdout)
    if completed.stderr:
        _log(log, "raw", "STDERR\n" + completed.stderr)
    if name in {"run_semgrep", "run_ruff"}:
        try:
            payload = json.loads(completed.stdout)
        except ValueError as exc:
            raise ToolFailure("invalid or empty JSON output") from exc
        if completed.returncode not in ({0, 1} if name == "run_ruff" else {0}):
            raise ToolFailure(f"scanner exited with code {completed.returncode}")
        if name == "run_semgrep" and isinstance(payload, dict) and payload.get("errors"):
            raise ToolFailure("scanner reported an analysis error")
        if name == "run_semgrep":
            return parse_semgrep(payload, path, severity_map=definition.severity_map, max_findings=definition.max_findings, log=log, rule_ids=declared_ids)
        return parse_ruff(payload, path, severity_map=definition.severity_map, max_findings=definition.max_findings, log=log)
    if name == "run_lizard":
        if completed.returncode != 0:
            raise ToolFailure(f"scanner exited with code {completed.returncode}")
        return parse_lizard(completed.stdout, path, severity_map=definition.severity_map, max_findings=definition.max_findings, log=log)
    if completed.returncode != 0:
        raise ToolFailure(f"scanner exited with code {completed.returncode}")
    xml = completed.stderr if "<results" in completed.stderr else completed.stdout
    if "<results" not in xml:
        raise ToolFailure("scanner returned no valid XML output")
    return parse_cppcheck(xml, path, severity_map=definition.severity_map, max_findings=definition.max_findings, log=log)


# Private formatter compatibility: existing consumers can still render fixtures.
def _format_semgrep_findings(payload, target_file, severity_map=SEMGREP_SEVERITY_MAP, max_findings=15, config=None):
    return parse_semgrep(payload, target_file, severity_map, max_findings).format()


def _format_ruff_results(payload, target_file, severity_map=RUFF_SEVERITY_MAP, max_findings=15, config=None):
    return parse_ruff(payload, target_file, severity_map, max_findings).format()


def _format_lizard_results(payload, target_file, severity_map=LIZARD_SEVERITY_MAP, max_findings=15, config=None):
    return parse_lizard(payload, target_file, severity_map, max_findings).format()


def _format_cppcheck_results(payload, target_file, severity_map=CPPCHECK_SEVERITY_MAP, max_findings=15, config=None):
    return parse_cppcheck(payload, target_file, severity_map, max_findings).format()
