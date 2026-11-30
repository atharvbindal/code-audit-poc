"""Analysis engines for REA: Ghidra, IDA Pro, Rizin/objdump, and JADX.

REA itself drives the engines; this module only tells it where they are.
Settings live in rea_engines.txt (KEY=VALUE, git-ignored) and are passed to the
REA process as environment variables. Engines unpacked into .rea-engines/ by
setup_rea_engines.ps1 are found automatically. Nothing here downloads or
installs anything.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
CONFIG_FILE_NAME = "rea_engines.txt"
CONFIG_PATH = ROOT / CONFIG_FILE_NAME
ENGINES_DIR = ROOT / ".rea-engines"
GHIDRA_SERIES = "12.1"  # the release line the pinned rea-agents 6.8.0 supports

SETTINGS = {
    "GHIDRA_INSTALL_DIR": "Ghidra folder (the extracted ghidra_12.1.x_PUBLIC directory)",
    "JAVA_HOME": "Full JDK 21+ used by Ghidra and JADX (leave empty to use the system JAVA_HOME)",
    "REA_IDA_MCP_CONFIG": "JSON file registering the ida-pro-mcp bridge for IDA Pro",
    "REA_RIZIN_COMMAND": "rizin executable (disassembly without a decompiler)",
    "REA_OBJDUMP_COMMAND": "GNU objdump executable",
    "REA_JADX_MCP_JAR": "jadx-headless-mcp 0.7.1 JAR for Android APKs",
    "REA_ANALYSIS_PROVIDER": "Preferred native engine when several are ready: ghidra, ida, rizin, or empty for automatic",
    "REA_GHIDRA_STARTUP_TIMEOUT_MS": "Raise for very large binaries (milliseconds)",
}
PROVIDERS = ("", "ghidra", "ida", "rizin", "objdump", "kuna")
ENGINE_INFO = {
    "ghidra": {"title": "Ghidra", "gives": "decompiled pseudocode, assembly, functions, strings, cross-references, call graphs",
               "license": "Free (Apache 2.0)", "setup": "Click Install on this card, or double-click install_engines.cmd."},
    "ida": {"title": "IDA Pro", "gives": "Hex-Rays pseudocode, functions, strings, cross-references",
            "license": "Commercial; IDA Free is not supported by the bridge", "setup": "Install IDA Pro and ida-pro-mcp, then run setup_rea_engines.ps1 -IdaCommand <path>."},
    "rizin": {"title": "Rizin", "gives": "disassembly, functions, strings, imports (no decompiler)",
              "license": "Free (LGPL)", "setup": "Run setup_rea_engines.ps1 -Rizin."},
    "objdump": {"title": "GNU objdump", "gives": "disassembly and section listings",
                "license": "Free (GPL)", "setup": "Set the objdump path under Configure engine paths."},
    "jadx": {"title": "JADX", "gives": "Android APK classes and decompiled Java methods",
             "license": "Free (Apache 2.0)", "setup": "Click Install on this card, or double-click install_engines.cmd (needs a full JDK)."},
}


# --------------------------------------------------------------------------- settings file

def read_settings(path: Path | None = None) -> dict[str, str]:
    path = path or CONFIG_PATH
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip().upper(), value.strip().strip('"')
        if key in SETTINGS and value:
            values[key] = value
    return values


def validate_settings(values: dict[str, str]) -> str | None:
    for key, value in values.items():
        if key not in SETTINGS:
            return f"Unknown setting {key}."
        if any(ch in value for ch in "\r\n\x00"):
            return f"{key} cannot contain line breaks."
    provider = values.get("REA_ANALYSIS_PROVIDER", "")
    if provider not in PROVIDERS:
        return "Preferred engine must be one of: ghidra, ida, rizin, objdump, kuna, or empty."
    for key in ("GHIDRA_INSTALL_DIR", "JAVA_HOME"):
        if values.get(key) and not Path(values[key]).is_absolute():
            return f"{key} must be an absolute folder path."
    for key in ("REA_IDA_MCP_CONFIG", "REA_JADX_MCP_JAR"):
        if values.get(key) and not Path(values[key]).is_absolute():
            return f"{key} must be an absolute file path."
    timeout = values.get("REA_GHIDRA_STARTUP_TIMEOUT_MS", "")
    if timeout and not (timeout.isdigit() and 0 < int(timeout) <= 2_147_483_647):
        return "Ghidra startup timeout must be a positive number of milliseconds."
    return None


def save_settings(values: dict[str, str], path: Path | None = None) -> dict[str, str]:
    path = path or CONFIG_PATH
    clean = {key: str(value).strip().strip('"') for key, value in values.items() if str(value or "").strip()}
    problem = validate_settings(clean)
    if problem:
        raise ValueError(problem)
    lines = ["# Analysis engines for REA. Written by the web UI or setup_rea_engines.ps1; edit by hand if you like."]
    for key in SETTINGS:
        if key in clean:
            lines.append(f"{key}={clean[key]}")
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.replace(temporary, path)
    return read_settings(path)


# --------------------------------------------------------------------------- detection

def ghidra_version(install_dir: Path) -> str | None:
    properties = install_dir / "Ghidra" / "application.properties"
    try:
        match = re.search(r"^application\.version=(.+)$", properties.read_text(encoding="utf-8"), re.MULTILINE)
    except OSError:
        return None
    return match.group(1).strip() if match else None


def _detect_ghidra() -> str | None:
    """Newest ghidra_* folder under .rea-engines with an application.properties."""
    if not ENGINES_DIR.is_dir():
        return None
    found = [path for path in ENGINES_DIR.glob("ghidra_*") if ghidra_version(path)]
    found.sort(key=lambda path: [int(part) if part.isdigit() else 0 for part in re.split(r"[._]", ghidra_version(path) or "")], reverse=True)
    return str(found[0]) if found else None


def _detect_rizin() -> str | None:
    if ENGINES_DIR.is_dir():
        for candidate in sorted(ENGINES_DIR.glob("rizin*/bin/rizin.exe")) + sorted(ENGINES_DIR.glob("rizin*/rizin.exe")):
            return str(candidate)
    return shutil.which("rizin")


def _detect_jadx() -> str | None:
    folder = ENGINES_DIR / "jadx"
    jars = sorted(folder.glob("jadx-headless-mcp-*.jar")) if folder.is_dir() else []
    return str(jars[-1]) if jars else None


def _detect_ida_config() -> str | None:
    candidate = ENGINES_DIR / "ida-pro-mcp.json"
    return str(candidate) if candidate.is_file() else None


def _java_major(java_home: str | None) -> int:
    match = re.match(r"(\d+)", java_version(java_home) or "")
    return int(match.group(1)) if match else 0


def _detect_jdk() -> str | None:
    """A portable JDK 21+ in .rea-engines, used only when JAVA_HOME has no usable JDK."""
    if _java_major(os.environ.get("JAVA_HOME")) >= 21:
        return None  # REA already inherits a good JAVA_HOME from the environment
    if not ENGINES_DIR.is_dir():
        return None
    for folder in sorted(ENGINES_DIR.glob("jdk*"), reverse=True):
        if (folder / "bin" / "javac.exe").is_file() or (folder / "bin" / "javac").is_file():
            if _java_major(str(folder)) >= 21:
                return str(folder)
    return None


def jdk_status(path: Path | None = None) -> dict[str, Any]:
    """The JDK REA will use for Ghidra and JADX, if any."""
    home = effective_settings(path).get("JAVA_HOME") or os.environ.get("JAVA_HOME")
    major = _java_major(home)
    return {"home": home if major else None, "version": java_version(home) if major else None, "ok": major >= 21}


PATH_SETTINGS = ("GHIDRA_INSTALL_DIR", "JAVA_HOME", "REA_IDA_MCP_CONFIG", "REA_JADX_MCP_JAR")


def effective_settings(path: Path | None = None) -> dict[str, str]:
    """Saved settings, plus engines found in .rea-engines when not set explicitly.

    A saved path that no longer exists (for example after copying the project to
    another PC with a different user name) gives way to an engine detected in
    .rea-engines, so a copied folder keeps working.
    """
    values = read_settings(path)
    detected = {
        "GHIDRA_INSTALL_DIR": _detect_ghidra,
        "JAVA_HOME": _detect_jdk,
        "REA_RIZIN_COMMAND": _detect_rizin,
        "REA_IDA_MCP_CONFIG": _detect_ida_config,
        "REA_JADX_MCP_JAR": _detect_jadx,
    }
    for key, detect in detected.items():
        stale = key in PATH_SETTINGS and key in values and not Path(values[key]).exists()
        if key not in values or stale:
            value = detect()
            if value:
                values[key] = value
    return values


def engine_env(path: Path | None = None) -> dict[str, str]:
    """Environment variables to add when launching the REA server."""
    return effective_settings(path)


def java_version(java_home: str | None) -> str | None:
    if not java_home:
        return None
    try:
        text = (Path(java_home) / "release").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    match = re.search(r'^JAVA_VERSION="?([^"\n]+)"?', text, re.MULTILINE)
    return match.group(1) if match else None


def local_status(path: Path | None = None) -> list[dict[str, Any]]:
    """A quick status from files on disk; REA's own readiness check is rea_readiness()."""
    values = effective_settings(path)
    saved = read_settings(path)
    java_home = values.get("JAVA_HOME") or os.environ.get("JAVA_HOME")
    jdk = java_version(java_home)
    rows = []

    ghidra_dir = values.get("GHIDRA_INSTALL_DIR")
    version = ghidra_version(Path(ghidra_dir)) if ghidra_dir else None
    if not ghidra_dir:
        state, detail = "missing", "Not installed."
    elif version is None:
        state, detail = "problem", f"No Ghidra release found in {ghidra_dir}."
    elif not version.startswith(GHIDRA_SERIES):
        state, detail = "problem", f"Ghidra {version} found; REA 6.8 expects Ghidra {GHIDRA_SERIES}.x."
    elif not jdk:
        state, detail = "problem", f"Ghidra {version} found, but no full JDK 21+ (set JAVA_HOME)."
    else:
        state, detail = "configured", f"Ghidra {version} with JDK {jdk}."
    rows.append({"id": "ghidra", "state": state, "detail": detail, "path": ghidra_dir,
                 "source": "settings" if "GHIDRA_INSTALL_DIR" in saved else ("detected" if ghidra_dir else None)})

    ida = values.get("REA_IDA_MCP_CONFIG")
    if not ida:
        state, detail = "missing", "Not configured."
    elif not Path(ida).is_file():
        state, detail = "problem", f"Bridge configuration not found: {ida}"
    else:
        state, detail = "configured", "ida-pro-mcp bridge registered."
    rows.append({"id": "ida", "state": state, "detail": detail, "path": ida, "source": "settings" if "REA_IDA_MCP_CONFIG" in saved else ("detected" if ida else None)})

    for engine, key in (("rizin", "REA_RIZIN_COMMAND"), ("objdump", "REA_OBJDUMP_COMMAND")):
        command = values.get(key)
        resolved = command and (Path(command).is_file() or shutil.which(command))
        rows.append({"id": engine, "state": "configured" if resolved else ("problem" if command else "missing"),
                     "detail": ("Found." if resolved else f"Not found: {command}") if command else "Not installed.",
                     "path": command, "source": "settings" if key in saved else ("detected" if command else None)})

    jar = values.get("REA_JADX_MCP_JAR")
    rows.append({"id": "jadx", "state": ("configured" if jar and Path(jar).is_file() and jdk else "problem") if jar else "missing",
                 "detail": ("JAR found." if jar and Path(jar).is_file() else f"JAR not found: {jar}") if jar else "Not configured.",
                 "path": jar, "source": "settings" if "REA_JADX_MCP_JAR" in saved else ("detected" if jar else None)})
    for row in rows:
        row.update(ENGINE_INFO[row["id"]])
    return rows


# --------------------------------------------------------------------------- REA's own verdict

_READINESS_CACHE: dict[str, Any] = {}
READINESS_TTL_SECONDS = 120


async def rea_readiness(force: bool = False) -> dict[str, Any]:
    """Ask the running REA which native engines it can use (REA's checks are authoritative)."""
    cached = _READINESS_CACHE.get("value")
    if cached is not None and not force and time.monotonic() - _READINESS_CACHE["at"] < READINESS_TTL_SECONDS:
        return cached
    import rea_backend

    try:
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        node, entry = rea_backend._launch_paths(rea_backend._project_root())
    except (ImportError, ValueError) as exc:
        return {"ok": False, "error": str(exc), "providers": []}
    env = dict(os.environ)
    env.update(engine_env())
    env["PATH"] = str(node.parent) + os.pathsep + env.get("PATH", "")
    params = StdioServerParameters(command=str(node), args=[str(entry), "mcp"], env=env, cwd=str(entry.parents[3]))
    try:
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=60)) as session:
                await asyncio.wait_for(session.initialize(), 60)
                result = await asyncio.wait_for(session.call_tool("binary_session", {}), 90)
    except Exception as exc:
        return {"ok": False, "error": " ".join(str(exc).split())[:300] or type(exc).__name__, "providers": []}
    state = (result.structuredContent or {}).get("result", {})
    providers = []
    for candidate in state.get("analysis_provider_candidates") or []:
        provider = candidate.get("provider") or {}
        availability = candidate.get("availability") or {}
        providers.append({
            "id": provider.get("id"),
            "name": provider.get("name"),
            "version": provider.get("version"),
            "status": availability.get("status"),
            "code": availability.get("code"),
            "reason": availability.get("reason"),
        })
    value = {"ok": True, "providers": providers}
    _READINESS_CACHE.update(value=value, at=time.monotonic())
    return value


def clear_readiness_cache() -> None:
    _READINESS_CACHE.clear()


def guide_line(path: Path | None = None) -> str:
    """One prompt line naming the native engines that look ready."""
    ready = [row["title"] for row in local_status(path) if row["state"] == "configured"]
    if not ready:
        return ("No native decompiler is configured, so pseudocode and function analysis are unavailable; "
                "built-in static inspection (imports, exports, resources, strings, JavaScript, .NET) still works.")
    return ("Configured native engines: " + ", ".join(ready) + ". Open native binaries with open_binary "
            "(pass provider_id when the user asks for a specific engine), then use analyze_function, "
            "procedure_pseudo_code, xrefs, search_strings and call-graph tools. Engine readiness is reported by binary_session.")


if __name__ == "__main__":
    print(json.dumps({"settings": effective_settings(), "status": local_status()}, indent=2))
    print(json.dumps(asyncio.run(rea_readiness(force=True)), indent=2))
