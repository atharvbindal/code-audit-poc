# Adding a Scanner to the MCP Analysis Agent

The CLI and browser use one local scanner MCP server. REA is a separate MCP
provider. Static scanners must detect/report findings without modifying source.

## Architecture

```text
agent.py / web_app.py
  -> client schemas and policy in tools/ and registry.py
  -> persistent session in scanner_mcp_client.py
  -> four endpoints in scanner_mcp_server.py
  -> plain scan() and parsers in scanner_core.py
  -> owned subprocess in scanner_process.py
```

The server and core must not import LangChain, the client registry, or `tools/`.
They never call `input()` or print to stdout. Stdio stdout/stdin are the MCP
protocol; scanner stdin is always disconnected with `DEVNULL`.

## 1. Implement plain scanner logic

Add a definition to `scanner_core.SCANNERS`: name, display title, canonical
languages, native-severity mapping, process timeout, and findings limit.

Implement command construction and output parsing in the core. The interface is:

```python
scan(name, path, *, timeout=None, preset="auto", custom_rule_yaml="",
     semgrep_config=None, log=None) -> ScanReport
```

Do not read `RunnableConfig` or a model configuration here. The server supplies
an explicit validated target and a bounded process timeout. Command arguments
must be a list, never a shell string. Use `run_scanner(command, timeout=timeout)`
for process ownership, UTF-8 capture, detached stdin, and tree cleanup. Prefer
executables beside the active virtual-environment interpreter.

Return `Finding` objects with line, rule ID, normalized HIGH/MEDIUM/LOW severity,
message, and quoted source context. Use `read_source_lines`/`source_context` from
`finding_context.py`; unavailable, foreign, and out-of-range source locations
must remain explicit. Do not guess or shift a reported line.

`ScanReport` retains the total count before capping, formats a bounded report,
and serializes structured findings plus that report for MCP. Map native
severities explicitly and log unknown severities through the supplied callback.
Raise `InputRejected`, `ToolFailure`, or a native subprocess exception when
appropriate. No prompting or transport-specific error formatting belongs here.

## 2. Expose an MCP endpoint

Add a typed endpoint in `scanner_mcp_server.create_server`. It must have a
required `path: str` and call `ScannerService.execute`. The service checks:

- The supplied path is absolute and resolves to an existing supported file.
- Its canonical path stays inside `--allowed-root`.
- If `--target` was supplied, it is exactly that pinned target.
- The scanner supports the detected language.

Use inspection annotations: `readOnlyHint=True`, `destructiveHint=False`, and
`openWorldHint=True` if the scanner can access network services (Semgrep presets
do). MCP arguments cannot expand process deadlines or choose debug directories.
Those are server-owned metadata or explicit launch configuration.

The server returns MCP errors for validation, missing dependencies, timeouts,
and malformed scanner output. Normal diagnostics are structured results, not
errors. It never asks a human for input.

## 3. Add a thin client tool

Create `tools/<scanner>.py` containing a LangChain async proxy and `ToolSpec`:

```python
@tool
async def run_example(config: RunnableConfig = None) -> str:
    """Describe when this scanner should be used."""
    return await call_from_config("run_example", {}, config)
```

Follow the existing modules' injected-config annotations. Never expose `path`,
the backend/session object, or debug/rules paths in the model-facing schema.
Only actual scanner options belong there. Add the spec to `tools.ALL_TOOLS`.

The client backend injects the selected target into each MCP call. Extend its
explicit option allowlist if the scanner introduces parameters. Keep client
and server language/severity/timeout metadata consistent; tests check this.

For custom configuration, supply a validator in the `ToolSpec`. The registry
guard validates and requests approval before calling MCP. The terminal rejects
Enter, NUL, pipes, and EOF; `--yes` is the explicit unattended override. The web
UI supplies an approver callback, waited on in a client worker thread so the UI
can receive the decision. No scanner runs in that approval thread.

## 4. Keep session ownership intact

`agent.attach_scanner_backend` is shared by the CLI and web UI. It attaches one
MCP session to the run/turn and closes it on completion, error, or cancellation.
Do not create a new server for every tool call or add a direct-scanner fallback.

`scanner_mcp_supervisor.py` forwards no protocol data itself: it lets the child
inherit the protocol handles and owns its process lifetime. Windows Job Objects
cover the server and descendants. A private control-directory signal allows
client timeouts/cancellation to stop a blocked server independently of its event
loop. Per-scanner deadlines still belong to `run_scanner`. Do not add competing
watchdog threads or rely on an MCP read timeout to stop subprocesses.

## 5. Verify

Run from the project directory:

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -v
.\.venv\Scripts\python.exe scanner_mcp_client.py --file .\semgrep_test_eval.py
```

Add tests for parser/severity coverage, valid findings and empty/error output,
sorting/truncation/source context, raw MCP schema and structured results,
root/pinned-target/language rejection, client approval, and process cleanup.
Use local Semgrep YAML fixtures so tests do not download registry rules.

If adding a new source language, update `detection.EXTENSION_MAP` and the
applicable scanner definitions. Ordinary scanner additions should not require
changes to model configuration or the global auditor prompt.
