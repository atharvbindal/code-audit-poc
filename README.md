# Code Audit POC

This Proof of Concept uses any OpenAI-compatible chat API (with tool calling) through LangChain. The agent calls one local MCP server exposing Semgrep, Ruff, Lizard, and Cppcheck against exactly one selected source file. It reports detection results only; it never writes fixes.

[Examples](EXAMPLES.md)

## Project overview

[View the full screenshot gallery](OVERVIEW.md)

![Start screen with file selection and analysis backends](docs/overview/02-start-screen.png)

![Final report with severity labels for each finding](docs/overview/04-final-report.png)

## Setup on a new PC (Windows)

The only thing to install yourself is **Python 3.11, 3.12 or 3.13 (64-bit)**
from python.org, or with `winget install --id Python.Python.3.13 --exact`.
Then double-click **`start_ui.cmd`**. On every start it:

- picks a suitable Python (3.13, 3.12, then 3.11);
- creates `.venv` if it is missing, and **rebuilds it if it is broken**, for
  example after copying this folder from another PC (a copied `.venv` points
  at the old PC's Python);
- installs packages from `requirements.txt` pinned to the tested versions in
  `requirements.lock` (about 450 MB, first run only);
- starts the web UI.

Optional parts, each installed only when you ask:

| Part | How | Size | Needs |
|---|---|---|---|
| REA (binaries, apps) | `setup_rea.ps1` (or `install_engines.cmd` does it first) | about 385 MB | Nothing; if npm is missing, the official Node.js 22.23.4 zip is downloaded and SHA-256 checked |
| Ghidra + JADX | Web UI: Available tools → REA → Install, or `install_engines.cmd` | about 590 MB | A full JDK 21+; if none is found, a portable Temurin JDK 21 (about 200 MB) is downloaded into `.rea-engines` |

Nothing is installed system-wide and no admin rights are needed. Engines in
`.rea-engines` are detected automatically, so no machine-specific paths are
saved and a copied project keeps working. If Windows long paths are disabled
and the project folder path is too long for Ghidra's files, the installer stops
before extracting and says how short the path must be.

## Setup on Linux

Install Python 3.11, 3.12 or 3.13 (64-bit) with its `venv` module and the
download tools, for example on Debian or Ubuntu:

```bash
sudo apt install python3 python3-venv curl xz-utils unzip
```

Then, from the project folder:

```bash
bash setup_linux.sh              # .venv, plus Node 22.23.4 and rea-agents 6.8.0 in .rea-runtime
bash setup_linux.sh --engines    # also Ghidra 12.1.x and JADX (and a portable JDK 21 if none is found)
bash start_ui.sh                 # start the web UI; NO_BROWSER=1 skips opening a browser
```

| Option | Effect |
|---|---|
| `--no-rea` | Python packages only (static scanners) |
| `--ghidra`, `--jadx`, `--engines` | Install Ghidra, JADX, or both into `.rea-engines` |
| `--dry-run` | Show every download and target folder without changing anything |
| `--help` | List the options |

It works the same way as the Windows installers: everything stays inside the
project folder, nothing needs root, and every download is checked against its
SHA-256 (Node against the checksums pinned in the script, Ghidra against the
digest GitHub publishes, JADX against REA's own pin, the JDK against
Adoptium's). Running it again skips whatever is already installed and
verified. `start_ui.sh` repairs `.venv` first if it is missing or broken.
Supported on x86_64 and aarch64 Linux.

Manual setup (other platforms, or without the starter):

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt -c requirements.lock   # Windows
.venv/bin/python -m pip install -r requirements.txt                            # macOS/Linux (the lock file is Windows-tested)
```

The tests use Python's standard-library `unittest` module.

The local Semgrep, Lizard, and Ruff commands are installed by the corresponding requirement lines. Ruff security rules are selected for Python files.

Open **Model settings** with the sliders button in the web UI sidebar. You can also configure the model in `openai_config.txt` in this project directory.

```text
BASE_URL=https://api.openai.com/v1
MODEL=model-name
API_KEY=sk-...
```

Any OpenAI-compatible provider works (OpenAI, OpenRouter, Groq, Together, Mistral, DeepSeek, or a local Ollama / LM Studio server, which may omit `API_KEY`). The model must support tool calling. Remote providers must use `https`. The file is git-ignored; keep it private. There is no built-in default provider: until this is set, analyses stop with a "Model is not configured" message.

## Run

Pass one supported source file with `--file`:

```bash
python agent.py --file path/to/code.py
```

Supported file extensions are `.py`, `.js`, `.ts`, `.go`, `.java`, `.c`, `.cpp`, `.cs`, and `.rb`. The client reads the selected target from runtime configuration and injects it into MCP calls. The model never supplies the scanner path; the server independently checks the allowed root and the pinned target.

The agent uses the model from `openai_config.txt`. It may use Semgrep for security pattern matching, Lizard for function-level complexity metrics, or both, and then explains only the returned findings.

Use `--debug` to overwrite separate raw, formatted, and (when applicable) custom-rule logs in the `log` directory:

```powershell
python agent.py --file .\semgrep_test_eval.py --debug
```

## Scanning a whole project

Pass a folder instead of a file (CLI `--file C:\path\to\project`, or the web UI's
local-path box). Every text file in the project is considered, not only the
extensions above:

| Scanner | Files it receives |
|---|---|
| Semgrep | every text file (code, YAML, JSON, Dockerfiles, Terraform, configs) |
| Lizard | the ~64 extensions the installed Lizard parses (PHP, Kotlin, Rust, Swift, SQL, ...) |
| Cppcheck | C/C++ sources and headers |
| Ruff | `.py`, `.pyi` |

Discovery uses `git ls-files` when the folder is a git repository, so
`.gitignore` is respected; otherwise it walks the folder and skips
`node_modules`, `.venv`, `build`, `dist`, `vendor`, hidden folders and similar.
Binary files, files over 1 MiB, and files Windows refuses to open (for example
ones antivirus has locked) are skipped and reported. Symlinks that lead outside
the project are ignored. One scanner call covers at most 10,000 files.

The prompt decides the scope. The agent gets `list_repo_files` (filter by
file/folder/glob and by text content) and an optional `paths` argument on each
scanner, relative to the project root, for example `["src/auth"]` or
`["**/*.php"]`. Ask for "the whole project" and it scans everything; ask about
"the auth code" or "the deployment config" and it finds and scans those files.
A glob without `/` (such as `*.py`) matches at any depth. Findings are reported
as `file <path> | line <n> | ...`, followed by severity totals and the files with
the most findings (40 findings per scanner are shown).

## Scanner MCP server

The CLI and web UI now use this path automatically:

```text
LangChain agent -> scanner MCP client -> one local stdio server
                                         |- run_semgrep
                                         |- run_ruff
                                         |- run_lizard
                                         `- run_cppcheck
```

`static` uses the scanner MCP provider, `rea` uses REA, and `combined` makes both
providers available. The four existing scanner names, language selection,
presets, local Semgrep rules, approval behavior, and report formatting remain.

- `scanner_core.py` contains framework-independent execution/parsing and returns
  `ScanReport`/`Finding` objects. It imports neither LangChain nor MCP.
- `scanner_mcp_server.py` exposes exactly four endpoints, each with a required
  absolute `path`. Results include structured findings and a formatted report.
- `scanner_mcp_client.py` holds one session for a CLI analysis or web chat turn.
  It injects the pinned target; model-facing tools expose only Semgrep's preset
  and optional custom YAML, with no parameters for the other scanners.
- `tools/` now contains client schemas, metadata, and async MCP proxies. It does
  not run scanner executables. A missing MCP session is an error, not a direct
  execution fallback.
- The server owns each scanner's 60-second deadline (120 seconds for Semgrep).
  Client request deadlines include cleanup headroom, and calls are serialized
  so queued operations cannot consume another scanner's deadline.
- A stdio supervisor owns the server process and descendants. On Windows,
  transport timeout/cancellation stops the server's Job Object and confirms
  shutdown; a broken connection is not silently reused. Per-scan deadlines can
  return an error while leaving the server usable.

Verify the connection/catalog without a model request or scan:

```powershell
.\.venv\Scripts\python.exe scanner_mcp_client.py --file .\semgrep_test_eval.py
```

Other local MCP clients can launch the server directly, supplying an explicit
allowed root and optionally a pinned target:

```powershell
.\.venv\Scripts\python.exe scanner_mcp_server.py --allowed-root C:\path\to\project --target C:\path\to\project\example.py
```

This is a stdio protocol process: send MCP requests, not terminal input. Raw
clients see the required `path` field and must implement their own approval
policy before sending custom rules. The project's client provides that policy.
Rules/config paths and debug directories are startup configuration, not
model-supplied MCP arguments. Local rules may live outside the source root when
explicitly selected by the user at launch.

## Approval, scanner lifetime, and source evidence

Custom Semgrep rules require explicit `y` approval in an interactive terminal.
Enter rejects. Redirected/piped stdin, EOF, unavailable console input, and Windows
`NUL` reject immediately instead of reading input. For an intentional unattended
run, `--yes` explicitly approves custom rules. Approval messages go to stderr.

Every scanner runs through `scanner_process.run_scanner`, with stdin disconnected
using `DEVNULL`, captured UTF-8 output, and one subprocess deadline. The registry
does not abandon a watchdog thread. On Windows, scanners start suspended, join a
kill-on-close Job Object, then resume; descendants are owned from the beginning.
On POSIX, they run in a new process group. Timeout and interruption cleanup kills
the owned process tree and waits for it before returning.

Each finding includes the reported source line and up to one neighboring line
on each side, quoted and numbered. Lines are capped at 240 characters, source
files at 4 MiB for context, and unavailable/foreign/out-of-range locations are
marked explicitly. The agent must preserve discrepancies between scanner
locations instead of inventing an explanation. The findings limit remains 15
per scanner; context is attached only to those selected findings.

The default budget is 12 model/tool rounds. Set `--max-tool-rounds N` for another
positive budget. If the graph limit or a later model/provider error interrupts
the run, completed tool messages are printed verbatim in an **incomplete** report
and also saved through `--output`. The CLI returns exit code 1 for that partial
result; failures before any tool output still return an ordinary error.

## Local Semgrep rules

`auto`, `p/security-audit`, `p/owasp-top-ten`, and `p/secrets` are network-backed
registry configurations. To use local rules, pass a compatible YAML file or
directory explicitly. This example uses a checkout of the upstream rules.

```powershell
git clone https://github.com/semgrep/semgrep-rules.git
python agent.py --file .\semgrep_test_eval.py --semgrep-config .\semgrep-rules\python\lang\security\audit\eval-detected.yaml
```

Selection order is an approved custom YAML rule, then `--semgrep-config`, then
the selected remote preset. Local configuration is injected through runtime
configuration, keeping scanner target/rules paths out of model-facing schemas.

## Web chat UI

Double-click `start_ui.cmd` (it creates `.venv` and installs requirements on
first run), or start it manually:

```powershell
.\.venv\Scripts\python.exe web_app.py --open
```

This opens `http://127.0.0.1:8765`. On first run the **Settings** dialog asks for your model's base URL, model name, and API key; **Test connection** sends one small tool-enabled request to check them. Then drop a source file (or enter a local path
for REA binaries and folders), pick a backend, and chat. Tool calls appear as
cards with severity counts and quoted source lines. Custom Semgrep rules
written by the model wait for **Approve** / **Reject** in the browser (rejected
automatically after 5 minutes). Reports render Markdown and safe HTML: scripts,
event handlers, remote images, and `javascript:` links are removed, and
`html` code blocks get a sandboxed **Preview**. **Export HTML** saves the
conversation as a standalone file.

The server listens on localhost only and rejects cross-site requests.
Uploads are stored in `uploads/` (git-ignored). Conversations are kept in
memory and are lost when the server stops.

### Architecture tab

The **Architecture** tab (next to Chat in the top bar) draws the system as
layers in the order a request travels: your browser, the local web server, the
agent (prompt builder, agent loop, model API), the tool guard, the tool
providers (scanner MCP server and REA MCP server), and the results. Arrows show
how each layer talks to the next.

Click any box to expand it: what it does, the key facts (limits, timeouts, path
rules), the files that implement it, and, for the two MCP servers, each scanner
or engine. Status dots are live for this PC (for example, whether the model is
configured, each scanner is installed, or Ghidra is set up). **Expand all** and
**Collapse all** open or close every box.

### Prompts tab

The **Prompts** tab shows exactly what the agent sends to the model for the
selected target or open conversation:

- **System prompt:** every section with the code it comes from, and Copy full
  prompt. For an open conversation this is exactly what the model received on
  the latest turn; otherwise it is a preview of the next message.
- **Tools the model sees:** each tool's description and argument schema as
  sent. Target paths never appear in a schema.
- **This run's pipeline:** the stages for this target, with its real tools,
  limits and timeouts, and why any scanner was left out.
- **Run trace:** the conversation step by step.

Each card in **Available tools** links to its definition here. The CLI and
the web UI build the prompt with the same function (`agent.build_system_prompt`).

If the server was started before the code on disk changed (for example after
an update), a banner at the top of the page says so and asks you to restart
`start_ui.cmd`, instead of new features failing with "Not Found".

### Long runs, context handoff, and model quirks

- A chat turn allows 12 tool rounds with the static scanners and 20 with REA
  (reverse engineering needs more steps). The CLI's `--max-tool-rounds`
  overrides both.
- If a turn stops early (round limit, error, or Stop), its completed tool
  results are kept for the next message instead of being discarded. The chat
  shows a **Context kept** card with a **Continue analysis** button that
  resumes from there.
- Gemini 3.x models send a "thought signature" with each tool call that must be
  sent back; `model_client.py` preserves it, so Gemini models work with tools
  through the OpenAI-compatible endpoint.
- Reasoning that some models (Gemma, DeepSeek-R1, Qwen) put in
  `<thought>`/`<think>` tags is hidden from chat answers and reports.

## Optional REA provider

[REA](https://github.com/morluto/rea) is an MCP server containing a collection
of reverse-engineering operations. It is a separate provider, not another
scanner entry in `tools.ALL_TOOLS` or the `ToolSpec` registry.

Choose `--backend static` (the default), `--backend rea`, or `--backend combined`.
Combined mode makes the language-compatible scanners and REA available to the
same agent; it does not force every tool to run. For targets without a supported
source extension, combined mode uses REA only. Static mode keeps the original
single-source-file validation.

On Windows, install the project-local runtime and pinned official REA package:

```powershell
.\setup_rea.ps1
```

On Linux, `bash setup_linux.sh` does the same (see [Setup on Linux](#setup-on-linux)).

This installs Node 22.23.4 and `rea-agents` 6.8.0 inside `.rea-runtime`.
It uses npm already installed on this computer. REA and Node are installed
only for this project. After moving the project, re-run the script to restore
this optional installation. Python's `mcp` SDK is included in
`requirements.txt`.

Verify the MCP connection and inspect the available collection without an API key
or model request:

```powershell
.\.venv\Scripts\python.exe rea_backend.py --list-tools
.\.venv\Scripts\python.exe rea_backend.py
```

Run the agent:

```powershell
# Existing scanners only
python agent.py --backend static --file .\semgrep_test_eval.py

# REA only: a binary, package, source file, or application directory
python agent.py --backend rea --file C:\path\to\application.exe

# Both providers for a supported source file
python agent.py --backend combined --file C:\path\to\application.js
```

REA reuses the same model configuration as the existing agent. Native
decompilation requires a separately configured supported engine (for example,
Ghidra or IDA); installing REA does not install those engines. Static inspection
such as PE imports and JavaScript application analysis has built-in support.
Actual capability availability comes from the running server's `binary_session`.

The provider keeps one MCP session alive throughout a run. What the model gets:

- `rea_status`: a compact readiness summary (about 3 KB instead of REA's ~80 KB
  `binary_session` report): open target, ready engines, unavailable operations.
- Direct tools for the most-used read-only operations (`rea_inspect_pe_imports`,
  `rea_inspect_native_exports`, `rea_inspect_pe_resources`,
  `rea_inspect_pe_certificates`, Go/Rust/.NET/JavaScript inspection,
  `rea_open_binary`, `rea_search_strings`, `rea_analyze_function`,
  `rea_procedure_pseudo_code`, ...). Their schemas come from REA itself, and
  the target path is hidden and filled in by the client.
- `rea_list_tools` (ranked search that understands natural phrasing such as
  "list imports of this executable") and `rea_call_tool` for the rest of the
  catalog. Path arguments the model omits are filled in.
- `rea_read_result`: every result is summarized to about 6,000 characters
  (low-level fields and long lists shortened, with "+N more; key_path=..."
  markers) and stored under a `result_id`; this tool pages through it or
  searches it (`contains="CreateProcessW"`), so the model checks instead of
  guessing.

Errors are written for recovery: invalid arguments return REA's issue list and
the expected arguments (one corrected retry allowed), unknown names suggest
close matches, and blocked write/runtime operations say so plainly. The REA
guide in the system prompt asks the model to cite a `result_id`/`evidence_id`
for every REA claim and never to treat "not shown" as "absent".
`python rea_backend.py --list-tools` marks direct tools with `*`.

The adapter admits inspection/evidence and session operations using
REA's reported effects, while excluding target/device edits, foreign-code
execution, UI changes, exports, extraction, and snapshot writes on close. REA
may still create its own temporary analysis files and launch analysis helpers.
REA path arguments are model-visible. The adapter checks primary target path
fields against the selected file or application directory (including resolved
symlinks); the system prompt also directs the model to that target. This differs
from the static scanners' injected target path.

The existing `--debug`, `--output`, and `--prompt` options work in all modes.
REA call inputs and results use `rea_call_tool_raw.log` and
`rea_call_tool_formatted.log` under the selected debug directory.

Run the offline tests without contacting the model or REA:

```powershell
python -B -m unittest discover -s tests -v
```

## REA analysis engines (Ghidra, IDA Pro, Rizin, JADX)

REA's built-in static inspection works without extra software. Decompiling
native code (pseudocode, functions, cross-references, call graphs) needs an
engine. REA drives the engine; this project only tells REA where it is.

| Engine | Setting | Notes |
|---|---|---|
| Ghidra 12.1.x | `GHIDRA_INSTALL_DIR`, plus a full JDK 21+ (`JAVA_HOME`) | Free. On Windows, REA supports native PE executables and DLLs (x86, x64, ARM, ARM64), read-only |
| IDA Pro | `REA_IDA_MCP_CONFIG` (JSON registering the `ida-pro-mcp` bridge) | Commercial; IDA Free is not supported by the bridge |
| Rizin / objdump | `REA_RIZIN_COMMAND` / `REA_OBJDUMP_COMMAND` | Free; disassembly only |
| JADX | `REA_JADX_MCP_JAR` (jadx-headless-mcp 0.7.1) | Android APKs; needs a full JDK |

### Easy install: Ghidra + JADX

Pick one:

- **Web UI:** Available tools → REA → **Install Ghidra + JADX**. Progress
  is shown live; Cancel stops it, and running it again resumes.
- **Double-click `install_engines.cmd`.** It shows what it will download,
  asks once, installs, and prints readiness.
- **Linux:** `bash setup_linux.sh --engines`.

Both download about 590 MB (Ghidra 12.1.x from the official
NationalSecurityAgency GitHub release, and the jadx-headless-mcp JAR that REA
pins) into `.rea-engines\` in this folder, check every file against its
SHA-256. Nothing is installed system-wide. Both engines need a full JDK 21+;
if none is found, a portable Eclipse Temurin JDK 21 (about 200 MB, checked
against Adoptium's SHA-256) is placed in `.rea-engines` too. Engines there are
found automatically, so `rea_engines.txt` only records engines you keep
elsewhere.

Script options for other cases (a dry run only reads release information):

```powershell
.\setup_rea_engines.ps1 -DryRun -Jadx
.\setup_rea_engines.ps1 -Jadx        # Ghidra + JADX
.\setup_rea_engines.ps1 -SkipGhidra -Jadx
.\setup_rea_engines.ps1 -Rizin       # optional disassembler
.\setup_rea_engines.ps1 -SkipGhidra -IdaCommand C:\path\to\idalib-mcp.exe   # existing IDA Pro + ida-pro-mcp
```

Engines in `.rea-engines` are detected automatically; other locations can be
set in the web UI (Available tools → REA → Configure engine paths) or in
`rea_engines.txt`. Both are git-ignored. **Check with REA** in the same card
asks the running REA which engines it can actually use. Check from the command
line with `.\.venv\Scripts\python.exe rea_engines.py`.

The read-only filter is unchanged: decompiling and querying are allowed, while
renaming, commenting, running the target (Frida, GDB, process capture), raw
Rizin commands, and whole-binary `decompile_all` exports stay blocked.

## Tool-author contract

- Plain scanner functions receive an explicit timeout from server-owned metadata.
- Runners must use the owned process helper; no inherited stdin or detached watchdogs.
- Custom-config tools must declare `custom_config_param` and keep the schema parameter name identical.
- `severity_map` must cover the supported native severities. Formatter tests cover
  all current Semgrep match-severity variants, Cppcheck's configured diagnostic
  categories, Ruff's fixed security severity, and Lizard's threshold boundaries.
- Regression tests also exercise NUL/piped approval rejection, source-context
  limits, process-tree cleanup, and saved partial reports.
- MCP regression tests cover all four real scanners, structured results,
  target/root restrictions, client approval, web/combined modes, and server
  shutdown after transport timeout/cancellation. Run the full suite from this
  directory with `python -B -m unittest discover -s tests -v`.
