# Code Audit POC

Code Audit Agent is a proof of concept for reviewing source code, project folders and compiled applications from a browser or the command line. Ask a question about a target, watch the agent call local tools, then check its answer against the returned evidence. The agent reports findings without editing your code or running the application under review.

For example, ask **“Review the Python files in this project and explain any overlapping findings.”** The agent can compare Ruff diagnostics with Semgrep matches and show the relevant files, rules and numbered source lines. You can open the tool cards to see which checks actually ran.

| Backend | Use it for | Tools |
| --- | --- | --- |
| **Static** (default) | Source files and project folders | Semgrep for pattern matching, Ruff for Python, Cppcheck for C/C++ and Lizard for complexity metrics |
| **REA** | Read-only inspection of binaries, packages and application bundles | Built-in file inspection, with optional engines for decompilation and Android analysis |
| **Combined** | Reviews where both providers can contribute | Compatible scanners and REA operations in the same conversation |

[Windows](#setup-on-windows) · [Linux](#setup-on-linux) · [First review](#first-review) · [REA setup](#rea-setup) · [Examples](EXAMPLES.md) · [Screenshots](OVERVIEW.md)

## Get the project

Download and extract the repository ZIP, or clone it with Git. Run the setup commands from the folder containing `agent.py`.

```sh
git clone https://github.com/atharvbindal/code-audit-poc.git
cd code-audit-poc
```

Both platforms use **64-bit Python 3.11, 3.12 or 3.13**. To run an agent review you also need an OpenAI-compatible model that supports tool calling. You can check the local installation before configuring a model.

## Setup on Windows

1. Install a supported Python version from [python.org](https://www.python.org/downloads/windows/) or run `winget install --id Python.Python.3.13 --exact` in PowerShell.
2. Double-click **`start_ui.cmd`** or run the following in PowerShell.

```powershell
.\start_ui.cmd
```

The launcher creates or repairs `.venv`, installs the four scanners and Python dependencies using `requirements.lock`, and opens [the local web app](http://127.0.0.1:8765). Keep the terminal open. Continue to [First review](#first-review) for source code or [REA setup](#rea-setup) for binaries and packages.

<details>
<summary>Manual Windows setup in PowerShell</summary>

Use your installed Python version in place of `-3.13` if needed.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt -c requirements.lock
.\.venv\Scripts\python.exe web_app.py --open
```

</details>

## Setup on Linux

The installer supports **x86_64 and aarch64**. Install a supported Python with its matching `venv` package. On Debian or Ubuntu, if the default Python is in the supported range, use the following packages.

```bash
sudo apt install python3 python3-venv curl xz-utils unzip
python3 --version
```

For a source-only installation, run these commands as your normal user.

```bash
bash setup_linux.sh --no-rea
bash start_ui.sh
```

For binaries or Android apps, choose a command from [REA setup](#rea-setup) in place of the first line. Running `bash setup_linux.sh` without flags includes the REA runtime. The launcher can also create or repair the Python environment. See [manual Linux setup](#manual-setup-on-linux) if you prefer to install the components yourself.

Use `NO_BROWSER=1 bash start_ui.sh` to skip opening the browser. The server listens on the local machine at [http://127.0.0.1:8765](http://127.0.0.1:8765). If that port is busy, pass `--port 8800` to either platform’s launcher.

## Check the scanners without a model

After setup, run the connection check from a second terminal in the project folder. It lists the tools exposed by the local scanner server without sending any code to a model.

| Platform | Command |
| --- | --- |
| Windows PowerShell | `.\.venv\Scripts\python.exe scanner_mcp_client.py --file .\semgrep_test_eval.py` |
| Linux Bash | `.venv/bin/python scanner_mcp_client.py --file ./semgrep_test_eval.py` |

Look for `Scanner MCP connected` followed by the scanner names. This checks the connection. The first review below exercises the model and tools together.

## First review

1. Open **Model settings** with the sliders icon. Enter your provider’s base URL, model name and API key if required. Select **Test connection** and save the settings.
2. Drop the included `semgrep_test_eval.py` into the browser, or use the local path option to select a project folder.
3. Leave **Static scanners** and **Skills → Auto** selected. Choose **Full security analysis** or ask a focused question.
4. Expand the tool cards to check the results. **Prompts** shows the instructions and tool definitions. **Export HTML** saves the conversation before you stop the server.

**Data handling.** Scanners run locally. A remote model can receive your prompt, file paths, tool results and quoted source lines. Use an approved endpoint for sensitive projects. Remote model URLs must use HTTPS. Some Semgrep presets also fetch rules over the network. See [Local Semgrep rules](#local-semgrep-rules).

### Model configuration for the CLI

The CLI shares the web settings. Alternatively, create `openai_config.txt` beside `agent.py` and replace the example values with your provider’s details. The file is Git-ignored. Keep it private. Local servers that accept unauthenticated requests can omit `API_KEY`.

```text
BASE_URL=https://api.openai.com/v1
MODEL=your-model-name
API_KEY=your-provider-key
```

## Run

Use the project’s Python interpreter so it can find the installed tools. The examples below run the same review on the bundled sample.

**Windows PowerShell**

```powershell
.\.venv\Scripts\python.exe agent.py --file .\semgrep_test_eval.py --prompt "Run a full security analysis."
```

**Linux**

```bash
.venv/bin/python agent.py --file ./semgrep_test_eval.py --prompt "Run a full security analysis."
```

Use `--file` with a quoted folder path to review a project. Use `--output report.txt` to save the result or `--debug` to record tool input and output in `log/`. Debug logs may contain source code. The [extension map](detection.py) lists supported single-file languages.

### Skills and planning

- **Auto** selects relevant guidance from 23 bundled skills. A full review encourages complementary checks. The model decides which tools to call. Use `$python-analysis` at the start of a message to include a guide or `-$python-analysis` to leave it out.
- **Off** removes the guides and both skill lookup tools. The same scanners, REA operations and approval checks remain available. Start a new chat to switch modes. In the CLI, use `--skills off` or `--no-skills`.
- **Plan before running tools** is a web-only option in Model settings. Review the proposed steps, edit or revise them, then choose **Run plan** to start the analysis.

## REA setup

Skip this section for source-only reviews. [REA](https://github.com/morluto/rea) adds a local Model Context Protocol (MCP) provider for static inspection of compiled files and application packages. Complete the Python setup first on Windows. The Linux installer handles Python and REA together.

| What you want to inspect | Windows PowerShell | Linux Bash |
| --- | --- | --- |
| File metadata, imports, exports and embedded strings | `.\setup_rea.ps1` | `bash setup_linux.sh` |
| Native functions with Ghidra and Android packages with JADX | `.\install_engines.cmd` | `bash setup_linux.sh --engines` |

Choose **one** row. The engine installers also set up the REA runtime if it is missing. To add a single engine on Linux, use `--ghidra` or `--jadx`. To preview changes, use `.\setup_rea.ps1 -DryRun` on Windows or `bash setup_linux.sh --engines --dry-run` on Linux.

The scripts install Node.js 22.23.4 and `rea-agents` 6.8.0 under `.rea-runtime/`. The Windows installer can bootstrap npm if needed. Ghidra and JADX live under `.rea-engines/`. Their installers look for a full JDK 21+ and can download a portable JDK 21 if needed.

### Verify the installation

Run both commands for your platform from the project folder. Neither calls a model or needs an API key.

**Windows PowerShell**

```powershell
.\.venv\Scripts\python.exe rea_backend.py --list-tools
.\.venv\Scripts\python.exe rea_engines.py
```

**Linux**

```bash
.venv/bin/python rea_backend.py --list-tools
.venv/bin/python rea_engines.py
```

The first command should print `REA connected` and list available operations. The second shows engine settings and readiness. A working REA connection can still have no native decompiler configured.

Start the web app with your platform’s launcher. Choose **REA** or **Combined**, select a local target and check **Available tools → REA → Check with REA**. A first question could be “What file format and architecture does this application use?” The agent can inspect stored evidence without launching the target.

### Setup troubleshooting

| Symptom | What to check |
| --- | --- |
| Model is not configured | Save the model name and base URL in **Model settings**. Test a model that supports tool calls. |
| REA is unavailable | Run the runtime installer from this checkout, then repeat the connection check above. A copied folder may need its runtime rebuilt. |
| REA connects but native pseudocode is unavailable | Install Ghidra or configure a supported existing engine. Check the JDK and paths under **Available tools → REA → Configure engine paths**. |
| Ghidra extraction stops on Windows | Use a shorter project path if the installer reports a Windows path-length limit. |
| Ghidra needs native components on ARM64 Linux | Follow the installer’s guidance for Ghidra’s `support/buildNatives`. |

See the [engine settings](#rea-analysis-engines-ghidra-ida-pro-rizin-jadx) for individual tools and existing installations.

## Project overview

[Browse the full screenshot gallery](OVERVIEW.md)

![Start screen with file selection and analysis backends](docs/overview/02-start-screen.png)

![Final report with severity labels for each finding](docs/overview/04-final-report.png)

## Scanning a whole project

Pass a folder instead of a file (CLI `--file C:\path\to\project`, or the web UI's
local-path box). The inventory considers all eligible text files. Each scanner then uses the file types it supports.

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
`["**/*.php"]`. Ask for the whole project to leave the scope open, or specify a folder to narrow it. Check the tool results for the files each scanner actually processed.
A glob without `/` (such as `*.py`) matches at any depth. Findings are reported
as `file <path> | line <n> | ...`, followed by severity totals and the files with
the most findings (40 findings per scanner are shown).

## Scanner MCP server

The CLI and web UI share a local scanner service.

```text
LangChain agent -> scanner MCP client -> one local stdio server
                                         |- run_semgrep
                                         |- run_ruff
                                         |- run_lizard
                                         |- run_cppcheck
                                         `- list_files (project folders)
```

`static` uses the scanner MCP provider, `rea` uses REA, and `combined` makes both
providers available. The four existing scanner names, language selection,
presets, local Semgrep rules, approval behavior, and report formatting remain.

- `scanner_core.py` contains framework-independent execution/parsing and returns
  `ScanReport`/`Finding` objects. It imports neither LangChain nor MCP.
- `scanner_mcp_server.py` exposes four scanners and a file listing tool.
  Results include structured findings and a formatted report.
- `scanner_mcp_client.py` holds one session for a CLI analysis or web chat turn.
  It supplies the fixed target. For folders the model can use `list_repo_files`
  and relative `paths`. Semgrep also accepts a preset or custom rule.
- `tools/` now contains client schemas, metadata, and async MCP proxies. It does
  not run scanner executables. A missing MCP session is an error, not a direct
  execution fallback.
- Single-file deadlines are 60 seconds, or 120 seconds for Semgrep. Project scans allow 300 seconds, or 600 seconds for Semgrep.
  Client request deadlines include cleanup headroom, and calls are serialized
  so queued operations cannot consume another scanner's deadline.
- A stdio supervisor owns the server process and descendants. On Windows,
  transport timeout/cancellation stops the server's Job Object and confirms
  shutdown; a broken connection is not silently reused. Per-scan deadlines can
  return an error while leaving the server usable.

See [Check the scanners without a model](#check-the-scanners-without-a-model) for the connection commands.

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
locations instead of inventing an explanation. The agent receives up to 15 entries per scanner for a single file and 40 for a folder. The summary can report a larger total.

The default analysis budget is 12 rounds for Static and 20 for REA or Combined. Skill lookups have a separate allowance. Set `--max-tool-rounds N` for another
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
.\.venv\Scripts\python.exe agent.py --file .\semgrep_test_eval.py --semgrep-config .\semgrep-rules\python\lang\security\audit\eval-detected.yaml
```

Selection order is an approved custom YAML rule, then `--semgrep-config`, then
the selected remote preset. Local configuration is injected through runtime
configuration, keeping scanner target/rules paths out of model-facing schemas.

## Web chat UI

Follow the [Windows](#setup-on-windows) or [Linux](#setup-on-linux) instructions, then [configure your first review](#first-review). Tool calls appear as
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
an update), a banner at the top of the page says so and asks you to restart the app. Save any conversations you need before restarting your platform’s launcher.

### Long runs, context handoff, and model quirks

- A chat turn allows 12 analysis rounds in Static and 20 in REA or Combined. The CLI's `--max-tool-rounds`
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

Follow [REA setup](#rea-setup) to install and verify the provider. Use
`--backend rea` for read-only inspection or `--backend combined` to also
offer compatible source scanners. Both use the same model settings as Static.
For example, after replacing the example paths with your own files, run either
command in PowerShell.

```powershell
.\.venv\Scripts\python.exe agent.py --backend rea --file "C:\path\to\application.exe"
.\.venv\Scripts\python.exe agent.py --backend combined --file "C:\path\to\application.js"
```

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
Direct tools hide the target path. Generic catalog calls can include path arguments. The adapter checks primary target path
fields against the selected file or application directory (including resolved
symlinks); the system prompt also directs the model to that target. This differs
from the static scanners' injected target path.

The existing `--debug`, `--output`, and `--prompt` options work in all modes.
REA call inputs and results use `rea_call_tool_raw.log` and
`rea_call_tool_formatted.log` under the selected debug directory.

### Manual setup on Linux

For a manual installation run the following steps from the project folder. Step 1 is sufficient for static analysis. Step 2 adds REA, and step 3 adds optional engines.

1. Python environment and scanners:

   ```bash
   python3 -m venv .venv
   .venv/bin/python -m pip install -r requirements.txt
   ```

2. REA. Install Node.js 22 (for example from nodejs.org or your package
   manager), then install the pinned REA package into `.rea-runtime`. The app
   uses `.rea-runtime/node_modules/rea-agents/scripts/rea.mjs` and the system
   `node` when `.rea-runtime` has no Node of its own:

   ```bash
   npm install --prefix .rea-runtime --save-exact --no-audit --no-fund rea-agents@6.8.0
   .venv/bin/python rea_backend.py --list-tools     # checks that REA starts
   ```

3. Engines (optional, for decompiling and APKs). Install a full JDK 21+ (for
   example `sudo apt install openjdk-21-jdk`), then:

   - Unpack Ghidra 12.1.x from the
     [official releases](https://github.com/NationalSecurityAgency/ghidra/releases)
     into `.rea-engines/`, so that `.rea-engines/ghidra_12.1.x_PUBLIC/` exists.
   - Put `jadx-headless-mcp-0.7.1-all.jar` from the
     [jadx-headless-mcp releases](https://github.com/1013503897/jadx-headless-mcp/releases/tag/v0.7.1)
     into `.rea-engines/jadx/`.
   - Optional Rizin installations are detected on `PATH`.

   Engines in `.rea-engines` are found automatically. For other locations, set
   `GHIDRA_INSTALL_DIR`, `REA_JADX_MCP_JAR` and `JAVA_HOME` in the web UI
   (Available tools → REA → Configure engine paths) or in `rea_engines.txt`.
   Check the result with `.venv/bin/python rea_engines.py`.

Start the web UI with `bash start_ui.sh` or `.venv/bin/python web_app.py --open`.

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

### Engine installation options

Use [REA setup](#rea-setup) for the platform commands. On Windows with REA
already installed, **Available tools → REA → Install Ghidra + JADX** also runs
the installer. Linux users should use `bash setup_linux.sh --engines`.

The Windows installer estimates about 590 MB for both engines and another
200 MB if it needs a portable JDK. It checks downloaded engine archives
against the expected SHA-256 digests.

Additional Windows PowerShell options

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
line with `.\.venv\Scripts\python.exe rea_engines.py` (Linux:
`.venv/bin/python rea_engines.py`).

The read-only filter is unchanged: decompiling and querying are allowed, while
renaming, commenting, running the target (Frida, GDB, process capture), raw
Rizin commands, and whole-binary `decompile_all` exports stay blocked.

## Testing

From the repository root, run the regression suite with the project interpreter.
Some integration tests depend on installed tools, engines or OS permissions.

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -v
```

```bash
.venv/bin/python -B -m unittest discover -s tests -v
```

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
