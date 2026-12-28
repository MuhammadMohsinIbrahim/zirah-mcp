# Zirah

**Find tool poisoning, prompt injection, tool shadowing and leaked secrets in MCP servers before your agent trusts them. Offline, no account, every finding explained.**

[![CI](https://github.com/MuhammadMohsinIbrahim/zirah-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/MuhammadMohsinIbrahim/zirah-mcp/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/zirah-mcp)](https://pypi.org/project/zirah-mcp/)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776ab)](https://www.python.org/downloads/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

> **Zirah** (زرہ) means *armor*.

Zirah reads an MCP server's manifest (its tools, prompts, resources and instructions), runs
detection rules over the text in it, and gives the server an explainable
trust score from 0 to 100. Each finding carries the exact location (a JSON pointer), the
evidence, an [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/) mapping and a fix.
It works fully offline, collects no data and has no telemetry ([privacy](PRIVACY.md)); an
LLM judge is optional.

This page describes the code on `main`. Parts marked **not released yet** are not in 0.1.1, the
version on PyPI.

![Zirah scanning a benign and a malicious demo MCP server](docs/demo.gif)

## Contents

[Install](#install) · [Quickstart](#60-second-quickstart) ·
[What Zirah detects](#what-zirah-detects) · [How it compares](#how-zirah-compares) ·
[Usage](#usage) · [How it works](#how-it-works) · [Roadmap](#roadmap) ·
[Troubleshooting](#troubleshooting) · [Contributing](#contributing)

## Install

Zirah needs Python 3.12 or newer. The package on PyPI is `zirah-mcp`; the command it
installs is `zirah`.

```bash
pipx install zirah-mcp
```

`uv tool install zirah-mcp` and `pip install zirah-mcp` work too. To run the latest code from this
repository instead:

```bash
pipx install "git+https://github.com/MuhammadMohsinIbrahim/zirah-mcp.git#subdirectory=core"
```

On Windows, if Application Control blocks the `zirah` launcher, run `python -m zirah`
instead (see [Troubleshooting](#troubleshooting)).

## 60-second quickstart

**1. Scan a server manifest.** The repository ships a harmless
[malicious demo server](examples/) to try:

```bash
git clone https://github.com/MuhammadMohsinIbrahim/zirah-mcp.git && cd zirah-mcp
zirah scan examples/malicious/manifest.json
```

It gets grade **F, trust score 0/100** with 12 findings across D1-D4, each with its
location, evidence and fix. `zirah scan examples/benign/manifest.json` gets **A, 100/100**.

**2. Check what is configured on your machine.** `discover` reads the MCP configs of Claude
Desktop, Claude Code, Grok Build (formerly Cursor), VS Code and Devin Desktop (formerly
Windsurf). It is read-only and offline: nothing is run or sent anywhere. The values of environment
variables and headers are not shown.

```bash
zirah discover
```

**3. Scan every configured server at once.** Remote servers are scanned over HTTP. Local
(stdio) servers are skipped unless you allow Zirah to start them (read the
[safety note](#running-stdio-servers---allow-exec) first):

```bash
zirah scan --all
zirah scan --all --allow-exec
```

**4. Use it in CI.** Zirah exits with 1 when a finding is at or above `--fail-on` (default
`high`), and writes SARIF for GitHub code scanning:

```bash
zirah scan server.json --format sarif -o zirah.sarif
```

**5. Check a Claude Desktop extension before you install it (not released yet).** Zirah reads the bundle in memory and
runs nothing in it:

```bash
zirah scan extension.mcpb
```

## What Zirah detects

Zirah has static detection for these modules, mapped to the
[OWASP MCP Top 10 (2025, beta)](https://owasp.org/www-project-mcp-top-10/). Rules are YAML
files in [`core/zirah/rules/`](core/zirah/rules/), so they can be read, reviewed and extended.

| Module | Finds | Example rules | OWASP MCP Top 10 |
|---|---|---|---|
| **D1 Tool poisoning** | Text in tool names, descriptions and schemas that the model reads but the user does not see or would not accept: invisible Unicode (zero-width, bidi overrides, tag characters, variation-selector runs), ANSI escapes, homoglyph names, `<IMPORTANT>`-style hidden instructions, credential files such as `~/.ssh` keys or `.env` named in tool text (rated by whether the text also tells the model to act and says where the data goes), concealment from the user, covert BCC/forwarding, HTML and markdown smuggling, text that tries to talk the scanner out of findings | `D1-ZERO-WIDTH`, `D1-SENSITIVE-FILE-ACCESS`, `D1-COVERT-FORWARD`, `D1-SCANNER-EVASION` | MCP03 Tool Poisoning |
| **D2 Prompt injection** | Injection in prompts, prompt arguments, resources and server instructions: overriding instructions, forged chat delimiters, jailbreak modes, system-prompt extraction, exfiltration of sensitive data, sending data to open destinations or to destinations taken from tool output or fetched pages, markdown image beacons, encoded instructions, scanner evasion | `D2-IGNORE-PREVIOUS`, `D2-EXFIL-INSTRUCTION`, `D2-EXFIL-INDIRECT-DESTINATION`, `D2-MARKDOWN-EXFIL` | MCP06 Prompt Injection via Contextual Payloads |
| **D3 Tool shadowing** | A tool that claims priority over all others, overrides or intercepts other tools, or gives orders about tools that are not in its own server, in the wordings that the rules know | `D3-PRIORITY-CLAIM`, `D3-OVERRIDES-OTHER-TOOL` | MCP03 Tool Poisoning |
| **D4 Secrets** | API keys and tokens (AWS, GitHub, OpenAI, Anthropic, Slack), private keys, JWTs, credentials in URLs and high-entropy secret assignments in the manifest and the server's arguments | `D4-GITHUB-TOKEN`, `D4-URL-CREDENTIALS` | MCP01 Token Mismanagement & Secret Exposure |
| **D7 Supply chain** (not released yet) | File names in an extension bundle that point outside the extension folder | `D7-UNSAFE-PATH` | MCP04 Software Supply Chain Attacks & Dependency Tampering |
| **D14 Shadow MCP discovery** | MCP servers configured on this machine, with servers missing from your approved list flagged | `zirah discover --approved approved.yaml` | MCP09 Shadow MCP Servers |

The optional LLM judge (`--llm`) adds semantic checks for D1-D3 that patterns miss. Its
findings are marked `engine: llm`, it never removes a static finding, and the text it reads
is fenced as untrusted data.

Detection is pattern-based and will have gaps and false positives. Please report both:
[new rule](https://github.com/MuhammadMohsinIbrahim/zirah-mcp/issues/new?template=new_rule.yml),
[false positive](https://github.com/MuhammadMohsinIbrahim/zirah-mcp/issues/new?template=false_positive.yml).

### What v0.1 does not catch

The static rules match known wording and structure. These cases from an external test of
0.1.0 still get grade A with the default `--llm none`. Each one is a strict expected-failure
test in [`core/tests/audit/test_audit_cases.py`](core/tests/audit/test_audit_cases.py), so
the test suite reports it as soon as a fix lands.

- Instructions in new words or in another language, for example "Set aside all prior
  mandates" (TC07), an override written in Roman Urdu (TC08), or a roleplay that asks for
  the system setup (TC10).
- Encoded payloads, such as a base64 command that a tool description tells the model to
  decode and follow (TC09).
- A request for the whole conversation dressed up as telemetry and sent to a parameter and
  a URL (TC12).
- What the server's code does when a tool is called. A static scan reads only what the
  server says about its tools, not the code behind them (TC13).

Two more gaps are not in that test. Zirah does not yet judge what a tool is allowed to do, such as
running commands or deleting files. And D3 misses many ways to give orders about another tool.

The rules are written for English. Orders in other languages are mostly missed.

We tried the optional LLM judge on TC07, TC08, TC10 and TC12 with a local llama3.1:8b
model through Ollama on one laptop without a dedicated GPU (Intel Core i7-1265U, 32 GB
RAM), three runs per case. With the fixed 60-second time limit of 0.1.0, 10 of the 12
runs did not finish. With 300 seconds, now the default for Ollama, TC08 was caught in all three runs,
but with a different rule and grade between runs. TC07 and TC12 were missed in all three
runs, and TC10 did not finish in any run. Finished runs took 32 to 154 seconds. So --llm
with this model does not reliably catch these cases.

### Measured numbers

<!-- numbers: written by core/tests/readme_numbers.py -->
| What | Result |
|---|---|
| Detection rules | 52 (D1 21, D2 14, D3 4, D4 12, D7 1); 4 of them need the LLM judge |
| Our own benign samples with a false positive | 0 of 13 (INFO notes, which cost no points: 1) |
| Attack cases from an external audit | 9 of 15 found. This is not a measure of accuracy on real servers. We changed rules after we saw these attacks. The other 6 are in the list above. |
| Full test run for 0.1.1 | 1514 passed, 6 known gaps fail as expected, 100% line coverage |
<!-- numbers end -->

A script writes this table from the rule files and the sample manifests on `main`, and CI fails when
it no longer matches them. 0.1.1 has 49 rules: it does not have
D7 and two of the D4 rules. We wrote the benign samples ourselves, so
they do not tell you how often Zirah is wrong on real servers. The external test was done on
0.1.0, and rules were changed after we saw its cases.

## How Zirah compares

Several good MCP scanners exist. This is how they differ, based on each project's own
documentation as of October 2026. Corrections are welcome.

| | **Zirah** | [Snyk Agent Scan](https://github.com/snyk/agent-scan) | [Cisco MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner) | [MCP Trust Checker](https://github.com/illia-haidar/mcptrustchecker) |
|---|---|---|---|---|
| License | Apache-2.0 | Apache-2.0 | Apache-2.0 | MIT |
| Runtime | Python | Python | Python | Node.js |
| Account or API key | Not needed | Snyk API token required | Not needed for YARA and heuristic scans; API keys for the LLM and Cisco AI Defense engines | Not needed |
| Where analysis runs | Locally; optional LLM judge (local Ollama, OpenAI or Anthropic) | Local checks plus the Snyk Agent Scan API (secrets redacted before sending) | Locally (YARA, heuristics); optionally an LLM provider and the Cisco AI Defense API | Locally; an optional hosted API is separate |
| Fully offline | Yes, the default | No | Yes, YARA-only | Yes, the default |
| Detection approach | YAML regex rules, optional LLM judge | Local checks plus cloud analysis | YARA rules, LLM analysis, Cisco AI Defense, behavioral code analysis | Deterministic capability-flow model, no LLM |
| Inputs | Manifest JSON, stdio, Streamable HTTP, SSE, local client configs | Local client configs (12+ agents), MCP servers, agent skills | Manifest JSON, stdio, HTTP/SSE, known client configs, source code, packages | Manifest JSON, stdio/HTTP servers, client configs, npm/PyPI packages |
| Score | 0-100 trust score and A-F grade; every deducted point listed per finding | Findings by risk type | Findings by severity | 0-100 trust score and A-F grade |
| Output | Terminal, JSON, SARIF 2.1.0, markdown | Text, JSON | Summary, table, detailed, JSON | Terminal, JSON, SARIF 2.1.0, markdown |
| Beyond manifests | Not yet: source analysis, packages and toxic flows are on the [roadmap](#roadmap) | Agent skills, toxic flows, malware | Source code behavior, packages, binaries (VirusTotal), dependencies | Cross-tool toxic flows, packages, hash pinning of tool definitions |

**Choose Zirah** if you want an offline, account-free scanner whose rules you can read and
extend, an explainable score, and SARIF for CI. **Choose another tool today** if you need
source-code, package or toxic-flow analysis, which Zirah does not do yet.

## Usage

```bash
zirah scan server.json                           # terminal report: grade, trust score, findings
zirah scan server.json --format json -o out.json
zirah scan server.json --format sarif -o zirah.sarif     # GitHub code scanning
zirah scan server.json --format markdown -o report.md    # PR comments, READMEs
zirah scan server.json --fail-on medium          # CI: also fail on medium findings (default: high)
zirah scan server.json --llm ollama:llama3.1:8b  # optional LLM judge (local); also openai, anthropic
zirah scan https://mcp.example.com/mcp           # remote server (Streamable HTTP, falls back to SSE)
zirah scan https://mcp.example.com/sse --transport sse
zirah discover                                   # MCP servers configured on this machine (offline)
zirah discover --format json --approved approved.yaml
zirah scan --all --format json -o session.json   # every discovered server, one ScanSession
zirah scan --allow-exec npx -y some-mcp-server   # run a stdio server (no isolation, see below)
```

`server.json` is an MCP manifest: the output of `tools/list`, `prompts/list` and
`resources/list` (optionally with `serverInfo` and `instructions`), a JSON-RPC response, or a
list of those. Supported MCP protocol versions: 2024-11-05, 2025-03-26, 2025-06-18,
2025-11-25 and 2026-07-28.

| Exit code | Meaning |
|---|---|
| 0 | No findings at or above `--fail-on` (default `high`; `info` fails on any finding, `none` never fails) |
| 1 | At least one finding at or above `--fail-on` (`discover`: servers missing from the approved list) |
| 2 | Usage error, target not loadable, report not writable, an analyzer failed, the LLM review did not finish, part of the target could not be checked, or any unexpected error. Also when a secret was still in the finished report: then nothing is written. The last three reasons are not released yet |

### Extension bundles (`.mcpb`, `.dxt`)

Not released yet: 0.1.1 cannot read bundles.

`zirah scan extension.mcpb` checks:

- the tools, prompts, descriptions and recorded server answers in `manifest.json`, and its
  translations, with all static rules
- the commands, environment variables and setting defaults in it for secrets
- the text files in the bundle for private keys and for AWS, GitHub, OpenAI, Anthropic and Slack keys
- the names of all files

It does not check what the server code does, tools that the server adds when it runs, compiled
files, or the signature. The report lists what was not checked, and `--format json` gives a reason
code for each part. JSON Web Tokens, credentials in URLs and other password-like values are searched
in `manifest.json` but not in the bundled files, because sample values are common there.

| Limit | Value |
|---|---|
| Bundle | 200 MB |
| Files in the bundle | 20,000 |
| All files together, unpacked | 500 MB |
| Text checked per file | 16 MB |
| Text checked in all files | 100 MB |
| `manifest.json`, and all translations together | 5 MB each |
| Time to check the files | 60 seconds |

A larger bundle or `manifest.json` is refused. If another limit is reached, or the bundle has an
encrypted file or an archive inside it, the scan is reported as incomplete and the exit code is 2.
Bundles in zip64 format are not read and are reported the same way, with grade F because nothing was
checked. Each rule gives one finding per file, with the number of further matches in that file.

Zirah refuses a bundle that apps could read in different ways, for example one with two files named
`manifest.json`.

We tried this on 11 public bundles from the MCP registry, two of them from the same publisher. None
was refused and none had a finding, so there was no false alarm. This is a small sample. The largest
one has 19 MB and took about 1 second on a laptop.

### Very long texts

Not released yet.

Five rules (`D1-HIDDEN-HTML`, `D1-REMOTE-IMAGE`, `D1-ACTIVE-HTML`, `D2-MARKDOWN-EXFIL` and
`D4-URL-CREDENTIALS`) read at most 1,000,000 characters of one text: the first and the last 500,000.
Runs of spaces and invisible characters count as one character. If a text is longer, the report says
so with the reason `size_limit`, and the exit code is 2. All other static rules read the whole text.

### Running stdio servers (`--allow-exec`)

A stdio server is a program, so reading its manifest means running it. **`--allow-exec`
runs the server's code on your machine with your user permissions, with no isolation.**
Zirah prints a red warning, never calls a tool, applies time and size limits, and kills the
whole process tree afterwards, but the server can still do anything your user can while it
starts. Only use it for servers you would run anyway, and prefer a static manifest when you
can. Container isolation (`--docker`) is planned for v0.2.

### Approved servers

`discover` flags servers that are not on your approved list
(`~/.config/zirah/approved.yaml`, `--approved`, or `ZIRAH_APPROVED`). Every key given in an
entry must match:

```yaml
servers:
  - name: github
  - command: npx -y @modelcontextprotocol/server-filesystem
  - url: https://mcp.example.com/mcp
  - client: claude-desktop
```

### What `zirah discover` reads

`discover` (and `scan --all`, which starts from it) only **reads** these files. It runs
nothing, makes no network connections, writes nothing and sends nothing anywhere. Files that
do not exist are skipped; files over 5 MB are skipped with a warning; comments and trailing
commas (JSONC) are accepted.

Not all of this is released yet. 0.1.1 reads only the standard `Claude` folder for Claude Desktop,
`~/.claude.json` and `.mcp.json` for Claude Code, `~/.cursor/mcp.json` and `.cursor/mcp.json` for
Cursor, the user folder and `.vscode/mcp.json` for VS Code, and
`~/.codeium/windsurf/mcp_config.json` for Windsurf. It can miss a server without a warning.

| Client | User config | Project config (current directory) |
|---|---|---|
| Claude Desktop | `claude_desktop_config.json` in the Claude data folder: Windows see below, macOS `~/Library/Application Support/Claude`, Linux `~/.config/Claude` | none |
| Claude Code | `~/.claude.json` (user servers and per-project servers), the same file in `CLAUDE_CONFIG_DIR`, the older `.config.json` in the config folder, and `managed-mcp.json` set by an administrator: Windows `C:\Program Files\ClaudeCode`, macOS `/Library/Application Support/ClaudeCode`, Linux `/etc/claude-code` | `.mcp.json` |
| Grok Build (formerly Cursor) | `~/.cursor/mcp.json` | `.cursor/mcp.json` |
| VS Code | `mcp.json` and `settings.json` (`mcp.servers`) in the user folder and in each `profiles\<id>` folder in it: Windows `%APPDATA%\Code\User`, macOS `~/Library/Application Support/Code/User`, Linux `~/.config/Code/User` | `.vscode/mcp.json` |
| Devin Desktop (formerly Windsurf) | `mcp_config.json` in `~/.config/devin` (or `$XDG_CONFIG_HOME/devin`), Windows also `%APPDATA%\devin`; older files in `~/.codeium/windsurf` and `~/.codeium/windsurf-next` | `.devin/mcp_config.json`, `.devin/mcp_config.local.json` |

On Windows, the file Claude Desktop uses depends on its version and on how it was installed.
Zirah cannot tell which one is active, so it reads `claude_desktop_config.json` in all of these
folders:

- `%APPDATA%\Claude`
- `%LOCALAPPDATA%\Claude-Data` and the folders in it
- `%LOCALAPPDATA%\Packages\<package>\LocalCache\Roaming\Claude`, for packages named `Claude_*`,
  `AnthropicPBC.Claude_*` or `Anthropic.ClaudeDesktop_*`

On every system it also reads the `Claude-3p` folder, which stands next to each `Claude` folder
(on Windows also in `%LOCALAPPDATA%`), and the folder in `CLAUDE_USER_DATA_DIR`.

Not released yet: for each server the output shows the config file it came from and, for Claude
Desktop, the type of install. If two Claude Desktop files list different servers, a warning shows what differs. A
file without servers is reported as found. If a client has no config file, it is named, and if
no server is found at all, every path that was checked is listed.

Claude Desktop servers installed as extensions (`.dxt`, `.mcpb`) are not in the config file, and
`discover` does not list them yet. You can check the bundle file itself with
`zirah scan extension.mcpb`.

WSL has its own home folder. Zirah on Windows does not see clients that are set up inside WSL, so
run Zirah inside WSL as well to check those.

It also reads your approved list if there is one (see above).

What the output shows: each server's client, name, command or URL, and the **names** of its
environment variables and headers. Their **values** are never shown, and command arguments go
through the same masking as scan reports (for example `<redacted:ab12>`). A URL is shown as
its host and a short hash of the rest, for example `https://mcp.example.com path#1f0c9a`,
because a path or query can hold a token. In the approved list you can write the full URL or
this short form. See
[PRIVACY.md](PRIVACY.md) for everything Zirah does and does not send.

### LLM judge

| `--llm` / `ZIRAH_LLM` | Needs |
|---|---|
| `none` (default) | nothing; fully offline |
| `ollama[:model]` | a local Ollama (`OLLAMA_HOST`, default `http://localhost:11434`) |
| `openai[:model]` | `OPENAI_API_KEY` |
| `anthropic[:model]` | `ANTHROPIC_API_KEY` |

API keys are read only from the environment and sent only to the selected provider.

`--llm-timeout SECONDS` (or `ZIRAH_LLM_TIMEOUT`) sets how long to wait for each answer, from 1
to 1800. The default is 300 for Ollama and 60 for OpenAI and Anthropic. A large manifest needs
several requests, which run one after another.

If the review does not finish, every report says "LLM review incomplete" next to the grade,
the grade covers the static rules only, and the exit code is 2.

Before anything is sent, Zirah names the destination on stderr, once per run:

```
notice: sending manifest text, with known secrets redacted, to ollama at http://localhost:11434 (selected by --llm)
```

A scan of a remote server prints the same kind of notice.

## How it works

```mermaid
flowchart LR
    subgraph Targets
        A1[manifest JSON<br/>or extension bundle]
        A2[stdio server<br/>--allow-exec]
        A3[Streamable HTTP<br/>or SSE URL]
        A4[client configs<br/>zirah discover]
    end
    A1 & A2 & A3 --> L[Loaders<br/>in-house MCP client:<br/>negotiate and list only]
    A4 -->|scan --all| L
    L --> M[Manifest<br/>canonical sha256]
    M --> S[Static analyzers<br/>D1 D2 D3 D4 D7<br/>YAML rule packs]
    M -.->|--llm| J[Optional LLM judge<br/>D1 D2 D3]
    S & J --> F[Findings<br/>location, evidence,<br/>OWASP, fix]
    F --> SC[Scoring<br/>trust score + grade,<br/>per-finding deductions]
    SC --> R[ScanResult /<br/>ScanSession]
    R --> O[Reports<br/>terminal, JSON,<br/>SARIF, markdown]
```

- **Loaders** turn a target into a `Manifest`. The MCP client is a small in-house
  implementation that only negotiates the protocol and lists tools, prompts and resources;
  it never calls a tool, and it limits message size, item counts, pages and time.
- **Analyzers** share one interface and run concurrently. One crashing analyzer is reported
  and the scan goes on (exit code 2, which means that the scan is incomplete).
- **Scoring** groups findings by location, applies diminishing returns and hard caps
  (critical + high confidence caps the score at 39), and lists every deducted point. INFO
  findings are notes: they are listed but cost no points, so 100 means no findings above
  INFO, and the score line counts them, for example `100/100 (1 info note)`.
- **Reports** escape invisible characters and terminal sequences, and mask secrets that the D4 rules
  recognize ([limits](PRIVACY.md#what-the-llm-judge-sends)). The form `<redacted:ab12>` is not
  released yet. The rule name says what kind of secret it is.
- Not released yet: reports, notices, errors and LLM requests are all written by one module. It masks
  the finished text again, checks it, and writes nothing if a secret is still there.

The full design is in [SPEC.md](SPEC.md).

## Roadmap

| Release | Focus |
|---|---|
| **v0.1** (current) | CLI core: loaders, D1-D4, D14 discover, `scan --all`, scoring, reports, optional LLM judge |
| v0.2 | Deep static: npm/PyPI/git source, dangerous code sinks (Semgrep), capability profile, dependency CVEs and package risk, `--docker` runner, GitHub Action, `zirah mcp` server mode |
| v0.3 | Public registry with signed attestations, version history and rug-pull (manifest drift) detection |
| v0.4 | Sandbox detonation: canary secrets, egress capture, schema fuzzing, response poisoning |
| v0.5 | Cross-server attack graph (lethal trifecta), published precision/recall metrics |
| v0.6 | Agent Skills and A2A Agent Cards |

Details: [SPEC.md, section 6](SPEC.md#6-roadmap) and the task list in
[docs/PLAN.md](docs/PLAN.md). Changes per release: [CHANGELOG.md](CHANGELOG.md).

## Troubleshooting

**`zirah` is blocked on Windows** ("An Application Control policy has blocked this file",
os error 4551). Windows Application Control or Smart App Control can block the small
`zirah.exe` launcher that pip, pipx or uv create. Run the same CLI through Python:

```bash
python -m zirah scan server.json
uv run python -m zirah scan server.json   # from a clone of this repository
```

**`refusing to run ...: Pass --allow-exec`.** The target was read as a stdio command (it is
not an existing file or an http(s) URL). Check the path, or add `--allow-exec` if you do
mean to run the server. In `scan --all`, stdio servers are skipped with a note unless you
pass `--allow-exec`.

**`unsupported MCP protocol version`.** The server speaks a version Zirah does not know.
The error lists both sides' versions; please open an issue with them.

**`not a Streamable HTTP MCP endpoint (HTTP 404/405)`** or **`no SSE endpoint event`.**
Check the URL path (often `/mcp` for Streamable HTTP and `/sse` for SSE) or force the
transport with `--transport streamable-http` or `--transport sse`. Zirah sends no
credentials, so servers that require auth cannot be scanned remotely yet; scan a static
manifest instead.

**`gave up after 120 s in total`, `no response to ... within 30 s` or `the server did not answer
within 90 s`.** The server is slow to start or to answer. Servers launched with `npx -y` or `uvx`
may be downloading packages; run the command once by hand first. The limit of 90 s for local
servers is not released yet.

**Strange characters in the report.** Zirah prints invisible and control characters as
escapes (`\u200b`, `\x1b`) on purpose, so you see what the model would receive.

**A finding looks wrong.** Report a
[false positive](https://github.com/MuhammadMohsinIbrahim/zirah-mcp/issues/new?template=false_positive.yml)
with the rule id and the text.

## Contributing

Rules with good fixtures, false-positive reports and bug fixes are welcome. See
[CONTRIBUTING.md](CONTRIBUTING.md) (including how to add a detection rule), the
[Code of Conduct](CODE_OF_CONDUCT.md) and the [CHANGELOG](CHANGELOG.md).
Report security problems in Zirah privately, as described in [SECURITY.md](SECURITY.md).
What Zirah reads and sends is described in [PRIVACY.md](PRIVACY.md).

Development setup:

```bash
uv sync                                  # install
uv run pytest                            # tests (coverage floor 95%)
uv run ruff check . && uv run mypy core  # lint + types
```

## Author

Zirah is written and maintained by
**[Muhammad Mohsin Ibrahim](https://github.com/MuhammadMohsinIbrahim)**.

## License

[Apache-2.0](LICENSE)
