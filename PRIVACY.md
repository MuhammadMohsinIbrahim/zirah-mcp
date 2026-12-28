# Privacy

Zirah is a command-line tool that runs on your machine. It collects no data about you or your
use of it.

This page describes the code on `main`. Parts marked **not released yet** are not in 0.1.1, the
version on PyPI.

## What Zirah does not do

- **No telemetry, analytics or crash reporting.** Zirah never phones home.
- **No account and no cloud service.** There is no Zirah server that receives anything.
- **No upload path for reports.** Reports are printed or written only to the file you name
  with `-o`.

## When Zirah uses the network

Zirah only connects where you tell it to. Before the first request to each destination it
prints a notice on stderr that names the destination, what is sent and what selected it
(`--llm`, `ZIRAH_LLM`, the scan target or a client config):

| What you run | What is contacted | What is sent |
|---|---|---|
| `zirah scan server.json` | Nothing | Nothing. A static manifest is read from disk. |
| `zirah scan extension.mcpb` (or `.dxt`), not released yet | Nothing | Nothing. The bundle is read in memory. It is not unpacked to disk, and nothing in it is run. |
| `zirah scan --allow-exec <command>` | Nothing directly | Nothing. The command runs on your machine; whatever that server itself does is up to the server (see the `--allow-exec` warning). |
| `zirah scan https://…` | The URL you give | Standard MCP requests to list tools, prompts and resources, with a `zirah/<version>` User-Agent. No credentials are sent, except a user name and password that you put in the URL yourself. |
| `zirah discover` | Nothing | Nothing. It only reads local config files; see [What `zirah discover` reads](README.md#what-zirah-discover-reads). |
| `zirah scan --all` | The remote servers in your configs | The same as a URL scan, for each configured remote server. stdio servers run only with `--allow-exec`. |
| `--llm none` (the default when `ZIRAH_LLM` is not set) | Nothing | Nothing. |
| `--llm ollama[:model]` or `ZIRAH_LLM=ollama[:model]` | Your Ollama server (`OLLAMA_HOST`, default `http://localhost:11434`; it may point to another machine) | The scanned text described below. |
| `--llm openai[:model]` / `--llm anthropic[:model]`, or the same value in `ZIRAH_LLM` | Only the provider you chose | The scanned text described below, with the API key from your environment. |

## What the LLM judge sends

**The `ZIRAH_LLM` environment variable selects a provider too.** When `--llm` is not given,
Zirah uses `ZIRAH_LLM`; if it is set to `openai` or `anthropic`, every scan sends text to that
cloud provider. Leave it unset (or set it to `none`) to keep scans offline.

With an LLM selected, Zirah sends the provider the text fields of the scanned manifest
(tool, prompt and resource names, titles, descriptions and schemas, and the server
instructions) so it can classify them. It does not send the server's command line,
arguments, environment, headers or your configs. For an extension bundle it does not send the
bundled files, the commands and settings in `manifest.json`, or the translations.

**Secrets that match the D4 rules are masked before anything is sent.** On `main` each one becomes a
short code such as `<redacted:ab12>` (not released yet). 0.1.1 writes `[REDACTED:<type>]`. Nothing of
the secret is kept, no prefix and no length. The code comes from the hash of the manifest and the
place in it, not from the secret.

On `main` the finished request is masked and then checked once more (not released yet). If a secret is still in it, or if
masking fails for any reason, nothing is sent.

**Only secrets that match the D4 rules are masked.** They cover known key and token formats
(AWS, GitHub, OpenAI, Anthropic, Slack), private keys, JWTs, credentials in URLs and
values that follow a name such as `token` or `password`. A secret in any other format, or a
random value without such a name, is not recognized. It is sent as part of the manifest text,
like everything else that is not masked. Base64 and similar encodings are not decoded yet, so a
secret written that way is not masked either. The same limits apply to reports. Use
`--llm none` (the default) or a local Ollama model for manifests you would not share with a cloud
provider.

On `main` (not released yet), passwords and other values without a format of their own are masked
like this, whether or not they are reported:

- In a URL that is written correctly, the whole password is masked. So is the whole value of a query
  parameter with a name such as `token`, `key` or `password`.
- After a name such as `password`, `token`, `secret` or `api_key` and a `:` or `=`, a value is
  masked if it has 8 or more characters, with at least one letter and one digit. A value ends at a
  space or a quote. Signs such as a comma or a full stop at its end do not count.
  Shorter values, and values with only letters or only digits, are not masked.

API keys for the providers are read only from the environment, sent only to the matching
provider, and never logged or written to reports.

## Local files

- Zirah reads the files you scan, the MCP client configs listed in the README (for
  `discover` and `scan --all`), and your approved-servers list if you have one.
- It writes only the report file you ask for with `-o`.
- Values of environment variables and headers in your configs are never shown. Arguments, server
  names and the names of variables and headers are masked with the secret rules.
- A server you scan gets only fixed protocol messages, the same ones for every server. They hold
  nothing from your configs, your environment or another server. A local server that you start
  with `--allow-exec` is a normal program on your machine. It gets the environment of your shell
  and the variables its config sets, as it does when a client starts it.
- The URL of a remote server is shown and saved as `scheme://host[:port]` and a short hash of
  its path and query, for example `https://mcp.example.com path#1f0c9a`. The path, the query
  and any user name or password never appear in reports, notices or error messages.

Questions or concerns: open an issue, or report a security problem privately as described in
[SECURITY.md](SECURITY.md).
