# Security policy

Zirah is a security tool, so a flaw in it can put the people who rely on it at risk. Thank
you for reporting responsibly.

## Reporting a vulnerability

**Please do not open a public issue, discussion or pull request for a vulnerability.**

Report it privately through GitHub's private vulnerability reporting:

1. Go to the [Security tab](https://github.com/MuhammadMohsinIbrahim/zirah-mcp/security) of
   this repository.
2. Click **Report a vulnerability**.
3. Describe the problem, the affected version (`zirah --version`) and the steps or input
   that reproduce it. A minimal manifest or command line is ideal. Use harmless test data:
   no real secrets and no live attack infrastructure.

You can expect an acknowledgement within 7 days and a first assessment within 14 days. We
will keep you informed while a fix is prepared, agree on a disclosure date with you, and
credit you in the advisory and the CHANGELOG unless you prefer to stay anonymous.

## What counts as a vulnerability

Report privately anything that harms a person *running* Zirah, for example:

- code from a scanned target running without `--allow-exec` (static manifests, URLs,
  `discover` and `scan --all` must never execute anything)
- `--allow-exec` limits that can be escaped: a server process that survives the scan, or
  time and size limits that can be bypassed
- a secret from a manifest, a target's arguments, a client config or a server's error text that
  can be read in a report, a request to an LLM provider or an error message
- report output that can inject terminal escape sequences, markup or links into the user's
  terminal, a markdown renderer or GitHub code scanning
- network access during `discover` or with `--llm none`, or data sent anywhere the user
  did not configure
- crashes or hangs that a hostile manifest or server can trigger on purpose

## What is not a vulnerability

A malicious text that Zirah does **not** detect (a false negative) is a detection gap, not
a vulnerability in Zirah. Please open a
[new rule request](https://github.com/MuhammadMohsinIbrahim/zirah-mcp/issues/new?template=new_rule.yml)
for it, with harmless example text. If the gap is being exploited in the wild against a
real MCP server and you would rather not describe it publicly, report it privately as above.

Wrong findings on benign servers are
[false positives](https://github.com/MuhammadMohsinIbrahim/zirah-mcp/issues/new?template=false_positive.yml).

## Security principles

Zirah's own code follows these rules. Changes, reviews and reports cite them as SECURITY.md
P1, P2 and P3. Breaking one is a vulnerability, so please report it as described above.

### P1: Secret values are never shown or sent to a third party

Secrets that the D4 rules recognize are masked in everything Zirah shows, saves or sends to an LLM
provider: texts, names, locations and error messages. All output goes through one module,
`zirah/boundary.py`. It masks the finished text again and then checks it. If a secret is still
there, nothing is written or sent and the exit code is 2. Environment values and headers from MCP client
configs are never sent at all. A secret in a format the D4 rules do not know is not
recognized, as [PRIVACY.md](PRIVACY.md) explains.

### P2: Auth checks are passive and look only at metadata

Zirah does not log in to servers, try credentials or guess tokens. A check of how a server
handles authentication only looks at what the server returns to the standard requests
listed in [PRIVACY.md](PRIVACY.md).

### P3: No data leaves the machine without a visible notice

Zirah connects only where you tell it to: the URL you scan, the remote servers in your
configs with `scan --all`, and the LLM provider you choose with `--llm` or `ZIRAH_LLM`.

Before the first request to each destination, Zirah prints a notice on stderr with the
destination, what is sent and what selected it. Version 0.1.0 does not print it, so there a
provider chosen only through `ZIRAH_LLM` is not named in the output.

## Supported versions

Zirah is pre-1.0. Security fixes go into the latest release only.

| Version | Supported |
|---|---|
| latest 0.x release | yes |
| older releases | no |
