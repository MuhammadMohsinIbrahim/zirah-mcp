# ADR 0001: Incomplete scans of extension bundles

Date: 2026-12-26. Status: accepted.

## Context

An extension bundle can hold files that Zirah does not check: files over a size limit, encrypted
files, archives inside the bundle. It also has parts that Zirah has no check for yet, such as what
the server code does. A report without findings must not hide either of these.

`zirah scan` already exits with 2 when an analyzer fails or the LLM review does not finish, because
such a scan is incomplete.

## Decision

- Every bundle report has a coverage list. Each area is `inspected`, `partial` or `not_inspected`,
  with a reason code for each gap.
- A gap caused by the bundle or by a limit makes the scan incomplete, and the exit code is 2. The
  codes are `size_limit`, `entry_limit`, `time_limit`, `encrypted`, `unsupported_compression`,
  `unsupported_format`, `nested_archive` and `unreadable`.
- An archive in zip64 format is not inspected (`unsupported_format`). Some tools write this format
  for small files too, so it is not treated as an attack. When nothing could be inspected, the
  trust score is 0 and the grade F, so a program that reads only the grade does not trust it.
- `not_supported_yet` is for parts Zirah has no check for. It is always listed, but it does not
  change the exit code.
- An archive that programs could read in different ways is refused. There is no report, and the exit
  code is 2.

## Why

The meaning of 2 stays the same: the scan did not cover what it should have. A new exit code would
break CI jobs that already treat 2 as "do not trust this result". Programs that need the cause can
read the reason code in the JSON or SARIF report.

If `not_supported_yet` also gave 2, every bundle would fail in CI, and people would learn to ignore
the code.

## Consequences

- A bundle with a zip file inside it fails in CI until Zirah can look inside, or someone accepts it.
- Reason codes are part of the report format. New ones can be added. Old ones keep their meaning.
- Scans of other targets have a coverage list only when a text was too long for some rules to read in
  full (`size_limit`, exit code 2). An empty list means that no statement was made.
