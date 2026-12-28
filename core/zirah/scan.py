"""The scan pipeline for one target.

``load target -> hash manifest -> run analyzers concurrently -> dedupe -> score -> ScanResult``

An analyzer that crashes (or breaks its contract) is recorded in :attr:`Scan.failures` and the
scan goes on with the others; callers decide how to report an incomplete scan.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from zirah import boundary
from zirah.analyzers import bundle_files
from zirah.analyzers.base import Analyzer, AnalyzerError, ScanContext, discover_analyzers
from zirah.analyzers.bundle_files import FileCheck, check_files
from zirah.analyzers.common import (
    HIDDEN_SNIPPET,
    OUTPUT_PREFIX,
    fields_over_limit,
    redact_target,
    rule_finding,
)
from zirah.coverage import bundle_coverage, long_texts, manifest_coverage
from zirah.discover import DiscoveredServer
from zirah.egress import remote_label
from zirah.judge import Judge
from zirah.llm.base import LlmClient, LlmError
from zirah.loaders import Loaded, LoaderError, load_static
from zirah.loaders.bundle import SUFFIXES, Bundle, is_bundle, load_bundle
from zirah.loaders.http import HttpTransportName, load_http
from zirah.loaders.stdio import load_stdio
from zirah.masking import Masker, bundled_secret_rules
from zirah.models import (
    BundleInfo,
    Engine,
    Finding,
    Manifest,
    Module,
    ScanResult,
    ScanSession,
    TargetKind,
)
from zirah.report.common import escape_text
from zirah.rulepack import RulePack, load_rulepack
from zirah.scoring import NOTHING_INSPECTED, Score, score

MAX_WORKERS = 8
"""Upper bound on analyzers running at the same time."""

_URL = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)

Clock = Callable[[], datetime]


def utc_now() -> datetime:
    return datetime.now(UTC)


class ScanError(Exception):
    """The scan could not run at all (as opposed to one analyzer failing)."""


@dataclass(frozen=True, slots=True)
class AnalyzerFailure:
    analyzer: str
    error: str
    """What stopped it. For an unexpected error only its kind and place, e.g. ``ValueError at
    scoring.py:120``, because its message can quote the scanned text."""


@dataclass(frozen=True, slots=True)
class Scan:
    """A finished scan: the contract result plus what reports need to explain it."""

    result: ScanResult
    manifest: Manifest
    """The scanned manifest with its secrets masked, for showing names in reports."""
    score: Score
    failures: tuple[AnalyzerFailure, ...] = ()
    references: tuple[tuple[str, tuple[str, ...]], ...] = ()
    """The links of each rule that fired and has any: ``(rule id, links)``, sorted by id. They
    come from the rule pack, never from the scanned server."""

    @property
    def complete(self) -> bool:
        """Whether every check ran on everything it is made for. An incomplete scan may miss
        findings. Areas Zirah has no check for do not count; the coverage names them."""
        return not self.failures and not self.result.incomplete_gaps


def target_kind(target: str, args: Sequence[str] = ()) -> TargetKind:
    """How ``target`` will be loaded: a URL is remote, an existing file (or any ``.json``,
    ``.mcpb`` or ``.dxt`` path) is read from disk, and anything else is a command to run
    over stdio."""
    if _URL.match(target):
        return TargetKind.HTTP
    path = Path(target)
    if not args and (path.is_file() or path.suffix.lower() in (".json", *SUFFIXES)):
        return TargetKind.STATIC
    return TargetKind.STDIO


def load_target(
    target: str,
    args: Sequence[str] = (),
    *,
    allow_exec: bool = False,
    transport: HttpTransportName = "auto",
) -> Loaded:
    """Load ``target`` (see :func:`target_kind`). A stdio command only runs with
    ``allow_exec``; extra ``args`` are passed to it. ``transport`` picks the HTTP transport
    for URLs."""
    kind = target_kind(target, args)
    if kind is TargetKind.HTTP:
        if args:
            label = remote_label(target)
            raise LoaderError(f"{label}: extra arguments only apply to stdio commands")
        return load_http(target, transport=transport)
    if kind is TargetKind.STATIC:
        path = Path(target)
        return load_bundle(path) if is_bundle(path) else load_static(path)
    return load_stdio(target, args, allow_exec=allow_exec)


def scan(
    target: str,
    args: Sequence[str] = (),
    *,
    allow_exec: bool = False,
    transport: HttpTransportName = "auto",
    rules: RulePack | None = None,
    analyzers: Sequence[type[Analyzer]] | None = None,
    clock: Clock = utc_now,
    llm: LlmClient | None = None,
) -> Scan:
    """Load and scan ``target``. Raises :class:`LoaderError` when it cannot be loaded."""
    started_at = clock()
    loaded = load_target(target, args, allow_exec=allow_exec, transport=transport)
    return scan_loaded(
        loaded, rules=rules, analyzers=analyzers, clock=clock, started_at=started_at, llm=llm
    )


def scan_loaded(
    loaded: Loaded,
    *,
    rules: RulePack | None = None,
    analyzers: Sequence[type[Analyzer]] | None = None,
    clock: Clock = utc_now,
    started_at: datetime | None = None,
    llm: LlmClient | None = None,
) -> Scan:
    """Scan an already loaded target with ``analyzers`` (default: every discovered one). The
    files of an extension bundle are always checked, and the bundle is closed afterwards."""
    try:
        return _scan_loaded(loaded, rules, analyzers, clock, started_at, llm)
    finally:
        if loaded.bundle is not None:
            loaded.bundle.close()


def _scan_loaded(
    loaded: Loaded,
    rules: RulePack | None,
    analyzers: Sequence[type[Analyzer]] | None,
    clock: Clock,
    started_at: datetime | None,
    llm: LlmClient | None,
) -> Scan:
    started_at = started_at or clock()
    pack = rules if rules is not None else load_rulepack()
    classes = discover_analyzers() if analyzers is None else list(analyzers)
    if llm is None:  # LLM analyzers only run when an LLM is configured
        classes = [cls for cls in classes if cls.engine is not Engine.LLM]
    if not classes:
        raise ScanError("no analyzers to run")

    manifest_sha256 = loaded.manifest.sha256()
    masker = _masker(pack, manifest_sha256)
    judge = Judge(llm, pack, masker) if llm is not None else None
    ctx = ScanContext(
        target=loaded.target,
        rules=pack,
        llm=llm,
        judge=judge,
        texts=loaded.texts,
        masker=masker,
    )
    masked_late = llm.masked_late if llm is not None else 0
    contexts = [replace(ctx, masker=masker.copy()) for _ in classes]  # one for each thread
    with ThreadPoolExecutor(max_workers=min(len(classes), MAX_WORKERS)) as pool:
        futures = [
            pool.submit(_run, cls, loaded.manifest, own)
            for cls, own in zip(classes, contexts, strict=True)
        ]
        # Collected in submission order, so the result does not depend on thread timing.
        outcomes = [future.result() for future in futures]
    masker.learn(own.masker for own in contexts)

    llm_tried = judge is not None and any(cls.engine is Engine.LLM for cls in classes)
    llm_complete = llm_tried and not any(
        isinstance(outcome, AnalyzerFailure)
        for cls, outcome in zip(classes, outcomes, strict=True)
        if cls.engine is Engine.LLM
    )
    engines = _engines(classes, llm_complete=llm_complete)
    if not engines:
        raise ScanError("the LLM review did not finish and no other analyzer was selected")

    findings: dict[str, Finding] = {}
    failures: list[AnalyzerFailure] = []
    for cls, outcome in zip(classes, outcomes, strict=True):
        if isinstance(outcome, AnalyzerFailure):
            failures.append(outcome)
            continue
        if cls.engine is Engine.LLM and not llm_complete:
            continue  # part of a review is not reported as if it were the whole
        for finding in outcome:
            findings.setdefault(finding.id, finding)

    bundle = loaded.bundle
    checked = _check_bundle(bundle, pack, masker) if bundle is not None else None
    if isinstance(checked, AnalyzerFailure):
        failures.append(checked)
        checked = None
    for finding in checked.findings if checked is not None else ():
        findings.setdefault(finding.id, finding)

    long = long_texts(fields_over_limit(loaded.manifest, ctx))
    deduped = tuple(findings.values())
    scored = score(deduped)
    unread = bundle is not None and bundle.manifest_sha256 is None
    trust_score, grade = NOTHING_INSPECTED if unread else (scored.trust_score, scored.grade)
    result = ScanResult(
        # Secrets in the command line and the path of a URL stay out of every report.
        target=redact_target(loaded.target, masker),
        manifest_sha256=manifest_sha256,
        rulepack_version=pack.version,
        findings=deduped,
        trust_score=trust_score,
        grade=grade,
        started_at=started_at,
        finished_at=clock(),
        engines_used=engines,
        llm=judge.info(complete=llm_complete) if judge and llm_tried else None,
        score_breakdown=None if unread else scored.breakdown,
        bundle=_bundle_info(bundle) if bundle is not None else None,
        coverage=(
            bundle_coverage(bundle, checked.skipped if checked else None, long, llm=llm_tried)
            if bundle is not None
            else manifest_coverage(long)
        ),
    )
    fired = {finding.rule_id for finding in deduped}
    done = Scan(
        # Every text in the result is masked once more, so a field someone adds later is covered.
        result=masker.everything(result),
        manifest=masker.everything(loaded.manifest),
        score=masker.everything(scored),
        failures=masker.everything(tuple(failures)),
        references=tuple(
            (rule.id, rule.references)
            for rule in sorted(pack.rules, key=lambda r: r.id)
            if rule.id in fired and rule.references
        ),
    )
    if llm is not None and llm.masked_late > masked_late:
        return with_hidden_secret(done, "llm-request")
    return done


def _check_bundle(bundle: Bundle, pack: RulePack, masker: Masker) -> FileCheck | AnalyzerFailure:
    try:
        return check_files(bundle, pack, masker)
    except Exception as exc:  # like an analyzer: the rest of the report is still useful
        return AnalyzerFailure(bundle_files.NAME, _error(exc))


def _bundle_info(bundle: Bundle) -> BundleInfo:
    return BundleInfo(
        sha256=bundle.sha256,
        manifest_json_sha256=bundle.manifest_sha256,
        files=len(bundle.names) or None,
    )


def _run(
    cls: type[Analyzer], manifest: Manifest, ctx: ScanContext
) -> list[Finding] | AnalyzerFailure:
    try:
        return cls().run(manifest, ctx)
    except Exception as exc:  # one analyzer must never take the scan down
        return AnalyzerFailure(analyzer=cls.name, error=_error(exc))


def _error(exc: Exception) -> str:
    """Zirah's own errors say what went wrong. Any other message can quote the scanned text."""
    if isinstance(exc, LlmError | AnalyzerError):
        return f"{type(exc).__name__}: {exc}"
    return boundary.error_place(exc)


def _masker(pack: RulePack, manifest_sha256: str) -> Masker:
    """Masks what the secret rules of ``pack`` find. The bundled ones always take part, so a pack
    without secret rules does not turn masking off."""
    rules = {rule.id: rule for rule in (*bundled_secret_rules(), *pack.for_module(Module.D4))}
    return Masker(tuple(rules.values()), manifest_sha256)


def with_hidden_secret(outcome: Scan, where: str) -> Scan:
    """``outcome`` with a finding that says a secret only showed up when ``where`` was finished:
    the scanned text got past the first masking. The score counts it."""
    rule = load_rulepack().masking_rule("hidden_secret")
    if rule is None:  # pragma: no cover - the bundled pack has it, and a test checks that
        raise ScanError("the bundled rule pack has no rule for hidden secrets")
    finding = rule_finding(rule, f"{OUTPUT_PREFIX}/{where}", HIDDEN_SNIPPET, Engine.STATIC)
    old = outcome.result
    if finding.id in {f.id for f in old.findings}:
        return outcome
    findings = (*old.findings, finding)
    scored = score(findings)
    unread = old.score_breakdown is None
    changes: dict[str, Any] = {
        "findings": findings,
        "engines_used": (*old.engines_used, Engine.STATIC),
        "trust_score": old.trust_score if unread else scored.trust_score,
        "grade": old.grade if unread else scored.grade,
        "score_breakdown": None if unread else scored.breakdown,
    }
    links = dict(outcome.references) | ({rule.id: rule.references} if rule.references else {})
    return replace(
        outcome,
        result=ScanResult.model_validate(dict(old) | changes),
        score=scored,
        references=tuple(sorted(links.items())),
    )


def _engines(classes: Sequence[type[Analyzer]], *, llm_complete: bool) -> tuple[Engine, ...]:
    """The engines that finished: an LLM review that did not is left out."""
    used = {cls.engine: None for cls in classes}
    return tuple(engine for engine in used if engine is not Engine.LLM or llm_complete)


# --- Several targets ------------------------------------------------------------------------------

EntryStatus = Literal["scanned", "skipped", "failed", "duplicate"]


@dataclass(frozen=True, slots=True)
class SessionEntry:
    """What happened to one discovered server in a multi-target run."""

    server: DiscoveredServer
    status: EntryStatus
    scan: Scan | None = None
    message: str = ""


@dataclass(frozen=True, slots=True)
class SessionScan:
    entries: tuple[SessionEntry, ...]

    @property
    def session(self) -> ScanSession:
        return ScanSession(results=tuple(scan.result for scan in self.scans))

    @property
    def scans(self) -> tuple[Scan, ...]:
        return tuple(entry.scan for entry in self.entries if entry.scan is not None)


def scan_all(
    servers: Sequence[DiscoveredServer],
    *,
    allow_exec: bool = False,
    rules: RulePack | None = None,
    analyzers: Sequence[type[Analyzer]] | None = None,
    clock: Clock = utc_now,
    llm: LlmClient | None = None,
) -> SessionScan:
    """Scan every server once and collect the results in one ``ScanSession``.

    stdio servers are skipped unless ``allow_exec``; a server configured in several clients is
    scanned once; a server that cannot be loaded is reported as failed and the run goes on.
    """
    pack = rules if rules is not None else load_rulepack()
    masker = _masker(pack, "")
    entries: list[SessionEntry] = []
    first_seen: dict[tuple[Any, ...], str] = {}
    for server in servers:
        target = server.target()
        label = f"{server.client}/{server.name}"
        keys = (target.identity, redact_target(target, masker).identity)
        earlier = next((first_seen[k] for k in keys if k in first_seen), None)
        if earlier is not None:
            entries.append(SessionEntry(server, "duplicate", message=f"same server as {earlier}"))
            continue
        first_seen.update(dict.fromkeys(keys, label))
        if target.kind is TargetKind.STDIO and not allow_exec:
            entries.append(
                SessionEntry(server, "skipped", message="stdio server; pass --allow-exec to run it")
            )
            continue
        started_at = clock()
        try:
            if target.kind is TargetKind.STDIO:
                loaded = load_stdio(
                    target.location,
                    target.args,
                    allow_exec=True,
                    env=server.env,
                    label=escape_text(label),
                )
            else:
                loaded = load_http(
                    target.location,
                    transport=server.transport,
                    selected_by="client config (scan --all)",
                )
            outcome = scan_loaded(
                loaded, rules=pack, analyzers=analyzers, clock=clock, started_at=started_at, llm=llm
            )
        except (LoaderError, ScanError) as exc:
            entries.append(SessionEntry(server, "failed", message=masker.mask(str(exc), "error")))
            continue
        entries.append(SessionEntry(server, "scanned", scan=outcome))
    return SessionScan(tuple(entries))
