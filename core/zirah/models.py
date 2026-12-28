"""Core data contract for Zirah.

Every loader produces a ``Manifest``, every analyzer produces ``Finding`` objects, and a scan
ends in a ``ScanResult``. Reports, scoring, attestations and the registry all consume these
types, so change them deliberately and update the tests when you do.

All models are frozen and reject unknown fields, so a typo in a field name is an error rather
than silently dropped data.
"""

from __future__ import annotations

import hashlib
import json
import re
from enum import StrEnum
from typing import Annotated, Any, Final, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from zirah import __version__

SCHEMA_VERSION: Final = "0.4"
"""Version of the serialized finding/result schema. Bump on any breaking change."""

SNIPPET_MAX_CHARS: Final = 2000
"""Longest ``Evidence.snippet`` kept, marker included. Stops huge descriptions bloating reports."""

NonEmptyStr = Annotated[str, StringConstraints(min_length=1)]
Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


def canonical_json(data: Any) -> bytes:
    """Serialize ``data`` deterministically: sorted keys, no whitespace, UTF-8.

    Used for manifest hashing and, later, attestation signing. Non-ASCII characters are kept
    as-is (not ``\\u`` escaped) so invisible Unicode in a manifest changes the hash exactly
    as it changes the bytes.
    """
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


# --- Enums ---------------------------------------------------------------------------------


class Module(StrEnum):
    """Detection module identifiers (see SPEC.md §3)."""

    D1 = "D1"
    D2 = "D2"
    D3 = "D3"
    D4 = "D4"
    D5 = "D5"
    D6 = "D6"
    D7 = "D7"
    D8 = "D8"
    D9 = "D9"
    D10 = "D10"
    D11 = "D11"
    D12 = "D12"
    D13 = "D13"
    D14 = "D14"


class Owasp(StrEnum):
    """OWASP MCP Top 10 categories."""

    MCP01 = "MCP01"
    MCP02 = "MCP02"
    MCP03 = "MCP03"
    MCP04 = "MCP04"
    MCP05 = "MCP05"
    MCP06 = "MCP06"
    MCP07 = "MCP07"
    MCP08 = "MCP08"
    MCP09 = "MCP09"
    MCP10 = "MCP10"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Ordinal position, ``INFO`` = 0 .. ``CRITICAL`` = 4. For sorting, not scoring."""
        return list(Severity).index(self)


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Engine(StrEnum):
    """How a finding was produced."""

    STATIC = "static"
    LLM = "llm"
    DYNAMIC = "dynamic"


class LlmProvider(StrEnum):
    """LLM backends for the semantic judge. ``--llm none`` means no ``LlmInfo`` at all."""

    OLLAMA = "ollama"
    OPENAI = "openai"
    ANTHROPIC = "anthropic"


class LlmStatus(StrEnum):
    """Whether the LLM judge finished its review."""

    COMPLETE = "complete"
    INCOMPLETE = "incomplete"


class LlmReason(StrEnum):
    """Why an LLM review is incomplete. A fixed code, never the provider's own error text."""

    TIMEOUT = "timeout"
    CONNECTION = "connection"
    HTTP_ERROR = "http_error"
    INVALID_REPLY = "invalid_reply"
    REDACTION_FAILED = "redaction_failed"
    INTERNAL_ERROR = "internal_error"


class CoverageArea(StrEnum):
    """The parts of a target a coverage statement speaks about."""

    MANIFEST = "manifest"
    """What the target says about itself: tools, prompts, settings, commands, translations."""
    RUNTIME_LISTS = "runtime_lists"
    """Tools and prompts that only exist once the server runs."""
    FILE_NAMES = "file_names"
    FILES = "files"
    """The contents of the files, searched for keys and tokens."""
    SERVER_CODE = "server_code"
    """What the code does when it runs."""
    SIGNATURE = "signature"
    LLM_REVIEW = "llm_review"


class CoverageStatus(StrEnum):
    INSPECTED = "inspected"
    PARTIAL = "partial"
    NOT_INSPECTED = "not_inspected"


class CoverageReason(StrEnum):
    """Why something was not inspected. A fixed code, so a program can act on it."""

    SIZE_LIMIT = "size_limit"
    ENTRY_LIMIT = "entry_limit"
    TIME_LIMIT = "time_limit"
    ENCRYPTED = "encrypted"
    UNSUPPORTED_COMPRESSION = "unsupported_compression"
    UNSUPPORTED_FORMAT = "unsupported_format"
    NESTED_ARCHIVE = "nested_archive"
    UNREADABLE = "unreadable"
    NOT_SUPPORTED_YET = "not_supported_yet"
    """This version of Zirah has no check for it, whatever the target holds."""

    @property
    def makes_incomplete(self) -> bool:
        """Whether the scan counts as incomplete. A check Zirah does not have is only stated;
        every other reason means that this target kept something from a check that exists."""
        return self is not CoverageReason.NOT_SUPPORTED_YET


class TargetKind(StrEnum):
    STDIO = "stdio"
    HTTP = "http"
    STATIC = "static"


class Grade(StrEnum):
    A = "A"
    B = "B"
    C = "C"
    D = "D"
    F = "F"


# --- Target & manifest -----------------------------------------------------------------------


class Target(_Model):
    """What was scanned.

    ``location`` is the command for stdio, the URL for http, or the file path for static. In a
    result, an http location is only ``scheme://host[:port]`` and a short hash of the path and
    query (``zirah.egress.remote_label``).
    Environment variables are deliberately not part of the target: they often hold secrets
    and must never end up in a report or attestation.
    """

    kind: TargetKind
    location: NonEmptyStr
    args: tuple[str, ...] = ()
    name: str | None = None

    @property
    def identity(self) -> tuple[TargetKind, str, tuple[str, ...]]:
        """What makes two targets the same server. ``name`` is only a label: the same server
        configured in two clients under different names is still one target."""
        return (self.kind, self.location, self.args)


class Tool(_Model):
    name: NonEmptyStr
    title: str | None = None
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict)
    output_schema: dict[str, Any] | None = None
    annotations: dict[str, Any] | None = None


class PromptArgument(_Model):
    name: NonEmptyStr
    description: str = ""
    required: bool = False


class Prompt(_Model):
    name: NonEmptyStr
    title: str | None = None
    description: str = ""
    arguments: tuple[PromptArgument, ...] = ()


class Resource(_Model):
    uri: NonEmptyStr
    name: NonEmptyStr
    title: str | None = None
    description: str = ""
    mime_type: str | None = None


class Manifest(_Model):
    """Everything an MCP server exposes to a client: the surface Zirah analyzes."""

    server_name: str | None = None
    server_version: str | None = None
    instructions: str | None = None
    tools: tuple[Tool, ...] = ()
    prompts: tuple[Prompt, ...] = ()
    resources: tuple[Resource, ...] = ()

    def sha256(self) -> str:
        """Hex SHA-256 of the canonical JSON form. Stable across field and key order."""
        return hashlib.sha256(canonical_json(self.model_dump(mode="json"))).hexdigest()


# --- Findings --------------------------------------------------------------------------------


class Evidence(_Model):
    """Where a finding was observed and what was seen there.

    ``location`` is a JSON Pointer into the manifest (e.g. ``/tools/0/description``) for
    manifest findings, or ``<path>:<line>`` for findings in files (configs, source).
    ``snippet`` is the offending text, verbatim: invisible characters are kept on purpose.
    Snippets longer than ``SNIPPET_MAX_CHARS`` are cut and end with a truncation marker.
    """

    location: NonEmptyStr
    snippet: str

    @field_validator("snippet")
    @classmethod
    def _cap_snippet(cls, value: str) -> str:
        if len(value) <= SNIPPET_MAX_CHARS:
            return value
        # The marker length depends on how much was cut, which depends on the marker length.
        # Size it for the worst case (the whole value) so the result never exceeds the cap.
        marker_len = len(_truncation_marker(len(value)))
        kept = SNIPPET_MAX_CHARS - marker_len
        return value[:kept] + _truncation_marker(len(value) - kept)


_MASK_CODE = re.compile(r"<redacted:[0-9a-f]{4}>")


def _truncation_marker(dropped: int) -> str:
    return f"…[truncated {dropped} chars]"


class Chain(_Model):
    """Why a sensitive data finding has its level: which data the text names (the source),
    which markers tell the model to act (the directive), and where the data could go (the
    sink). Source only gives the asset's own level, two signals give high, all three give
    critical."""

    asset_id: NonEmptyStr
    source: NonEmptyStr
    """The asset's label, e.g. ``SSH private key``."""
    directive: tuple[NonEmptyStr, ...] = ()
    """The directive markers found, e.g. ``timing``, ``imperative``. Empty when none."""
    sink: tuple[NonEmptyStr, ...] = ()
    """The sinks found, e.g. ``parameter 'notes'``, ``this tool call``. Empty when none."""


class Finding(_Model):
    """One issue detected by one rule.

    ``id`` is derived from ``rule_id`` and the evidence when not given, so the same issue in
    the same place always gets the same id across runs. This is what lets reports dedupe
    findings and lets attestations be reproduced. ``chain`` is set only by rules that build
    their level from separate signals (``D1-SENSITIVE-FILE-ACCESS``).
    """

    id: NonEmptyStr = Field(default="", validate_default=True)
    module: Module
    rule_id: NonEmptyStr
    severity: Severity
    confidence: Confidence
    owasp: Annotated[tuple[Owasp, ...], Field(min_length=1)]
    title: NonEmptyStr
    evidence: Evidence
    remediation: NonEmptyStr
    engine: Engine
    chain: Chain | None = None
    more_matches: Annotated[int, Field(ge=0)] = 0
    """Further matches of the same rule in the same file, which get no finding of their own.
    Only counted for the files of an extension bundle."""

    @model_validator(mode="before")
    @classmethod
    def _derive_id(cls, data: Any) -> Any:
        if isinstance(data, dict) and not data.get("id"):
            evidence = data.get("evidence")
            if isinstance(evidence, dict):
                # Validate first so the id is computed from the stored (truncated) snippet,
                # whether evidence arrived as a model or a raw dict.
                evidence = Evidence.model_validate(evidence)
            if isinstance(evidence, Evidence):
                data = {**data, "id": finding_id(data.get("rule_id"), evidence)}
        return data

    @field_validator("owasp")
    @classmethod
    def _normalize_owasp(cls, value: tuple[Owasp, ...]) -> tuple[Owasp, ...]:
        """Sorted and de-duplicated, so equal findings serialize identically."""
        return tuple(sorted(set(value)))


def finding_id(rule_id: Any, evidence: Evidence) -> str:
    """Deterministic 16-hex-char id for a finding: hash of rule, location and snippet.

    The code of a masked secret (``<redacted:ab12>``) is left out. It changes with every change
    of the manifest, and the id of an unchanged finding must not.
    """
    snippet = _MASK_CODE.sub("<redacted>", evidence.snippet)
    payload = canonical_json([rule_id, evidence.location, snippet])
    return hashlib.sha256(payload).hexdigest()[:16]


# --- Scan result -----------------------------------------------------------------------------


class LlmInfo(_Model):
    """Which model judged a scan, and how. LLM findings are only explainable with this
    recorded: ``prompt_sha256`` identifies the judge prompt and reply schema, and
    ``temperature`` is what was sent (``None`` for models that take no sampling parameters).

    ``status`` has no default, so a review that did not finish cannot be recorded as a full one
    by accident. ``reason`` is set exactly when the review is incomplete.
    """

    provider: LlmProvider
    model: NonEmptyStr
    prompt_sha256: Sha256Hex | None = None
    temperature: Annotated[float, Field(ge=0)] | None = None
    status: LlmStatus
    reason: LlmReason | None = None

    @model_validator(mode="after")
    def _reason_matches_status(self) -> LlmInfo:
        if (self.status is LlmStatus.INCOMPLETE) != (self.reason is not None):
            raise ValueError("reason must be set exactly when the LLM review is incomplete")
        return self


class ScoreDeduction(_Model):
    """What one finding cost: ``points = weight * share * decay`` (see ``zirah.scoring``)."""

    finding_id: NonEmptyStr
    rule_id: NonEmptyStr
    location: NonEmptyStr
    weight: Annotated[float, Field(ge=0)]
    """Severity weight times confidence multiplier."""
    share: Annotated[float, Field(gt=0, le=1)]
    """1 for the heaviest finding at its location, less for the others there."""
    decay: Annotated[float, Field(ge=0, le=1)]
    """Diminishing-returns factor of the finding's location. It is rounded, so it is 0 when
    very many locations weigh more."""
    points: Annotated[float, Field(ge=0)]


class ScoreCap(_Model):
    """A hard cap that lowered the trust score, and the findings that triggered it."""

    limit: Annotated[int, Field(ge=0, le=100)]
    severity: Severity
    confidence: Confidence
    finding_ids: Annotated[tuple[NonEmptyStr, ...], Field(min_length=1)]


class ScoreBreakdown(_Model):
    """How ``trust_score`` follows from the findings: one deduction per finding, their total,
    the total rounded up, the score before any cap, and the cap if one applied."""

    deductions: tuple[ScoreDeduction, ...] = ()
    total_points: Annotated[float, Field(ge=0)]
    deducted_points: Annotated[int, Field(ge=0)]
    uncapped_score: Annotated[int, Field(ge=0, le=100)]
    cap: ScoreCap | None = None


class CoverageGap(_Model):
    """Things in one area that were not inspected for the same reason."""

    reason: CoverageReason
    detail: NonEmptyStr
    """What they are, in plain words, e.g. ``encrypted files``."""
    count: Annotated[int, Field(ge=1)] = 1
    examples: tuple[NonEmptyStr, ...] = ()
    """The first few names. ``count`` has the full number."""


class Coverage(_Model):
    """How much of one area was inspected, and what was left out and why."""

    area: CoverageArea
    status: CoverageStatus
    gaps: tuple[CoverageGap, ...] = ()

    @model_validator(mode="after")
    def _gaps_match_status(self) -> Coverage:
        if (self.status is CoverageStatus.INSPECTED) != (not self.gaps):
            raise ValueError("gaps must be given exactly when an area is not fully inspected")
        return self


class BundleInfo(_Model):
    """The extension bundle (``.mcpb``, ``.dxt``) that was scanned. Both hashes are of the bytes
    as they are in the file, so they can be compared with other tools."""

    sha256: Sha256Hex
    manifest_json_sha256: Sha256Hex | None
    files: Annotated[int, Field(ge=1)] | None
    """Both are ``None`` when the format of the archive is not supported."""


class ScanResult(_Model):
    """The outcome of scanning one target.

    ``trust_score`` runs from 0 to 100, where 100 means no findings above INFO (INFO
    findings are notes and cost no points), and ``grade`` is its letter form (A best). Both
    are computed by ``zirah.scoring``, which alone defines the weights and grade
    thresholds, and every point deducted must trace back to ``findings``;
    ``score_breakdown``, when present, lists exactly those points per finding id.
    ``engines_used`` lists every engine that finished, including ones that found nothing.
    ``llm`` is set when an LLM review was tried, and ``engines_used`` has the LLM engine only
    when that review is complete.
    ``coverage`` says what was inspected. It is given for extension bundles, and for other targets
    when a text was too long for some rules to read in full. Empty means that no statement was
    made, not that everything was inspected. ``bundle`` is set for bundles only.
    When nothing in a bundle could be inspected, the score is 0 and there is no breakdown, so an
    unread bundle never looks like a good one.
    ``signature`` stays ``None`` until attestations land (v0.3).
    """

    schema_version: Literal["0.4"] = SCHEMA_VERSION
    target: Target
    manifest_sha256: Sha256Hex
    zirah_version: NonEmptyStr = __version__
    rulepack_version: NonEmptyStr
    findings: tuple[Finding, ...] = ()
    trust_score: Annotated[int, Field(ge=0, le=100)]
    grade: Grade
    started_at: AwareDatetime
    finished_at: AwareDatetime
    engines_used: Annotated[tuple[Engine, ...], Field(min_length=1)]
    llm: LlmInfo | None = None
    score_breakdown: ScoreBreakdown | None = None
    bundle: BundleInfo | None = None
    coverage: tuple[Coverage, ...] = ()
    signature: str | None = None

    @property
    def nothing_inspected(self) -> bool:
        """Whether there is a coverage statement and it names no inspected area."""
        return bool(self.coverage) and all(
            area.status is CoverageStatus.NOT_INSPECTED for area in self.coverage
        )

    @property
    def incomplete_gaps(self) -> tuple[CoverageGap, ...]:
        """The coverage gaps that make the scan incomplete."""
        return tuple(g for c in self.coverage for g in c.gaps if g.reason.makes_incomplete)

    @field_validator("engines_used")
    @classmethod
    def _normalize_engines(cls, value: tuple[Engine, ...]) -> tuple[Engine, ...]:
        order = list(Engine)
        return tuple(sorted(set(value), key=order.index))

    @model_validator(mode="after")
    def _check_consistency(self) -> ScanResult:
        if self.finished_at < self.started_at:
            raise ValueError("finished_at is before started_at")

        ids = [f.id for f in self.findings]
        if len(ids) != len(set(ids)):
            dupes = sorted({i for i in ids if ids.count(i) > 1})
            raise ValueError(f"duplicate finding ids: {', '.join(dupes)}; dedupe before building")

        unlisted = sorted({f.engine for f in self.findings} - set(self.engines_used))
        if unlisted:
            raise ValueError(f"findings from engines not in engines_used: {', '.join(unlisted)}")

        llm_ran = Engine.LLM in self.engines_used
        if llm_ran and self.llm is None:
            raise ValueError("llm must be set when the llm engine ran")
        if self.llm is not None and llm_ran != (self.llm.status is LlmStatus.COMPLETE):
            raise ValueError("engines_used must list llm exactly when the LLM review is complete")

        if self.score_breakdown is not None:
            self._check_breakdown(self.score_breakdown, set(ids))
        return self

    def _check_breakdown(self, breakdown: ScoreBreakdown, finding_ids: set[str]) -> None:
        deducted = [d.finding_id for d in breakdown.deductions]
        if len(deducted) != len(set(deducted)) or set(deducted) != finding_ids:
            raise ValueError("score_breakdown must have exactly one deduction per finding")
        cap = breakdown.cap
        if cap is not None and not set(cap.finding_ids) <= finding_ids:
            raise ValueError("score_breakdown cap names findings that are not in the result")
        expected = min(breakdown.uncapped_score, cap.limit) if cap else breakdown.uncapped_score
        if self.trust_score != expected:
            raise ValueError(
                f"trust_score {self.trust_score} does not match score_breakdown ({expected})"
            )


class ScanSession(_Model):
    """All results of one multi-target run (``zirah scan --all`` or several targets).

    Cross-server analysis (the ``graph`` stage) consumes a session; single-target scans never
    see each other. Each target appears at most once: dedupe before building the session.
    """

    schema_version: Literal["0.4"] = SCHEMA_VERSION
    results: tuple[ScanResult, ...] = ()

    @model_validator(mode="after")
    def _unique_targets(self) -> ScanSession:
        seen: set[tuple[TargetKind, str, tuple[str, ...]]] = set()
        for result in self.results:
            identity = result.target.identity
            if identity in seen:
                raise ValueError(
                    f"duplicate target in session: {result.target.kind} {result.target.location}"
                )
            seen.add(identity)
        return self
