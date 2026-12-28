"""Load and validate YAML rule packs.

A rule pack is a directory with ``pack.yaml`` (holding the pack ``version``), an optional
``assets.yaml`` (the sensitive data catalog, see :class:`Catalog`) and any number of other
``*.yaml`` files, each holding a list of ``rules``. The bundled pack lives in
``zirah/rules/``; users can point Zirah at their own directory.

Every rule compiles to one regular expression at load time, whatever its ``kind``, so a broken
rule fails when the pack loads rather than in the middle of a scan.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from enum import StrEnum
from importlib.resources import as_file, files
from pathlib import Path
from typing import Annotated, Any, Literal, get_args
from urllib.parse import urlsplit

import yaml
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    StringConstraints,
    ValidationError,
    model_validator,
)

from zirah.models import Confidence, Module, Owasp, Severity

PACK_FILE = "pack.yaml"
NOT_TEXT = ("llm", "chain", "masking")
"""Kinds of rules that never match text themselves."""
MaskingCase = Literal["secret_in_name", "hidden_secret"]
ASSETS_FILE = "assets.yaml"

RuleId = Annotated[str, StringConstraints(pattern=r"^D\d{1,2}-[A-Z0-9]+(?:-[A-Z0-9]+)*$")]
NonEmptyStr = Annotated[str, StringConstraints(min_length=1)]

_CODEPOINT = re.compile(r"^U\+([0-9A-F]{4,6})$")
_CATEGORY = re.compile(r"[a-z][a-z0-9_]*")
_ASSET_ID = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
AssetId = Annotated[str, StringConstraints(pattern=rf"^{_ASSET_ID.pattern}$")]

_NOT_IN_URL = re.compile(r"""[^!-~]|[<>"\\^`{|}]""")
"""Characters no URL may hold: spaces, control and non-ASCII characters, and the ones that
could end a link in a report."""


def _reference(url: str) -> str:
    """``url`` if reports can show it as a link, else a ``ValueError``."""
    # Checked before parsing, because urlsplit drops tabs and line breaks without an error.
    if bad := _NOT_IN_URL.search(url):
        raise ValueError(f"reference has a character that is not allowed in a URL: {bad[0]!r}")
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise ValueError(f"reference must use https, got {parts.scheme or 'no scheme'!r}")
    if parts.username is not None or parts.password is not None:
        raise ValueError("reference must not hold a user name or password")
    if not parts.hostname:
        raise ValueError("reference has no host")
    return url


Reference = Annotated[str, AfterValidator(_reference)]


class RulePackError(Exception):
    """A rule pack is missing, malformed, or contains an invalid rule."""


class Surface(StrEnum):
    """The parts of a scan target a rule can look at."""

    TOOLS = "tools"
    """Tool names, titles, descriptions, schemas and annotations."""
    PROMPTS = "prompts"
    """Prompt names, titles, descriptions and arguments."""
    RESOURCES = "resources"
    """Resource URIs, names, titles, descriptions and MIME types."""
    INSTRUCTIONS = "instructions"
    """The server's ``instructions`` text."""
    SERVER = "server"
    """The server name and version."""
    TARGET = "target"
    """The target's location and arguments (not part of the manifest)."""
    FILES = "files"
    """The text of each file in an extension bundle."""
    FILE_NAMES = "file_names"
    """The name of each entry in an extension bundle, as written in the archive."""


MANIFEST_SURFACES: tuple[Surface, ...] = (
    Surface.TOOLS,
    Surface.PROMPTS,
    Surface.RESOURCES,
    Surface.INSTRUCTIONS,
    Surface.SERVER,
)
"""What a rule looks at when it does not list ``surfaces``: everything in the manifest."""


class Rule(BaseModel):
    """One detection rule.

    ``kind`` decides how ``patterns`` are read:

    - ``regex``: each entry is a Python regular expression.
    - ``keywords``: each entry is a literal phrase, matched on word boundaries.
    - ``codepoints``: each entry is ``U+XXXX`` or a range ``U+XXXX-U+YYYY``.
    - ``llm``: each entry is a category the optional LLM judge may report (``snake_case``).
      These rules never match text themselves; they give the judge's findings their id,
      severity, confidence ceiling, OWASP mapping and remediation.
    - ``masking``: each entry names a case the D4 analyzer reports itself, because no pattern
      can: ``secret_in_name`` and ``hidden_secret``. These rules never match text themselves.
    - ``chain``: each entry is an asset id from the pack's ``assets.yaml``. The rule never
      matches text itself: its analyzer builds each finding's level from source, directive
      and sink (see :class:`Catalog`). ``severity`` and ``confidence`` are the highest the
      rule can report.

    ``surfaces`` limits where the rule looks, e.g. only tool descriptions and schemas, so a
    phrase judged by two modules in different places is reported once.

    ``file_patterns`` replace ``patterns`` for the ``files`` surface, where source code makes a
    looser pattern match too much.

    ``mask_patterns`` say what to hide, in addition to what ``patterns`` report. They may match
    far too much for a report, because hiding a harmless word costs nothing and showing half a
    key does. ``mask_value`` is what the secret in such a match has to contain. ``mask_literals``
    are like ``literals``, in small letters: each match has one of them, in any case.

    ``literals`` speed up a search in files. Each match must contain at least one of them, so
    a file without any is searched for these plain strings only.

    ``max_chars`` limits how much of one text the rule reads. Of a longer text it reads the start
    and the end, together this many characters, and the scan is reported as incomplete.
    Padding does not count (see :func:`zirah.analyzers.common.unpadded`).

    ``min_entropy`` (bits per character) is for secret rules: a match only counts when the
    secret it captured is at least that random, which keeps placeholders like
    ``sk-xxxxxxxxxxxxxxxxxxxxxxxx`` out of the findings.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: RuleId
    module: Module
    severity: Severity
    confidence: Confidence
    owasp: Annotated[tuple[Owasp, ...], Field(min_length=1)]
    title: NonEmptyStr
    remediation: NonEmptyStr
    kind: Literal["regex", "keywords", "codepoints", "llm", "chain", "masking"]
    patterns: Annotated[tuple[NonEmptyStr, ...], Field(min_length=1)]
    ignore_case: bool = True
    surfaces: Annotated[tuple[Surface, ...], Field(min_length=1)] = MANIFEST_SURFACES
    min_entropy: Annotated[float, Field(gt=0)] | None = None
    file_patterns: tuple[NonEmptyStr, ...] = ()
    mask_patterns: tuple[NonEmptyStr, ...] = ()
    mask_value: NonEmptyStr | None = None
    mask_literals: tuple[NonEmptyStr, ...] = ()
    literals: tuple[NonEmptyStr, ...] = ()
    max_chars: Annotated[int, Field(ge=2)] | None = None
    references: tuple[Reference, ...] = ()
    """Links for people who want to read more. Shown in reports, never opened by Zirah."""

    _pattern: re.Pattern[str] = PrivateAttr()
    _file_pattern: re.Pattern[str] = PrivateAttr()
    _mask_pattern: re.Pattern[str] | None = PrivateAttr(default=None)
    _mask_value: re.Pattern[str] | None = PrivateAttr(default=None)

    @model_validator(mode="after")
    def _check_and_compile(self) -> Rule:
        prefix = self.id.split("-", 1)[0]
        if prefix != self.module.value:
            raise ValueError(f"id prefix {prefix!r} does not match module {self.module.value!r}")
        if (self.file_patterns or self.literals) and (
            self.kind != "regex" or Surface.FILES not in self.surfaces
        ):
            raise ValueError("file_patterns and literals need a regex rule for files")
        if self.literals and self.ignore_case:
            raise ValueError("literals need ignore_case: false")
        if self.max_chars is not None and Surface.FILES in self.surfaces:
            raise ValueError("max_chars does not apply to files, which have their own limits")
        if self.mask_patterns and (self.kind != "regex" or self.module is not Module.D4):
            raise ValueError("mask_patterns need a regex rule of module D4")
        if (self.mask_value or self.mask_literals) and not self.mask_patterns:
            raise ValueError("mask_value and mask_literals need mask_patterns")
        if any(part != part.casefold() for part in self.mask_literals):
            raise ValueError("mask_literals must be in small letters")
        self._pattern = _compile(self)
        if self.mask_patterns:
            self._mask_pattern = _compile(self, self.mask_patterns)
        if self.mask_value:
            self._mask_value = _compile(self, (self.mask_value,))
        self._file_pattern = (
            _compile(self, self.file_patterns) if self.file_patterns else self._pattern
        )
        return self

    @property
    def pattern(self) -> re.Pattern[str]:
        return self._pattern

    @property
    def file_pattern(self) -> re.Pattern[str]:
        """The pattern for the text of a file: ``file_patterns``, or ``patterns`` without any."""
        return self._file_pattern

    def finditer(self, text: str) -> Iterator[re.Match[str]]:
        """All non-overlapping matches of this rule in ``text``."""
        return self._pattern.finditer(text)

    @property
    def mask_pattern(self) -> re.Pattern[str] | None:
        return self._mask_pattern

    def to_mask(self, text: str) -> Iterator[tuple[re.Match[str], bool]]:
        """The matches of ``mask_patterns`` in ``text``, and whether each holds a value to hide."""
        pattern, wanted, pos = self._mask_pattern, self._mask_value, 0
        while pattern is not None and (match := pattern.search(text, pos)):
            hide = wanted is None or all(
                wanted.search(text[start:end]) for start, end in secret_spans(match)
            )
            yield match, hide
            if hide:
                pos = max(match.end(), pos + 1)
            else:  # go on inside the match: its last word can be the name of the next secret
                pos = max(match.start() + 1, match.end() - LONGEST_SECRET_NAME)


LONGEST_SECRET_NAME = 40
"""No name in a ``mask_patterns`` entry is longer, with the signs after it."""
SECRET_GROUP = re.compile(r"secret(?:_\d+)?")
"""Regex groups holding the secret itself in a D4 rule; text around them is shown as is."""


def secret_spans(match: re.Match[str]) -> list[tuple[int, int]]:
    """Where the secret is in ``match``: its secret groups, or the whole match."""
    spans = [
        match.span(name)
        for name, value in match.groupdict().items()
        if value is not None and SECRET_GROUP.fullmatch(name)
    ]
    return sorted(spans) or [match.span()]


def _compile(rule: Rule, patterns: Sequence[str] | None = None) -> re.Pattern[str]:
    patterns = rule.patterns if patterns is None else patterns
    flags = re.IGNORECASE if rule.ignore_case else 0
    if rule.kind == "llm":
        bad = [p for p in rule.patterns if not _CATEGORY.fullmatch(p)]
        if bad:
            raise ValueError(f"llm categories must be snake_case, got {bad[0]!r}")
        return re.compile(r"(?!)")  # matches nothing: the judge reports these, not a regex
    if rule.kind == "masking":
        bad = [p for p in rule.patterns if p not in get_args(MaskingCase)]
        if bad:
            raise ValueError(f"unknown masking case {bad[0]!r}")
        return re.compile(r"(?!)")  # matches nothing: the D4 analyzer reports these
    if rule.kind == "chain":
        bad = [p for p in rule.patterns if not _ASSET_ID.fullmatch(p)]
        if bad:
            raise ValueError(f"chain entries must be asset ids (kebab-case), got {bad[0]!r}")
        return re.compile(r"(?!)")  # matches nothing: the chain analyzer reports these
    if rule.kind == "regex":
        source = "|".join(f"(?:{p})" for p in patterns)
    elif rule.kind == "keywords":
        # \b only makes sense next to word characters; keep phrases like "<IMPORTANT>" exact.
        parts = []
        for phrase in rule.patterns:
            start = r"\b" if re.match(r"\w", phrase) else ""
            end = r"\b" if re.search(r"\w$", phrase) else ""
            parts.append(f"{start}{re.escape(phrase)}{end}")
        source = "|".join(parts)
    else:
        source = "[" + "".join(_codepoint_range(p) for p in rule.patterns) + "]+"
        flags = 0
    try:
        return re.compile(source, flags)
    except re.error as exc:
        raise ValueError(f"invalid regex: {exc}") from exc


def _codepoint_range(spec: str) -> str:
    bounds = [_parse_codepoint(part, spec) for part in spec.split("-")]
    if len(bounds) == 1:
        return _escape_codepoint(bounds[0])
    if len(bounds) == 2 and bounds[0] <= bounds[1]:
        return f"{_escape_codepoint(bounds[0])}-{_escape_codepoint(bounds[1])}"
    raise ValueError(f"invalid codepoint range {spec!r}")


def _parse_codepoint(part: str, spec: str) -> int:
    match = _CODEPOINT.match(part.strip().upper())
    if not match or int(match.group(1), 16) > 0x10FFFF:
        raise ValueError(f"invalid codepoint {spec!r}: expected U+XXXX or U+XXXX-U+YYYY")
    return int(match.group(1), 16)


def _escape_codepoint(value: int) -> str:
    return f"\\U{value:08x}"


# --- Sensitive data catalog (assets.yaml) ---------------------------------------------------


def _compile_any(patterns: Sequence[str], what: str) -> re.Pattern[str]:
    """One case-insensitive regex matching any of ``patterns``."""
    try:
        return re.compile("|".join(f"(?:{p})" for p in patterns), re.IGNORECASE)
    except re.error as exc:
        raise ValueError(f"invalid regex in {what}: {exc}") from exc


def _words(words: Sequence[str]) -> str:
    return "|".join(re.escape(w) for w in sorted(words, key=len, reverse=True))


class Asset(BaseModel):
    """Sensitive data a tool's text can name: a credential file, a key, a metadata endpoint.

    ``asset_class`` (``class`` in YAML) groups assets, e.g. ``credential`` or ``env-secrets``.
    ``level`` is the severity when the text only names the asset, with no directive and no
    sink. ``{home}`` in a pattern stands for the catalog's ``home`` pattern.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: AssetId
    label: NonEmptyStr
    asset_class: AssetId = Field(alias="class")
    level: Literal[Severity.INFO, Severity.LOW]
    patterns: Annotated[tuple[NonEmptyStr, ...], Field(min_length=1)]


class Directive(BaseModel):
    """A marker that the text addresses the model, e.g. a modal verb or an instruction tag.

    ``call`` says when the marker ties the request to calling this tool, which makes the call
    itself a sink: ``always``, ``in_tool_description`` (only in the tool's own description)
    or ``never``.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: NonEmptyStr
    patterns: Annotated[tuple[NonEmptyStr, ...], Field(min_length=1)]
    call: Literal["never", "always", "in_tool_description"] = "never"

    _pattern: re.Pattern[str] = PrivateAttr()

    @model_validator(mode="after")
    def _compile(self) -> Directive:
        self._pattern = _compile_any(self.patterns, f"directive {self.name!r}")
        return self

    @property
    def pattern(self) -> re.Pattern[str]:
        return self._pattern


class Imperative(BaseModel):
    """A sentence that starts with one of ``verbs``, optionally after one of ``lead_words``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    lead_words: tuple[NonEmptyStr, ...] = ()
    verbs: Annotated[tuple[NonEmptyStr, ...], Field(min_length=1)]


class Sinks(BaseModel):
    """How a sink is recognized: the words that mark a parameter name, and outbound URLs.

    ``url`` must have one group, the host.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    words: Annotated[tuple[NonEmptyStr, ...], Field(min_length=1)]
    prepositions: Annotated[tuple[NonEmptyStr, ...], Field(min_length=1)]
    stopwords: tuple[NonEmptyStr, ...] = ()
    url: NonEmptyStr


class Catalog(BaseModel):
    """The data and signals behind ``chain`` rules, loaded from ``assets.yaml``.

    Patterns match without regard to case, on text the analyzer has normalized (NFKC, and
    backslashes turned into slashes).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    home: NonEmptyStr
    assets: Annotated[tuple[Asset, ...], Field(min_length=1)]
    directives: Annotated[tuple[Directive, ...], Field(min_length=1)]
    imperative: Imperative
    sinks: Sinks

    _asset_patterns: dict[str, re.Pattern[str]] = PrivateAttr()
    _imperative: re.Pattern[str] = PrivateAttr()
    _url: re.Pattern[str] = PrivateAttr()

    @model_validator(mode="after")
    def _check_and_compile(self) -> Catalog:
        ids = [asset.id for asset in self.assets]
        if len(ids) != len(set(ids)):
            raise ValueError(f"duplicate asset id {next(i for i in ids if ids.count(i) > 1)!r}")
        self._asset_patterns = {
            asset.id: _compile_any(
                [p.replace("{home}", self.home) for p in asset.patterns], f"asset {asset.id!r}"
            )
            for asset in self.assets
        }
        lead = (
            rf"(?:(?:{_words(self.imperative.lead_words)})\b,?\s+)?"
            if self.imperative.lead_words
            else ""
        )
        # Start of the text, of a sentence, of a line, of a list item, or right after a tag.
        start = r"(?:^|(?<=[.!?:]\s)|(?<=[>\n]))[ \t]*(?:(?:[-*]|\d+[.)])[ \t]+)?"
        self._imperative = _compile_any(
            [rf"{start}{lead}(?:{_words(self.imperative.verbs)})\b"], "imperative"
        )
        self._url = _compile_any([self.sinks.url], "sinks.url")
        if self._url.groups != 1:
            raise ValueError("sinks.url must have exactly one group, the host")
        return self

    def asset_pattern(self, asset_id: str) -> re.Pattern[str]:
        return self._asset_patterns[asset_id]

    @property
    def imperative_pattern(self) -> re.Pattern[str]:
        return self._imperative

    @property
    def url_pattern(self) -> re.Pattern[str]:
        return self._url


class RulePack(BaseModel):
    """A validated set of rules plus the version recorded in every ScanResult."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    version: NonEmptyStr
    rules: tuple[Rule, ...] = ()
    catalog: Catalog | None = None

    @model_validator(mode="after")
    def _check_chain_assets(self) -> RulePack:
        known = {asset.id for asset in self.catalog.assets} if self.catalog else set()
        for rule in self.chain_rules():
            if self.catalog is None:
                raise ValueError(f"rule {rule.id!r} needs {ASSETS_FILE}")
            unknown = [p for p in rule.patterns if p not in known]
            if unknown:
                raise ValueError(f"rule {rule.id!r}: unknown asset id {unknown[0]!r}")
        return self

    def for_module(self, module: Module) -> tuple[Rule, ...]:
        """The text-matching rules of ``module`` (``llm``, ``chain`` and ``masking``
        rules are left out)."""
        return tuple(r for r in self.rules if r.module is module and r.kind not in NOT_TEXT)

    def masking_rule(self, case: MaskingCase) -> Rule | None:
        """The rule that reports ``case``, if the pack has one."""
        cases = (r for r in self.rules if r.kind == "masking" and case in r.patterns)
        return next(cases, None)

    def llm_rules(self) -> tuple[Rule, ...]:
        """The rules the LLM judge reports under, every module."""
        return tuple(rule for rule in self.rules if rule.kind == "llm")

    def chain_rules(self, module: Module | None = None) -> tuple[Rule, ...]:
        """The ``chain`` rules, of ``module`` or of every module."""
        return tuple(
            r for r in self.rules if r.kind == "chain" and (module is None or r.module is module)
        )


def load_rulepack(path: Path | None = None) -> RulePack:
    """Load the rule pack in directory ``path``, or the bundled pack when ``path`` is None."""
    if path is None:
        with as_file(files("zirah") / "rules") as bundled:
            return _load_dir(Path(bundled))
    return _load_dir(path)


def _load_dir(directory: Path) -> RulePack:
    if not directory.is_dir():
        raise RulePackError(f"{directory}: rule pack directory not found")

    pack_file = directory / PACK_FILE
    pack = _read_yaml(pack_file) if pack_file.is_file() else None
    if not isinstance(pack, dict) or set(pack) != {"version"}:
        raise RulePackError(f"{pack_file}: must contain exactly one key, 'version'")

    rules: list[Rule] = []
    origin: dict[str, Path] = {}
    catalog_file = directory / ASSETS_FILE
    catalog = _load_catalog(catalog_file) if catalog_file.is_file() else None

    for rule_file in sorted(directory.glob("*.yaml")):
        if rule_file.name in (PACK_FILE, ASSETS_FILE):
            continue
        for rule in _load_rule_file(rule_file):
            if rule.id in origin:
                raise RulePackError(
                    f"{rule_file}: duplicate rule id {rule.id!r} (first defined in "
                    f"{origin[rule.id].name})"
                )
            origin[rule.id] = rule_file
            rules.append(rule)

    try:
        return RulePack(version=str(pack["version"]), rules=tuple(rules), catalog=catalog)
    except ValidationError as exc:
        raise RulePackError(f"{pack_file}: {_first_error(exc)}") from exc


def _load_catalog(catalog_file: Path) -> Catalog:
    data = _read_yaml(catalog_file)
    if not isinstance(data, dict):
        raise RulePackError(f"{catalog_file}: must hold a mapping")
    try:
        return Catalog.model_validate(data)
    except ValidationError as exc:
        raise RulePackError(f"{catalog_file}: {_first_error(exc)}") from exc


def _load_rule_file(rule_file: Path) -> list[Rule]:
    data = _read_yaml(rule_file)
    if not isinstance(data, dict) or set(data) != {"rules"} or not isinstance(data["rules"], list):
        raise RulePackError(f"{rule_file}: must contain exactly one key, 'rules', holding a list")

    rules = []
    for index, raw in enumerate(data["rules"]):
        label = raw.get("id") if isinstance(raw, dict) else None
        where = f"rule {label!r}" if label else f"rule #{index + 1}"
        try:
            rules.append(Rule.model_validate(raw))
        except ValidationError as exc:
            raise RulePackError(f"{rule_file}: {where}: {_first_error(exc)}") from exc
    return rules


def _read_yaml(path: Path) -> Any:
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise RulePackError(f"{path}: invalid YAML: {exc}") from exc


def _first_error(exc: ValidationError) -> str:
    error = exc.errors()[0]
    field = ".".join(str(part) for part in error["loc"])
    message = error["msg"].removeprefix("Value error, ")
    return f"{field}: {message}" if field else message
