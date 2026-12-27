"""D4 secrets: keys and tokens in the manifest and in the target's location and arguments.

The detections live in ``zirah/rules/d4_secrets.yaml``. Evidence never holds any part of a
secret: each finding shows the match with the secret replaced (see :mod:`zirah.masking`).

Two findings need more than a pattern, so they are made here: a secret inside a name, which
reports use to say where something is, and a secret that the text as written does not show.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from zirah.analyzers.base import ScanContext
from zirah.analyzers.common import (
    RuleAnalyzer,
    TextField,
    context_snippet,
    rule_finding,
    scanned_texts,
)
from zirah.egress import remote_label
from zirah.masking import Span, random_enough
from zirah.models import Finding, Manifest, Module, TargetKind
from zirah.rulepack import Rule, Surface


class Secrets(RuleAnalyzer):
    name = "d4-secrets"
    module = Module.D4

    def analyze(self, manifest: Manifest, ctx: ScanContext) -> list[Finding]:
        return [*self.match_rules(manifest, ctx), *self._names_and_hidden(manifest, ctx)]

    def _names_and_hidden(self, manifest: Manifest, ctx: ScanContext) -> list[Finding]:
        in_name = ctx.rules.masking_rule("secret_in_name")
        hidden = ctx.rules.masking_rule("hidden_secret")
        masker = ctx.masker
        remote = ctx.target.kind is TargetKind.HTTP
        findings = []
        for field in scanned_texts(manifest, ctx):
            likely = [secret for secret in masker.find(field.text) if secret.likely]
            if likely and field.is_name and in_name is not None:
                name = masker.mask(field.text, field.location)
                findings.append(rule_finding(in_name, field.location, name, self.engine))
            first = next((secret for secret in likely if secret.hidden), None)
            if first is not None and hidden is not None:
                if remote and field.surface is Surface.TARGET:
                    snippet = remote_label(field.text)
                else:
                    snippet = context_snippet(
                        field.text, first.start, first.end, keep_whole=masker.places(field.text)
                    )
                snippet = masker.mask(snippet, field.location)
                findings.append(rule_finding(hidden, field.location, snippet, self.engine))
        return findings

    def accept(
        self, rule: Rule, match: re.Match[str], field: TextField, manifest: Manifest
    ) -> bool:
        return random_enough(rule, match)

    def snippet(self, rule: Rule, match: re.Match[str], secrets: Sequence[Span]) -> str:
        return match.string[match.start() : match.end()].strip()  # masked by the caller
