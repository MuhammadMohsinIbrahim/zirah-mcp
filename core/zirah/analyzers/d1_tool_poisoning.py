"""D1 tool poisoning, static rules: hidden text and instructions in what the model reads.

The detections live in ``zirah/rules/d1_tool_poisoning.yaml``. Its ``chain`` rule
(``D1-SENSITIVE-FILE-ACCESS``) is built from the evidence chain in
:mod:`zirah.analyzers.chain`, with the data catalog in ``zirah/rules/assets.yaml``.
"""

from __future__ import annotations

from zirah.analyzers.base import ScanContext
from zirah.analyzers.chain import evidence_chains
from zirah.analyzers.common import RuleAnalyzer, scanned_texts
from zirah.models import Finding, Manifest, Module


class ToolPoisoning(RuleAnalyzer):
    name = "d1-tool-poisoning"
    module = Module.D1
    match_nfkc = True

    def analyze(self, manifest: Manifest, ctx: ScanContext) -> list[Finding]:
        chains = evidence_chains(
            ctx.rules.chain_rules(self.module),
            ctx.rules,
            manifest,
            scanned_texts(manifest, ctx),
            self.engine,
            ctx.masker,
        )
        return self.match_rules(manifest, ctx) + chains
