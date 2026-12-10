"""Wallet risk scoring: combines KYC, sanctions, screening hits, graph findings and taint."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable

from .config import AMLConfig
from .graph import TaintInfo
from .kyc import KYCRegistry, SanctionsList
from .models import GraphFinding, RuleHit, WalletRisk, combine_scores

# Hits that describe the counterparty or are consequences of the risk score itself.
_NOT_SENDER_BEHAVIOUR = {"WATCHLIST", "SANCTIONS"}


def compute_wallet_risk(
    addresses: Iterable[str],
    cfg: AMLConfig,
    kyc: KYCRegistry,
    sanctions: SanctionsList,
    sender_hits: dict[str, list[RuleHit]],
    findings: list[GraphFinding],
    taint: dict[str, TaintInfo],
) -> dict[str, WalletRisk]:
    graph_by_address: dict[str, dict[str, float]] = defaultdict(dict)
    graph_reasons: dict[str, list[str]] = defaultdict(list)
    for finding in findings:
        for address in set(finding.addresses):
            best = graph_by_address[address]
            if finding.score > best.get(finding.code, 0):
                best[finding.code] = finding.score
            graph_reasons[address].append(f"{finding.code}: {finding.message}")

    result = {}
    for address in addresses:
        if kyc.is_service(address):
            continue
        reasons: list[str] = []
        level = kyc.level(address).name
        components = {"kyc": cfg.kyc_base_risk[level]}

        per_rule: dict[str, float] = {}
        for hit in sender_hits.get(address, ()):
            if hit.rule not in _NOT_SENDER_BEHAVIOUR:
                per_rule[hit.rule] = max(per_rule.get(hit.rule, 0), hit.score)
        components["screening"] = combine_scores(
            s * cfg.screening_weight for s in per_rule.values())
        reasons += [f"rule {rule} (score {score:.0f})" for rule, score in per_rule.items()]

        components["graph"] = combine_scores(graph_by_address.get(address, {}).values())
        reasons += graph_reasons.get(address, [])

        taint_info = taint.get(address)
        components["taint"] = round(100 * taint_info.ratio, 2) if taint_info else 0.0
        if components["taint"]:
            reasons.append(f"{components['taint']:.0f}% of inflows traced to sanctioned sources")

        components["sanctions"] = 100.0 if address in sanctions else 0.0
        if components["sanctions"]:
            reasons.insert(0, f"sanctioned: {sanctions.reason(address)}")
        if components["kyc"]:
            reasons.append(f"KYC level {level}")   # weakest signal, listed last

        score = combine_scores(components.values())
        result[address] = WalletRisk(address, score, components, reasons)
    return result
