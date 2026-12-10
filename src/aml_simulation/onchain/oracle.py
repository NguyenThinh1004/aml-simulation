"""Compliance oracle: pushes the off-chain AML engine's conclusions on-chain.

Graph analytics and taint tracing are too expensive to run inside a smart
contract, so they run off-chain (:class:`~aml_simulation.aml.AMLMonitor`) and an
authorised oracle account writes the results — KYC level, risk score, sanctions
status — to :class:`AMLToken`, which then enforces them on every transfer.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from ..aml import AMLMonitor
from .deploy import ComplianceChain, TxOutcome


@dataclass
class SyncReport:
    accounts: int
    blacklisted: int
    high_risk: int
    outcome: TxOutcome


class ComplianceOracle:
    def __init__(self, monitor: AMLMonitor, chain: ComplianceChain) -> None:
        self.monitor = monitor
        self.chain = chain

    def snapshot(self, address: str) -> tuple[str, int, bool]:
        risk = self.monitor.wallet_risk.get(address)
        score = round(risk.score) if risk else 0
        return self.monitor.kyc.level(address).name, score, address in self.monitor.sanctions

    def sync(self, addresses: Iterable[str]) -> SyncReport:
        addresses = list(dict.fromkeys(addresses))
        levels, scores, blacklist = [], [], []
        for address in addresses:
            level, score, sanctioned = self.snapshot(address)
            levels.append(level)
            scores.append(score)
            blacklist.append(sanctioned)
        outcome = self.chain.set_compliance_data(addresses, levels, scores, blacklist)
        hold = self.chain.contract.functions.holdRiskScore().call()
        return SyncReport(len(addresses), sum(blacklist), sum(s >= hold for s in scores), outcome)
