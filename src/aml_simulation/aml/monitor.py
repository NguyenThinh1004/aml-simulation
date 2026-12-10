"""The compliance node: screens transactions before the mempool and analyses blocks after mining.

Life of a transaction::

    wallet signs tx
        -> Blockchain.validate_transaction   (protocol: signature, balance, nonce)
        -> AMLMonitor.screen                 (rules + KYC + sanctions + watchlist)
             ALLOW / FLAG -> mempool (FLAG also raises an alert)
             HOLD         -> review queue, funds reserved, officer approves / rejects
             BLOCK        -> rejected
        -> mined into a block
        -> AMLMonitor.analyze                (graph patterns, taint, wallet risk)
             wallets above the watchlist score are screened harder from then on
"""

from __future__ import annotations

from collections import defaultdict

from ..chain import Block, Blockchain, InvalidTransaction, Transaction
from .config import AMLConfig
from .graph import TaintInfo, analyze, compute_taint
from .kyc import KYCRegistry, SanctionsList
from .models import (
    Alert,
    Decision,
    GraphFinding,
    RuleHit,
    ScreeningResult,
    TxStatus,
    WalletRisk,
    combine_scores,
)
from .risk import compute_wallet_risk
from .rules import Rule, RuleContext, TxHistory, default_rules

_STATUS_FOR_DECISION = {
    Decision.ALLOW: TxStatus.ACCEPTED,
    Decision.FLAG: TxStatus.FLAGGED,
    Decision.HOLD: TxStatus.HELD,
    Decision.BLOCK: TxStatus.BLOCKED,
}


class AMLMonitor:
    def __init__(
        self,
        chain: Blockchain,
        config: AMLConfig | None = None,
        kyc: KYCRegistry | None = None,
        sanctions: SanctionsList | None = None,
        rules: list[Rule] | None = None,
    ) -> None:
        self.chain = chain
        self.config = config or AMLConfig()
        self.kyc = kyc or KYCRegistry()
        self.sanctions = sanctions or SanctionsList()
        self.rules = rules if rules is not None else default_rules()
        self.history = TxHistory()
        self.results: dict[str, ScreeningResult] = {}
        self.held: dict[str, ScreeningResult] = {}
        self.alerts: list[Alert] = []
        self.findings: list[GraphFinding] = []
        self.wallet_risk: dict[str, WalletRisk] = {}
        self.taint: dict[str, TaintInfo] = {}
        self._sender_hits: dict[str, list[RuleHit]] = defaultdict(list)
        self._finding_alert: dict[int, Alert] = {}   # id(finding) -> its alert
        self._taint_alerted: set[str] = set()
        self._watchlisted: set[str] = set()
        self.now = 0.0

    # ------------------------------------------------------------------ helpers
    def _alert(self, source: str, code: str, score: float, message: str,
               addresses: tuple[str, ...] = (), txids: tuple[str, ...] = ()) -> Alert:
        alert = Alert(len(self.alerts) + 1, self.now, source, code, round(score, 1), message,
                      addresses, txids)
        self.alerts.append(alert)
        return alert

    @property
    def context(self) -> RuleContext:
        return RuleContext(self.config, self.kyc, self.sanctions, self.history, self.wallet_risk)

    def held_amount(self, address: str) -> int:
        return sum(r.tx.amount for r in self.held.values() if r.tx.sender == address)

    @property
    def watchlist(self) -> list[WalletRisk]:
        threshold = self.config.watchlist_score
        return sorted((r for r in self.wallet_risk.values() if r.score >= threshold),
                      key=lambda r: -r.score)

    # ---------------------------------------------------------------- screening
    def screen(self, tx: Transaction) -> tuple[Decision, float, list[RuleHit]]:
        ctx = self.context
        hits = [hit for rule in self.rules for hit in rule.evaluate(tx, ctx)]
        score = combine_scores(hit.score for hit in hits)
        decision = max((hit.decision for hit in hits), default=Decision.ALLOW)
        cfg = self.config
        for threshold, level in ((cfg.block_score, Decision.BLOCK),
                                 (cfg.hold_score, Decision.HOLD),
                                 (cfg.flag_score, Decision.FLAG)):
            if score >= threshold:
                decision = max(decision, level)
                break
        return decision, score, hits

    def submit(self, tx: Transaction) -> ScreeningResult:
        self.now = max(self.now, tx.timestamp)
        try:
            self.chain.validate_transaction(tx, reserved=self.held_amount(tx.sender))
        except InvalidTransaction as exc:
            result = ScreeningResult(tx, Decision.ALLOW, 0.0, [], TxStatus.INVALID, str(exc))
            self.results[tx.txid] = result
            return result

        decision, score, hits = self.screen(tx)
        result = ScreeningResult(tx, decision, score, hits, _STATUS_FOR_DECISION[decision])
        self.results[tx.txid] = result
        self._sender_hits[tx.sender].extend(hits)

        if decision in (Decision.ALLOW, Decision.FLAG):
            self.chain.add_to_mempool(tx, reserved=self.held_amount(tx.sender))
            self.history.add(tx)
        elif decision == Decision.HOLD:
            self.held[tx.txid] = result
            self.history.add(tx)

        if decision >= Decision.FLAG:
            top = max(hits, key=lambda h: h.score) if hits else None
            related = tuple(t for h in hits for t in h.related_txids)
            self._alert(
                "screening", top.rule if top else "SCORE", score,
                f"{decision.name}: " + "; ".join(h.reason for h in hits),
                (tx.sender, tx.receiver), (tx.txid, *related))
        return result

    def review(self, txid: str, approve: bool, note: str = "") -> ScreeningResult:
        """A compliance officer decides on a held transaction."""
        result = self.held.pop(txid)
        tx = result.tx
        suffix = f" ({note})" if note else ""
        if approve:
            try:
                self.chain.add_to_mempool(tx, reserved=self.held_amount(tx.sender))
            except InvalidTransaction as exc:
                self.history.remove(tx)
                result.status, result.error = TxStatus.INVALID, str(exc)
                return result
            result.status = TxStatus.RELEASED
            self._alert("review", "RELEASED", 0, f"officer approved held transfer{suffix}",
                        (tx.sender, tx.receiver), (txid,))
        else:
            self.history.remove(tx)
            result.status = TxStatus.REJECTED
            self._alert("review", "REJECTED", result.score,
                        f"officer rejected held transfer{suffix}", (tx.sender, tx.receiver),
                        (txid,))
        return result

    def add_sanction(self, address: str, reason: str, timestamp: float | None = None) -> None:
        if timestamp is not None:
            self.now = max(self.now, timestamp)
        self.sanctions.add(address, reason)
        self._alert("sanctions", "SANCTIONS_LISTED", 100, f"address listed: {reason}",
                    (address,))
        self.analyze()

    # ----------------------------------------------------------------- analysis
    def mine(self, timestamp: float) -> Block:
        self.now = max(self.now, timestamp)
        block = self.chain.mine_block(timestamp)
        self.analyze()
        return block

    def analyze(self) -> None:
        cfg = self.config
        recent = [tx for tx, _ in self.chain.transactions()
                  if tx.timestamp >= self.now - cfg.analysis_window]
        for finding in analyze(recent, self.kyc.services(), cfg):
            self._record_finding(finding)

        self.taint = compute_taint((tx for tx, _ in self.chain.transactions(include_genesis=True)),
                                   set(self.sanctions))
        for address, info in self.taint.items():
            if (info.ratio >= cfg.taint_alert_ratio and address not in self._taint_alerted
                    and not self.kyc.is_service(address)):
                self._taint_alerted.add(address)
                self._alert("taint", "TAINT", 100 * info.ratio,
                            f"{100 * info.ratio:.0f}% of inflows ({info.tainted_in:.0f} tokens) "
                            "trace back to sanctioned addresses", (address,))
        self.update_risk()

    def _record_finding(self, finding: GraphFinding) -> None:
        new_txids = set(finding.txids)
        for i, existing in enumerate(self.findings):
            if existing.key == finding.key:
                return
            if existing.code != finding.code or finding.code.startswith("FAN_"):
                continue
            old_txids = set(existing.txids)
            if new_txids <= old_txids:
                return
            if old_txids < new_txids:   # the pattern grew: update in place
                self.findings[i] = finding
                alert = self._finding_alert.pop(id(existing))
                alert.score, alert.message = finding.score, finding.message
                alert.addresses, alert.txids = finding.addresses, finding.txids
                self._finding_alert[id(finding)] = alert
                return
        self.findings.append(finding)
        self._finding_alert[id(finding)] = self._alert(
            "graph", finding.code, finding.score, finding.message, finding.addresses,
            finding.txids)

    def update_risk(self) -> None:
        addresses = set(self.chain.balances) | set(self._sender_hits)
        for finding in self.findings:
            addresses.update(finding.addresses)
        self.wallet_risk = compute_wallet_risk(
            addresses, self.config, self.kyc, self.sanctions, self._sender_hits,
            self.findings, self.taint)
        for risk in self.watchlist:
            if risk.address not in self._watchlisted:
                self._watchlisted.add(risk.address)
                self._alert("risk", "WATCHLIST", risk.score,
                            f"wallet risk {risk.score:.0f} >= {self.config.watchlist_score:.0f}: "
                            + "; ".join(risk.reasons[:3]), (risk.address,))
