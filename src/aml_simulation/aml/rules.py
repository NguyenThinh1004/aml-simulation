"""Rule-based transaction screening.

Every rule looks at one incoming transaction (plus the sender's recent history)
and returns zero or more :class:`RuleHit`. Each hit carries a score (0..100) and
a minimum decision. The monitor combines all hits into the final decision.
"""

from __future__ import annotations

import bisect
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass

from ..chain import Transaction
from .config import AMLConfig
from .kyc import KYCRegistry, SanctionsList
from .models import Decision, RuleHit, WalletRisk


class TxHistory:
    """Transactions that count against a sender: in the mempool, confirmed or on hold."""

    def __init__(self) -> None:
        self._by_sender: dict[str, list[Transaction]] = defaultdict(list)
        self._times: dict[str, list[float]] = defaultdict(list)

    def add(self, tx: Transaction) -> None:
        index = bisect.bisect_right(self._times[tx.sender], tx.timestamp)
        self._times[tx.sender].insert(index, tx.timestamp)
        self._by_sender[tx.sender].insert(index, tx)

    def remove(self, tx: Transaction) -> None:
        txs = self._by_sender[tx.sender]
        for i, candidate in enumerate(txs):
            if candidate.txid == tx.txid:
                del txs[i]
                del self._times[tx.sender][i]
                return

    def sent_between(self, sender: str, start: float, end: float) -> list[Transaction]:
        times = self._times.get(sender, [])
        lo = bisect.bisect_left(times, start)
        hi = bisect.bisect_right(times, end)
        return self._by_sender[sender][lo:hi]


@dataclass
class RuleContext:
    config: AMLConfig
    kyc: KYCRegistry
    sanctions: SanctionsList
    history: TxHistory
    wallet_risk: Mapping[str, WalletRisk]


class Rule:
    code = "RULE"
    description = ""

    def evaluate(self, tx: Transaction, ctx: RuleContext) -> list[RuleHit]:
        raise NotImplementedError

    def hit(self, score: float, decision: Decision, reason: str,
            related: tuple[str, ...] = ()) -> RuleHit:
        return RuleHit(self.code, score, decision, reason, related)


class SanctionsRule(Rule):
    code = "SANCTIONS"
    description = "Sender or receiver is on the sanctions list: the transfer is blocked."

    def evaluate(self, tx, ctx):
        hits = []
        for role, address in (("sender", tx.sender), ("receiver", tx.receiver)):
            reason = ctx.sanctions.reason(address)
            if reason is not None:
                hits.append(self.hit(100, Decision.BLOCK, f"{role} is sanctioned ({reason})"))
        return hits


class WatchlistRule(Rule):
    code = "WATCHLIST"
    description = (
        "A party has a high wallet risk score from earlier alerts, graph analysis or "
        "taint: outgoing transfers are held, transfers to it are flagged."
    )

    def evaluate(self, tx, ctx):
        threshold = ctx.config.watchlist_score
        hits = []
        sender = ctx.wallet_risk.get(tx.sender)
        if sender and sender.score >= threshold:
            hits.append(self.hit(sender.score, Decision.HOLD,
                                 f"sender is on the watchlist (risk {sender.score:.0f})"))
        receiver = ctx.wallet_risk.get(tx.receiver)
        if receiver and receiver.score >= threshold:
            hits.append(self.hit(receiver.score * 0.8, Decision.FLAG,
                                 f"receiver is on the watchlist (risk {receiver.score:.0f})"))
        return hits


class KYCLimitRule(Rule):
    code = "KYC_LIMIT"
    description = "Amount exceeds the per-transaction or daily limit of the sender's KYC level."

    def evaluate(self, tx, ctx):
        level = ctx.kyc.level(tx.sender)
        limits = ctx.config.kyc_limits[level.name]
        hits = []
        if limits.per_transaction is not None and tx.amount > limits.per_transaction:
            hits.append(self.hit(
                65, Decision.HOLD,
                f"{tx.amount} exceeds the {level.name} per-transaction limit "
                f"{limits.per_transaction}"))
        if limits.daily is not None:
            day_start = tx.timestamp - 86_400
            sent = sum(t.amount for t in ctx.history.sent_between(tx.sender, day_start,
                                                                   tx.timestamp))
            if sent + tx.amount > limits.daily:
                hits.append(self.hit(
                    60, Decision.HOLD,
                    f"24h total {sent + tx.amount} exceeds the {level.name} daily limit "
                    f"{limits.daily}"))
        return hits


class LargeTransactionRule(Rule):
    code = "LARGE_TX"
    description = "Amount at or above the reporting threshold (currency transaction report)."

    def evaluate(self, tx, ctx):
        threshold = ctx.config.large_tx_threshold
        if tx.amount >= threshold:
            return [self.hit(30, Decision.FLAG, f"amount {tx.amount} >= reporting threshold "
                                                f"{threshold}")]
        return []


class StructuringRule(Rule):
    code = "STRUCTURING"
    description = (
        "Several transfers just below the reporting threshold within a short window "
        "(splitting a large amount to avoid reporting)."
    )

    def evaluate(self, tx, ctx):
        cfg = ctx.config
        low = cfg.large_tx_threshold * cfg.structuring_lower_ratio
        high = cfg.large_tx_threshold

        def just_below(t: Transaction) -> bool:
            return low <= t.amount < high

        if not just_below(tx):
            return []
        recent = [t for t in ctx.history.sent_between(
            tx.sender, tx.timestamp - cfg.structuring_window, tx.timestamp) if just_below(t)]
        count = len(recent) + 1
        if count < cfg.structuring_min_count:
            return []
        total = sum(t.amount for t in recent) + tx.amount
        return [self.hit(
            min(95, 55 + 10 * count), Decision.HOLD,
            f"{count} transfers in [{low:.0f}, {high}) within "
            f"{cfg.structuring_window // 3600}h, total {total}",
            related=tuple(t.txid for t in recent))]


class VelocityRule(Rule):
    code = "VELOCITY"
    description = "Unusually many outgoing transfers in a short time."

    def evaluate(self, tx, ctx):
        cfg = ctx.config
        recent = ctx.history.sent_between(tx.sender, tx.timestamp - cfg.velocity_window,
                                          tx.timestamp)
        count = len(recent) + 1
        if count > cfg.velocity_max_tx:
            return [self.hit(40, Decision.FLAG,
                             f"{count} transfers within {cfg.velocity_window // 60} minutes")]
        return []


class TravelRule(Rule):
    code = "TRAVEL_RULE"
    description = "Transfers at or above the Travel Rule threshold must carry originator data."

    def evaluate(self, tx, ctx):
        threshold = ctx.config.travel_rule_threshold
        info = tx.originator_info or {}
        if tx.amount >= threshold and not (info.get("name") and info.get("account")):
            return [self.hit(50, Decision.HOLD,
                             f"missing originator information for amount >= {threshold}")]
        return []


def default_rules() -> list[Rule]:
    return [SanctionsRule(), WatchlistRule(), KYCLimitRule(), LargeTransactionRule(),
            StructuringRule(), VelocityRule(), TravelRule()]
