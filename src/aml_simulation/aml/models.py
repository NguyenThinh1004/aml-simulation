"""Data types shared by the AML components."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum

from ..chain import Transaction


class Decision(IntEnum):
    """Outcome of screening a transaction, ordered by severity."""

    ALLOW = 0   # goes to the mempool
    FLAG = 1    # goes to the mempool, an alert is raised for later review
    HOLD = 2    # kept out of the mempool until a compliance officer approves it
    BLOCK = 3   # rejected outright (e.g. sanctioned counterparty)


class TxStatus(StrEnum):
    ACCEPTED = "accepted"
    FLAGGED = "flagged"
    HELD = "held"
    BLOCKED = "blocked"
    INVALID = "invalid"     # failed a protocol rule (signature, balance, nonce)
    RELEASED = "released"   # held, then approved by an officer
    REJECTED = "rejected"   # held, then rejected by an officer


@dataclass(frozen=True)
class RuleHit:
    rule: str
    score: float
    decision: Decision      # the minimum decision this hit forces
    reason: str
    related_txids: tuple[str, ...] = ()


@dataclass
class ScreeningResult:
    tx: Transaction
    decision: Decision
    score: float
    hits: list[RuleHit]
    status: TxStatus
    error: str | None = None

    @property
    def txid(self) -> str:
        return self.tx.txid


@dataclass
class Alert:
    alert_id: int
    timestamp: float
    source: str             # "screening" | "graph" | "taint" | "review"
    code: str
    score: float
    message: str
    addresses: tuple[str, ...] = ()
    txids: tuple[str, ...] = ()


@dataclass
class GraphFinding:
    code: str               # CYCLE | LAYERING | SMURFING | FAN_OUT | FAN_IN
    score: float
    message: str
    addresses: tuple[str, ...]
    txids: tuple[str, ...]

    @property
    def key(self) -> tuple[str, frozenset[str]]:
        if self.code.startswith("FAN_"):
            # One fan-in / fan-out finding per wallet, however the window slides.
            return self.code, frozenset(self.addresses[:1])
        return self.code, frozenset(self.txids or self.addresses)


@dataclass
class WalletRisk:
    address: str
    score: float
    components: dict[str, float] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)


def combine_scores(scores: Iterable[float]) -> float:
    """Noisy-OR: independent signals reinforce each other but never exceed 100."""
    remaining = 1.0
    for score in scores:
        remaining *= 1.0 - max(0.0, min(score, 100.0)) / 100.0
    return round(100.0 * (1.0 - remaining), 2)
