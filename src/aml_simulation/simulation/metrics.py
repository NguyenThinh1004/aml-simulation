"""Compare what the AML engine caught with the simulation's ground truth."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

import pandas as pd

from ..aml import Decision, TxStatus
from .simulator import SimulationResult

_STOPPED = {TxStatus.HELD, TxStatus.BLOCKED, TxStatus.REJECTED, TxStatus.INVALID}


@dataclass
class Confusion:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0

    def add(self, actual: bool, predicted: bool) -> None:
        if actual and predicted:
            self.tp += 1
        elif predicted:
            self.fp += 1
        elif actual:
            self.fn += 1
        else:
            self.tn += 1

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 0.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p + r else 0.0

    @property
    def false_positive_rate(self) -> float:
        return self.fp / (self.fp + self.tn) if self.fp + self.tn else 0.0

    def as_row(self, name: str) -> dict:
        return {"level": name, "TP": self.tp, "FP": self.fp, "FN": self.fn, "TN": self.tn,
                "precision": round(self.precision, 3), "recall": round(self.recall, 3),
                "F1": round(self.f1, 3), "FPR": round(self.false_positive_rate, 4)}


@dataclass
class Evaluation:
    summary: pd.DataFrame        # precision / recall at transaction and wallet level
    by_typology: pd.DataFrame    # per laundering typology
    by_detector: pd.DataFrame    # alert counts by source and code
    statuses: pd.DataFrame       # outcome counts, normal vs illicit traffic


def flagged_txids(result: SimulationResult) -> set[str]:
    """Transactions named by any alert (screening, related structuring txs, graph findings)."""
    return {txid for alert in result.monitor.alerts if alert.source != "review"
            for txid in alert.txids}


def suspicious_addresses(result: SimulationResult) -> set[str]:
    monitor = result.monitor
    threshold = monitor.config.watchlist_score
    found = {a for a, r in monitor.wallet_risk.items() if r.score >= threshold}
    for alert in monitor.alerts:
        if alert.source in ("graph", "taint", "sanctions"):
            found.update(alert.addresses)
    return {a for a in found if not monitor.kyc.is_service(a)}


def evaluate(result: SimulationResult) -> Evaluation:
    monitor = result.monitor
    alerted = flagged_txids(result)
    realtime, overall = Confusion(), Confusion()
    per_typology: dict[str, dict] = {}

    for sub in result.submissions:
        status = sub.result.status
        if sub.typology is not None:
            row = per_typology.setdefault(sub.typology, {
                "cases": set(), "detected_cases": set(), "txs": 0, "rt_hits": 0,
                "overall_hits": 0, "stopped": 0})
            row["cases"].add(sub.case_id)
            row["txs"] += 1
            row["stopped"] += status in _STOPPED
        if status == TxStatus.INVALID:
            continue    # never reached screening
        actual = sub.typology is not None
        rt = sub.result.decision >= Decision.FLAG
        ov = rt or sub.txid in alerted
        realtime.add(actual, rt)
        overall.add(actual, ov)
        if actual:
            row["rt_hits"] += rt
            row["overall_hits"] += ov
            if ov:
                row["detected_cases"].add(sub.case_id)

    # Wallet level: only wallets that tried to send, or actually received funds, can be
    # judged; mules of a scheme that was stopped earlier never became active.
    executed = {TxStatus.ACCEPTED, TxStatus.FLAGGED, TxStatus.RELEASED}
    active = set()
    for s in result.submissions:
        if s.result.status != TxStatus.INVALID:
            active.add(s.result.tx.sender)
        if s.result.status in executed:
            active.add(s.result.tx.receiver)
    illicit = {a.address for case in result.cases for a in case.actors}
    predicted = suspicious_addresses(result)
    wallets = Confusion()
    for address in result.actors:
        if monitor.kyc.is_service(address) or address not in active:
            continue
        wallets.add(address in illicit, address in predicted)

    summary = pd.DataFrame([
        realtime.as_row("transactions (real-time screening)"),
        overall.as_row("transactions (incl. post-block analysis)"),
        wallets.as_row("wallets"),
    ])

    typology_rows = []
    for typology, row in per_typology.items():
        screened = row["txs"] - sum(
            1 for s in result.submissions
            if s.typology == typology and s.result.status == TxStatus.INVALID)
        typology_rows.append({
            "typology": typology,
            "cases": len(row["cases"]),
            "cases detected": len(row["detected_cases"]),
            "transfers planned": row["txs"],
            "flagged in real time": row["rt_hits"],
            "flagged overall": row["overall_hits"],
            "recall (overall)": round(row["overall_hits"] / screened, 3) if screened else 0.0,
            "stopped (held/blocked/failed)": row["stopped"],
        })
    by_typology = pd.DataFrame(typology_rows)

    counts = Counter((a.source, a.code) for a in monitor.alerts)
    by_detector = pd.DataFrame(
        [{"source": s, "code": c, "alerts": n} for (s, c), n in counts.most_common()])

    status_counts = Counter(
        ("illicit" if s.typology else "normal", s.result.status.value) for s in result.submissions)
    statuses = (pd.DataFrame([{"traffic": t, "status": st, "count": n}
                              for (t, st), n in status_counts.items()])
                .pivot_table(index="status", columns="traffic", values="count", fill_value=0,
                             aggfunc="sum")
                .astype(int)
                .reset_index())
    statuses.columns.name = None
    return Evaluation(summary, by_typology, by_detector, statuses)
