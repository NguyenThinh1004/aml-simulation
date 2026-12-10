"""Transaction-graph analytics.

Rules see one transaction at a time; laundering typologies only become visible
when transactions are linked into flows. This module looks at the confirmed
history as a graph and finds:

* **CYCLE** – funds that come back to where they started (round-tripping),
* **LAYERING** – long chains of quick hops that each forward most of the value
  (peel chains, layering through fresh wallets),
* **SMURFING** – fan-out to several mules that all forward to the same collector,
* **FAN_OUT / FAN_IN** – one individual paying / being paid by many counterparties,
* **taint** – how much of each wallet's inflow can be traced back to sanctioned
  sources (haircut method: a transfer carries the sender's tainted share).

Cycles and layering use *temporal flow paths*: hop ``t2`` may follow hop ``t1``
only if ``t2`` leaves the receiver of ``t1`` after ``t1`` arrived, within
``hop_window``, and moves between ``flow_ratio_min`` and 100% of ``t1``'s amount.
Regulated services (exchanges, merchants) commingle funds, so a flow may end at
a service but is never traced through it.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass

import networkx as nx

from ..chain import Transaction
from .config import AMLConfig
from .models import GraphFinding


def build_graph(txs: Iterable[Transaction]) -> nx.DiGraph:
    """Aggregate transfers into a directed graph (edge weight = total amount)."""
    graph = nx.DiGraph()
    for tx in txs:
        if graph.has_edge(tx.sender, tx.receiver):
            data = graph[tx.sender][tx.receiver]
            data["amount"] += tx.amount
            data["count"] += 1
            data["txids"].append(tx.txid)
        else:
            graph.add_edge(tx.sender, tx.receiver, amount=tx.amount, count=1, txids=[tx.txid])
    return graph


def _short(address: str) -> str:
    return address[:8]


class _FlowIndex:
    def __init__(self, txs: list[Transaction], services: set[str], cfg: AMLConfig) -> None:
        self.cfg = cfg
        self.services = services
        self.outgoing: dict[str, list[Transaction]] = defaultdict(list)
        for tx in sorted(txs, key=lambda t: t.timestamp):
            self.outgoing[tx.sender].append(tx)

    def continuations(self, tx: Transaction) -> list[Transaction]:
        """Transfers that plausibly forward the funds of ``tx``."""
        if tx.receiver in self.services:
            return []
        cfg = self.cfg
        result = []
        for nxt in self.outgoing.get(tx.receiver, ()):
            if nxt.timestamp <= tx.timestamp:
                continue
            if nxt.timestamp > tx.timestamp + cfg.hop_window:
                break
            if cfg.flow_ratio_min * tx.amount <= nxt.amount <= tx.amount:
                result.append(nxt)
        return result


def find_flow_patterns(txs: list[Transaction], services: set[str],
                       cfg: AMLConfig) -> list[GraphFinding]:
    """Detect CYCLE and LAYERING findings from temporal flow paths."""
    index = _FlowIndex(txs, services, cfg)
    continued: set[str] = set()
    for tx in txs:
        for nxt in index.continuations(tx):
            continued.add(nxt.txid)

    findings: dict[tuple, GraphFinding] = {}

    def record(finding: GraphFinding) -> None:
        findings.setdefault(finding.key, finding)

    def walk(path: list[Transaction], nodes: list[str]) -> None:
        extended = False
        if len(path) < cfg.max_hops:
            for nxt in index.continuations(path[-1]):
                if nxt.receiver == nodes[0]:
                    if len(path) + 1 >= cfg.min_cycle_hops:
                        cycle = path + [nxt]
                        record(GraphFinding(
                            "CYCLE", min(95, 70 + 5 * len(cycle)),
                            f"round-trip of {len(cycle)} hops returns "
                            f"{nxt.amount}/{cycle[0].amount} to {_short(nodes[0])}",
                            tuple(nodes), tuple(t.txid for t in cycle)))
                    continue
                if nxt.receiver in nodes:
                    continue
                extended = True
                walk(path + [nxt], nodes + [nxt.receiver])
        if not extended and len(path) >= cfg.min_layering_hops:
            record(GraphFinding(
                "LAYERING", min(95, 55 + 7 * len(path)),
                f"{len(path)}-hop chain moved {path[0].amount} -> {path[-1].amount} "
                f"in {(path[-1].timestamp - path[0].timestamp) / 3600:.1f}h",
                tuple(nodes), tuple(t.txid for t in path)))

    for tx in txs:
        # Start only from flow heads so that each chain is reported once, in full.
        if tx.txid not in continued and tx.sender not in services:
            walk([tx], [tx.sender, tx.receiver])

    # A cycle is also a chain: do not report the same transfers twice.
    cycle_txids = [set(f.txids) for f in findings.values() if f.code == "CYCLE"]
    return [f for f in findings.values()
            if f.code == "CYCLE" or not any(set(f.txids) <= c for c in cycle_txids)]


def find_smurfing(txs: list[Transaction], services: set[str],
                  cfg: AMLConfig) -> list[GraphFinding]:
    """Source -> several mules -> one collector, all within ``smurf_window``."""
    outgoing: dict[str, list[Transaction]] = defaultdict(list)
    for tx in sorted(txs, key=lambda t: t.timestamp):
        outgoing[tx.sender].append(tx)

    findings = []
    for source, sent in outgoing.items():
        if source in services:
            continue
        # collector -> {mule: (tx into mule, tx out of mule)}
        via: dict[str, dict[str, tuple[Transaction, Transaction]]] = defaultdict(dict)
        for first in sent:
            mule = first.receiver
            if mule in services:
                continue
            for second in outgoing.get(mule, ()):
                if second.timestamp <= first.timestamp:
                    continue
                if second.timestamp > first.timestamp + cfg.smurf_window:
                    break
                collector = second.receiver
                if collector in (source, mule) or collector in services:
                    continue
                if cfg.smurf_ratio_min * first.amount <= second.amount <= first.amount:
                    via[collector].setdefault(mule, (first, second))
        for collector, mules in via.items():
            if len(mules) < cfg.smurf_min_mules:
                continue
            pairs = list(mules.values())
            moved = sum(second.amount for _, second in pairs)
            if moved < cfg.smurf_min_total:
                continue
            findings.append(GraphFinding(
                "SMURFING", min(95, 60 + 6 * len(mules)),
                f"{_short(source)} split funds over {len(mules)} mules that sent {moved} "
                f"on to {_short(collector)}",
                (source, *mules.keys(), collector),
                tuple(t.txid for pair in pairs for t in pair)))
    return findings


def find_fan_patterns(txs: list[Transaction], services: set[str],
                      cfg: AMLConfig) -> list[GraphFinding]:
    """Individuals paying (fan-out) or being paid by (fan-in) many parties in a window."""
    findings = []
    for code, own, other in (("FAN_OUT", "sender", "receiver"), ("FAN_IN", "receiver", "sender")):
        grouped: dict[str, list[Transaction]] = defaultdict(list)
        for tx in sorted(txs, key=lambda t: t.timestamp):
            grouped[getattr(tx, own)].append(tx)
        for address, items in grouped.items():
            if address in services:
                continue
            start = 0
            for end in range(len(items)):
                while items[end].timestamp - items[start].timestamp > cfg.fan_window:
                    start += 1
                window = items[start:end + 1]
                parties = {getattr(t, other) for t in window} - services
                if len(parties) >= cfg.fan_threshold:
                    verb = "paid" if code == "FAN_OUT" else "was paid by"
                    findings.append(GraphFinding(
                        code, 35,
                        f"{_short(address)} {verb} {len(parties)} distinct parties within "
                        f"{cfg.fan_window // 3600}h",
                        (address, *sorted(parties)), tuple(t.txid for t in window)))
                    break  # one finding per address and pattern
    return findings


@dataclass
class TaintInfo:
    tainted_in: float = 0.0
    total_in: float = 0.0
    tainted_balance: float = 0.0
    balance: float = 0.0

    @property
    def ratio(self) -> float:
        return self.tainted_in / self.total_in if self.total_in else 0.0


def compute_taint(txs: Iterable[Transaction], sources: set[str]) -> dict[str, TaintInfo]:
    """Haircut taint propagation over the whole history (txs in chain order,
    including genesis allocations). Every coin held by a source is tainted; a
    transfer carries the sender's tainted share of its balance."""
    info: dict[str, TaintInfo] = defaultdict(TaintInfo)
    for tx in txs:
        receiver = info[tx.receiver]
        share = 0.0
        if not tx.is_system:
            sender = info[tx.sender]
            if tx.sender in sources:
                share = float(tx.amount)
            elif sender.balance > 0:
                share = tx.amount * sender.tainted_balance / sender.balance
            sender.balance -= tx.amount
            sender.tainted_balance = max(0.0, sender.tainted_balance - share)
        receiver.balance += tx.amount
        receiver.total_in += tx.amount
        if tx.receiver in sources:
            receiver.tainted_balance = receiver.balance
        else:
            receiver.tainted_balance += share
            receiver.tainted_in += share
    return {address: data for address, data in info.items() if address not in sources}


def analyze(txs: list[Transaction], services: set[str], cfg: AMLConfig) -> list[GraphFinding]:
    return (find_flow_patterns(txs, services, cfg)
            + find_smurfing(txs, services, cfg)
            + find_fan_patterns(txs, services, cfg))
