"""Runs normal traffic and laundering cases through the chain and the AML monitor."""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np

from ..aml import DAY, HOUR, AMLConfig, AMLMonitor, EntityType, KYCLevel, ScreeningResult
from ..chain import Blockchain, Wallet
from .scenarios import (
    DURATION,
    GENERATORS,
    Actor,
    Case,
    CaseBuilder,
    PlannedSanction,
    PlannedTx,
    originator_info,
    sample_normal_intent,
)


@dataclass
class SimulationConfig:
    seed: int = 42
    n_users: int = 80
    n_merchants: int = 8
    days: int = 7
    block_interval: int = HOUR
    normal_tx_per_block: float = 8.0
    typologies: dict[str, int] = field(default_factory=lambda: {
        "structuring": 2, "smurfing": 2, "layering": 2, "round_trip": 2, "sanctioned_source": 1,
    })
    difficulty: int = 2
    travel_rule_compliance: float = 0.97    # share of honest transfers that carry originator data
    aml: AMLConfig = field(default_factory=AMLConfig)


@dataclass
class Submission:
    time: float
    result: ScreeningResult
    typology: str | None      # None = normal traffic
    case_id: str | None
    kind: str

    @property
    def txid(self) -> str:
        return self.result.txid


@dataclass
class SimulationResult:
    config: SimulationConfig
    chain: Blockchain
    monitor: AMLMonitor
    actors: dict[str, Actor]
    cases: list[Case]
    submissions: list[Submission]
    end_time: float

    def label_of(self, address: str) -> str:
        actor = self.actors.get(address)
        return actor.wallet.label if actor else address[:10]

    def mine_next_block(self) -> None:
        """Advance time by one block interval (used by the dashboard after reviews)."""
        self.end_time += self.config.block_interval
        self.monitor.mine(self.end_time)


class Simulator:
    def __init__(self, config: SimulationConfig | None = None) -> None:
        self.config = config or SimulationConfig()
        self.rng = np.random.default_rng(self.config.seed)

    # ------------------------------------------------------------------ setup
    def _population(self) -> tuple[list[Actor], list[Actor], Actor]:
        cfg, rng = self.config, self.rng

        def make(label: str, role: str, kyc: KYCLevel, entity: str, balance: int) -> Actor:
            wallet = Wallet.from_seed(f"{cfg.seed}/{label}", label)
            return Actor(wallet, role, kyc, entity, balance)

        levels = [KYCLevel.FULL, KYCLevel.BASIC, KYCLevel.NONE]
        users = [
            make(f"user{i}", "user", levels[rng.choice(3, p=[0.5, 0.35, 0.15])],
                 EntityType.INDIVIDUAL, int(rng.lognormal(np.log(8_000), 0.8)))
            for i in range(cfg.n_users)
        ]
        merchants = [make(f"merchant{i}", "merchant", KYCLevel.FULL, EntityType.MERCHANT, 5_000)
                     for i in range(cfg.n_merchants)]
        exchange = make("exchange", "exchange", KYCLevel.FULL, EntityType.EXCHANGE, 2_000_000)
        return users, merchants, exchange

    def _cases(self, exchange: Actor, horizon: float) -> list[Case]:
        cfg = self.config
        cases = []
        for typology, count in cfg.typologies.items():
            for i in range(count):
                builder = CaseBuilder(f"{typology}-{i + 1}", typology, cfg.seed, self.rng,
                                      exchange, cfg.aml.travel_rule_threshold)
                latest_start = max(6 * HOUR, horizon - DURATION[typology])
                start = float(self.rng.uniform(6 * HOUR, latest_start))
                GENERATORS[typology](builder, start, cfg.aml.large_tx_threshold)
                cases.append(builder.case)
        return cases

    # -------------------------------------------------------------------- run
    def run(self) -> SimulationResult:
        cfg, rng = self.config, self.rng
        n_blocks = cfg.days * DAY // cfg.block_interval
        horizon = n_blocks * cfg.block_interval

        users, merchants, exchange = self._population()
        cases = self._cases(exchange, horizon)
        actors = {a.address: a for a in [*users, *merchants, exchange]}
        for case in cases:
            actors.update({a.address: a for a in case.actors})

        chain = Blockchain({a.address: a.balance for a in actors.values()}, cfg.difficulty)
        monitor = AMLMonitor(chain, cfg.aml)
        for actor in actors.values():
            monitor.kyc.register(actor.address, actor.kyc, actor.entity_type, actor.wallet.label)

        planned: list[PlannedTx | PlannedSanction] = [
            item for case in cases for item in (*case.txs, *case.sanctions)]
        planned.sort(key=lambda item: item.time)
        submissions: list[Submission] = []

        def spendable(address: str) -> int:
            return chain.spendable(address) - monitor.held_amount(address)

        cursor = 0
        for block_index in range(n_blocks):
            start = block_index * cfg.block_interval
            end = start + cfg.block_interval
            events: list[tuple[float, object]] = []
            while cursor < len(planned) and planned[cursor].time < end:
                events.append((planned[cursor].time, planned[cursor]))
                cursor += 1
            for _ in range(rng.poisson(cfg.normal_tx_per_block)):
                events.append((float(rng.uniform(start, end)), None))
            events.sort(key=lambda e: e[0])

            for time, item in events:
                if isinstance(item, PlannedSanction):
                    monitor.add_sanction(item.address, item.reason, time)
                elif isinstance(item, PlannedTx):
                    tx = item.sender.create_transaction(item.receiver, item.amount, time,
                                                        item.originator_info)
                    submissions.append(Submission(time, monitor.submit(tx), item.typology,
                                                  item.case_id, item.typology))
                else:
                    intent = sample_normal_intent(rng, users, merchants, exchange, spendable)
                    if intent is None:
                        continue
                    info = None
                    if (intent.amount >= cfg.aml.travel_rule_threshold
                            and rng.random() < cfg.travel_rule_compliance):
                        info = originator_info(intent.sender.wallet.label, intent.sender.address)
                    tx = intent.sender.wallet.create_transaction(
                        intent.receiver.address, intent.amount, time, info)
                    submissions.append(Submission(time, monitor.submit(tx), None, None,
                                                  intent.kind))
            monitor.mine(end)

        return SimulationResult(cfg, chain, monitor, actors, cases, submissions, horizon)


def run_simulation(config: SimulationConfig | None = None) -> SimulationResult:
    return Simulator(config).run()
