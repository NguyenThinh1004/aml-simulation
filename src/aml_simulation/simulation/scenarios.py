"""Actors, normal traffic and money-laundering typologies with ground-truth labels.

Each typology builds a :class:`Case`: the wallets involved, their starting
balances and a time-ordered plan of transfers. Amounts are planned up front, so
when the AML engine holds or blocks one step the following steps may fail for
lack of funds; that is the engine *disrupting* the scheme.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

import numpy as np

from ..aml import DAY, HOUR, EntityType, KYCLevel
from ..chain import Wallet

TYPOLOGIES = {
    "structuring": "Splitting a large sum into transfers just below the reporting threshold",
    "smurfing": "Fan-out to many money mules who all forward to one collector",
    "layering": "Peel chain through fresh wallets that each forward most of the funds quickly",
    "round_trip": "Funds travel through shell accounts and return to the origin",
    "sanctioned_source": "Hacked funds dispersed before the hacker's address gets sanctioned",
}


@dataclass
class Actor:
    wallet: Wallet
    role: str
    kyc: KYCLevel
    entity_type: str = EntityType.INDIVIDUAL
    balance: int = 0
    case_id: str | None = None

    @property
    def address(self) -> str:
        return self.wallet.address


@dataclass
class PlannedTx:
    time: float
    sender: Wallet
    receiver: str
    amount: int
    originator_info: dict[str, str] | None
    typology: str
    case_id: str


@dataclass
class PlannedSanction:
    time: float
    address: str
    reason: str
    case_id: str


@dataclass
class Case:
    case_id: str
    typology: str
    actors: list[Actor] = field(default_factory=list)
    txs: list[PlannedTx] = field(default_factory=list)
    sanctions: list[PlannedSanction] = field(default_factory=list)


def originator_info(actor_label: str, address: str) -> dict[str, str]:
    return {"name": f"Customer {actor_label}", "account": address[:12]}


class CaseBuilder:
    """Helpers shared by the typology generators."""

    def __init__(self, case_id: str, typology: str, seed: int, rng: np.random.Generator,
                 exchange: Actor, travel_threshold: int, info_rate: float = 0.9) -> None:
        self.case = Case(case_id, typology)
        self.seed = seed
        self.rng = rng
        self.exchange = exchange
        self.travel_threshold = travel_threshold
        self.info_rate = info_rate

    def actor(self, role: str, kyc: KYCLevel, balance: int = 0) -> Actor:
        index = sum(a.role == role for a in self.case.actors)
        label = f"{self.case.case_id}:{role}{index}"
        wallet = Wallet.from_seed(f"{self.seed}/{label}", label)
        actor = Actor(wallet, role, kyc, EntityType.INDIVIDUAL, balance, self.case.case_id)
        self.case.actors.append(actor)
        return actor

    def kyc(self, options: dict[KYCLevel, float]) -> KYCLevel:
        levels = list(options)
        return levels[self.rng.choice(len(levels), p=list(options.values()))]

    def send(self, time: float, sender: Actor, receiver: Actor, amount: float) -> int:
        amount = max(1, int(amount))
        info = None
        if amount >= self.travel_threshold and self.rng.random() < self.info_rate:
            info = originator_info(sender.wallet.label, sender.address)
        self.case.txs.append(PlannedTx(time, sender.wallet, receiver.address, amount, info,
                                       self.case.typology, self.case.case_id))
        return amount

    def uniform(self, low: float, high: float) -> float:
        return float(self.rng.uniform(low, high))


def structuring(b: CaseBuilder, start: float, threshold: int) -> None:
    source = b.actor("launderer", KYCLevel.FULL, 80_000)
    accomplice = b.actor("accomplice", KYCLevel.BASIC, 1_000)
    times = sorted(start + b.uniform(0, 20 * HOUR) for _ in range(int(b.rng.integers(4, 7))))
    for t in times:
        receiver = accomplice if b.rng.random() < 0.5 else b.exchange
        b.send(t, source, receiver, b.uniform(0.82, 0.99) * threshold)


def smurfing(b: CaseBuilder, start: float, threshold: int) -> None:
    source = b.actor("launderer", KYCLevel.FULL, 60_000)
    collector = b.actor("collector", KYCLevel.BASIC, 500)
    received = 0
    latest = start
    for _ in range(int(b.rng.integers(5, 9))):
        mule = b.actor("mule", b.kyc({KYCLevel.BASIC: 0.8, KYCLevel.FULL: 0.2}),
                       int(b.rng.integers(0, 300)))
        t1 = start + b.uniform(0, 4 * HOUR)
        amount = b.send(t1, source, mule, b.uniform(2_000, 5_000))
        t2 = t1 + b.uniform(1 * HOUR, 8 * HOUR)
        received += b.send(t2, mule, collector, amount * b.uniform(0.92, 0.98))
        latest = max(latest, t2)
    # Cash out to the exchange in chunks that stay under the BASIC per-transfer limit.
    t = latest + 12 * HOUR
    remaining = int(received * 0.97)
    while remaining > 0:
        chunk = min(remaining, int(b.uniform(5_000, 7_000)))
        b.send(t, collector, b.exchange, chunk)
        remaining -= chunk
        t += b.uniform(1 * HOUR, 3 * HOUR)


def layering(b: CaseBuilder, start: float, threshold: int) -> None:
    source = b.actor("launderer", KYCLevel.FULL, 100_000)
    hops = [b.actor("hop", b.kyc({KYCLevel.FULL: 0.5, KYCLevel.BASIC: 0.5}))
            for _ in range(int(b.rng.integers(4, 7)))]
    amount = b.uniform(0.5, 0.95) * threshold   # stays under the reporting threshold
    t = start
    sender = source
    for receiver in [*hops, b.exchange]:
        amount = b.send(t, sender, receiver, amount)
        amount *= b.uniform(0.90, 0.99)       # each hop peels off a little
        t += b.uniform(1 * HOUR, 4 * HOUR)
        sender = receiver


def round_trip(b: CaseBuilder, start: float, threshold: int) -> None:
    origin = b.actor("launderer", KYCLevel.FULL, 60_000)
    shells = [b.actor("shell", KYCLevel.FULL, 2_000) for _ in range(int(b.rng.integers(2, 4)))]
    amount = b.uniform(0.4, 0.95) * threshold
    t = start
    sender = origin
    for receiver in [*shells, origin]:
        amount = b.send(t, sender, receiver, amount)
        amount *= b.uniform(0.93, 0.99)
        t += b.uniform(2 * HOUR, 10 * HOUR)
        sender = receiver


def sanctioned_source(b: CaseBuilder, start: float, threshold: int) -> None:
    hacker = b.actor("hacker", KYCLevel.BASIC, 120_000)
    distributors = [b.actor("distributor", b.kyc({KYCLevel.BASIC: 0.6, KYCLevel.NONE: 0.4}))
                    for _ in range(int(b.rng.integers(3, 5)))]
    # Dispersal: first wave before the address is identified, second wave after.
    plan: list[tuple[float, Actor, float]] = []
    for i in range(8):
        plan.append((start + i * b.uniform(3 * HOUR, 6 * HOUR),
                     distributors[i % len(distributors)], b.uniform(2_000, 2_900)))
    for t, distributor, amount in plan:
        b.send(t, hacker, distributor, amount)
    listing_time = start + 18 * HOUR
    b.case.sanctions.append(PlannedSanction(listing_time, hacker.address,
                                            "address linked to exchange hack", b.case.case_id))
    # Distributors try to move the funds on: to a second-level wallet, then cash out.
    for distributor in distributors:
        second = b.actor("cashout", KYCLevel.BASIC, 0)
        t = listing_time + b.uniform(6 * HOUR, 24 * HOUR)
        amount = b.send(t, distributor, second, b.uniform(1_500, 2_500))
        b.send(t + b.uniform(2 * HOUR, 8 * HOUR), second, b.exchange, amount * 0.98)


GENERATORS: dict[str, Callable[[CaseBuilder, float, int], None]] = {
    "structuring": structuring,
    "smurfing": smurfing,
    "layering": layering,
    "round_trip": round_trip,
    "sanctioned_source": sanctioned_source,
}

# How long each typology needs to play out, so cases are scheduled to finish in time.
DURATION = {
    "structuring": 1 * DAY,
    "smurfing": 2 * DAY,
    "layering": 1 * DAY,
    "round_trip": 2 * DAY,
    "sanctioned_source": 3 * DAY,
}


# ------------------------------------------------------------------- normal traffic
NORMAL_KINDS = {
    # kind: (probability, log-normal median, sigma)
    "purchase": (0.55, 80, 0.9),
    "p2p": (0.25, 300, 1.0),
    "deposit": (0.09, 1_500, 0.8),
    "withdrawal": (0.08, 1_500, 0.8),
    "merchant_cashout": (0.02, 0, 0),
    "large_purchase": (0.01, 12_000, 0.3),
}


@dataclass
class NormalIntent:
    kind: str
    sender: Actor
    receiver: Actor
    amount: int


def sample_normal_intent(rng: np.random.Generator, users: list[Actor], merchants: list[Actor],
                         exchange: Actor, spendable: Callable[[str], int]) -> NormalIntent | None:
    kinds = list(NORMAL_KINDS)
    kind = kinds[rng.choice(len(kinds), p=[NORMAL_KINDS[k][0] for k in kinds])]
    _, median, sigma = NORMAL_KINDS[kind]

    def pick(pool: list[Actor]) -> Actor:
        return pool[int(rng.integers(len(pool)))]

    sender = pick(users)
    if kind == "purchase":
        receiver = pick(merchants)
    elif kind in ("p2p", "large_purchase"):
        receiver = pick(users)
        if kind == "large_purchase" and sender.kyc != KYCLevel.FULL:
            return None
    elif kind == "deposit":
        receiver = exchange
    elif kind == "withdrawal":
        sender, receiver = exchange, pick(users)
    else:  # merchant_cashout
        sender, receiver = pick(merchants), exchange
    if sender.address == receiver.address:
        return None

    available = spendable(sender.address)
    if kind == "merchant_cashout":
        amount = int(available * rng.uniform(0.3, 0.7))
        if amount < 500:
            return None
    else:
        amount = max(1, int(rng.lognormal(np.log(median), sigma)))
    if amount > available:
        amount = available // 2
    if amount < 1:
        return None
    return NormalIntent(kind, sender, receiver, amount)
