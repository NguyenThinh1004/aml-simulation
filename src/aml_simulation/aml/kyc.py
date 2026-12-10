"""Know-Your-Customer registry and sanctions list."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum


class KYCLevel(IntEnum):
    NONE = 0    # unverified / unhosted wallet
    BASIC = 1   # name + ID document
    FULL = 2    # full due diligence (proof of address, source of funds)


class EntityType:
    INDIVIDUAL = "individual"
    MERCHANT = "merchant"
    EXCHANGE = "exchange"

    # Regulated services whose high fan-in / fan-out is expected; funds are commingled
    # there, so flow tracing does not continue through them.
    SERVICES = frozenset({MERCHANT, EXCHANGE})


@dataclass
class Customer:
    address: str
    level: KYCLevel = KYCLevel.NONE
    entity_type: str = EntityType.INDIVIDUAL
    name: str = ""


class KYCRegistry:
    def __init__(self) -> None:
        self._customers: dict[str, Customer] = {}

    def register(self, address: str, level: KYCLevel, entity_type: str = EntityType.INDIVIDUAL,
                 name: str = "") -> Customer:
        customer = Customer(address, level, entity_type, name)
        self._customers[address] = customer
        return customer

    def get(self, address: str) -> Customer:
        return self._customers.get(address) or Customer(address)

    def level(self, address: str) -> KYCLevel:
        return self.get(address).level

    def is_service(self, address: str) -> bool:
        return self.get(address).entity_type in EntityType.SERVICES

    def services(self) -> set[str]:
        return {a for a, c in self._customers.items() if c.entity_type in EntityType.SERVICES}

    def __iter__(self):
        return iter(self._customers.values())


class SanctionsList:
    def __init__(self) -> None:
        self._entries: dict[str, str] = {}

    def add(self, address: str, reason: str = "sanctioned") -> None:
        self._entries[address] = reason

    def remove(self, address: str) -> None:
        self._entries.pop(address, None)

    def reason(self, address: str) -> str | None:
        return self._entries.get(address)

    def __contains__(self, address: object) -> bool:
        return address in self._entries

    def __iter__(self):
        return iter(self._entries)

    def __len__(self) -> int:
        return len(self._entries)
