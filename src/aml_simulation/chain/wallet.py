"""Wallets: a key pair plus a local nonce counter."""

from __future__ import annotations

from functools import cached_property

from cryptography.hazmat.primitives.asymmetric import ec

from . import crypto
from .transaction import Transaction


class Wallet:
    def __init__(self, private_key: ec.EllipticCurvePrivateKey, label: str = "") -> None:
        self.private_key = private_key
        self.label = label
        self._next_nonce = 0

    @classmethod
    def generate(cls, label: str = "") -> Wallet:
        return cls(crypto.generate_private_key(), label)

    @classmethod
    def from_seed(cls, seed: str, label: str = "") -> Wallet:
        return cls(crypto.private_key_from_seed(seed), label)

    @cached_property
    def public_key(self) -> bytes:
        return crypto.public_key_bytes(self.private_key)

    @cached_property
    def address(self) -> str:
        return crypto.address_from_public_key(self.public_key)

    @property
    def private_key_hex(self) -> str:
        return crypto.private_key_to_hex(self.private_key)

    def create_transaction(
        self,
        receiver: str,
        amount: int,
        timestamp: float,
        originator_info: dict[str, str] | None = None,
        memo: str = "",
    ) -> Transaction:
        tx = Transaction(
            sender=self.address,
            receiver=receiver,
            amount=int(amount),
            nonce=self._next_nonce,
            timestamp=timestamp,
            originator_info=originator_info,
            memo=memo,
        )
        self._next_nonce += 1
        tx.sign(self)
        return tx

    def __repr__(self) -> str:
        return f"Wallet({self.label or '?'} {self.address})"
