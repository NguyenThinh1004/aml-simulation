"""Signed value transfers between accounts."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from . import crypto

if TYPE_CHECKING:
    from .wallet import Wallet

# Pseudo-sender used only by genesis allocations (minting the initial supply).
SYSTEM_ADDRESS = "0x" + "0" * 40


@dataclass
class Transaction:
    """A transfer of ``amount`` whole tokens from ``sender`` to ``receiver``.

    ``nonce`` gives replay protection: a sender can use each nonce once.
    Unlike Ethereum, nonces need not be consecutive, so that a transaction held
    for compliance review can still be released after later ones went through.

    ``originator_info`` carries the Travel Rule data (name / account of the
    originator) that must accompany transfers above a threshold.
    """

    sender: str
    receiver: str
    amount: int
    nonce: int
    timestamp: float
    originator_info: dict[str, str] | None = None
    memo: str = ""
    public_key: str = ""
    signature: str = ""
    extra: dict[str, Any] = field(default_factory=dict, compare=False)

    @property
    def is_system(self) -> bool:
        return self.sender == SYSTEM_ADDRESS

    def signing_payload(self) -> bytes:
        body = {
            "sender": self.sender,
            "receiver": self.receiver,
            "amount": self.amount,
            "nonce": self.nonce,
            "timestamp": self.timestamp,
            "originator_info": self.originator_info,
            "memo": self.memo,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()

    @property
    def txid(self) -> str:
        """Hash of the signed content. Changing any field changes the id."""
        return crypto.sha256_hex(self.signing_payload())

    def sign(self, wallet: Wallet) -> None:
        if wallet.address != self.sender:
            raise ValueError("wallet does not own the sender address")
        self.public_key = wallet.public_key.hex()
        self.signature = crypto.sign(wallet.private_key, self.signing_payload())

    def verify_signature(self) -> bool:
        if self.is_system or not self.public_key or not self.signature:
            return False
        try:
            public_key = bytes.fromhex(self.public_key)
            if crypto.address_from_public_key(public_key) != self.sender:
                return False
        except ValueError:
            return False
        return crypto.verify(public_key, self.signing_payload(), self.signature)

    def to_dict(self) -> dict[str, Any]:
        return {
            "txid": self.txid,
            "sender": self.sender,
            "receiver": self.receiver,
            "amount": self.amount,
            "nonce": self.nonce,
            "timestamp": self.timestamp,
            "originator_info": self.originator_info,
            "memo": self.memo,
        }
