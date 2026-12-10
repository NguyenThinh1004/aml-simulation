"""Blocks, Merkle roots and Proof-of-Work."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from . import crypto
from .transaction import Transaction


def merkle_root(txids: list[str]) -> str:
    """Bitcoin-style Merkle root: hash pairs level by level, duplicating an odd last item."""
    if not txids:
        return crypto.sha256_hex(b"")
    level = list(txids)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [
            crypto.sha256_hex((level[i] + level[i + 1]).encode()) for i in range(0, len(level), 2)
        ]
    return level[0]


@dataclass
class Block:
    index: int
    timestamp: float
    transactions: list[Transaction]
    previous_hash: str
    difficulty: int
    nonce: int = 0
    merkle_root: str = ""
    hash: str = ""
    # Filled by the chain when the block is appended; not part of the header.
    meta: dict = field(default_factory=dict, compare=False)

    def header(self) -> bytes:
        body = {
            "index": self.index,
            "timestamp": self.timestamp,
            "previous_hash": self.previous_hash,
            "merkle_root": self.merkle_root,
            "difficulty": self.difficulty,
            "nonce": self.nonce,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()

    def compute_hash(self) -> str:
        return crypto.sha256_hex(self.header())

    def compute_merkle_root(self) -> str:
        return merkle_root([tx.txid for tx in self.transactions])

    def meets_difficulty(self, block_hash: str | None = None) -> bool:
        return (block_hash or self.hash).startswith("0" * self.difficulty)

    def mine(self) -> None:
        """Proof-of-Work: find a nonce whose header hash has ``difficulty`` leading hex zeros."""
        self.merkle_root = self.compute_merkle_root()
        self.nonce = 0
        while True:
            candidate = self.compute_hash()
            if self.meets_difficulty(candidate):
                self.hash = candidate
                return
            self.nonce += 1
