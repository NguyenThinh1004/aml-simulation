"""An account-based blockchain with a mempool and Proof-of-Work mining.

This layer only enforces *protocol* rules (valid signature, enough balance,
unused nonce). Compliance (AML) checks live in :mod:`aml_simulation.aml` and act
as a gate in front of :meth:`Blockchain.add_to_mempool`.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator

from .block import Block
from .transaction import SYSTEM_ADDRESS, Transaction

GENESIS_PREVIOUS_HASH = "0" * 64


class InvalidTransaction(Exception):
    """Raised when a transaction breaks a protocol rule."""


class Blockchain:
    def __init__(
        self,
        allocations: dict[str, int],
        difficulty: int = 2,
        genesis_timestamp: float = 0.0,
    ) -> None:
        self.difficulty = difficulty
        self.blocks: list[Block] = []
        self.balances: dict[str, int] = defaultdict(int)
        self.used_nonces: dict[str, set[int]] = defaultdict(set)
        self.mempool: list[Transaction] = []
        self._pending_out: dict[str, int] = defaultdict(int)
        self._pending_nonces: dict[str, set[int]] = defaultdict(set)
        self._tx_location: dict[str, int] = {}
        self._create_genesis(allocations, genesis_timestamp)

    # ------------------------------------------------------------------ genesis
    def _create_genesis(self, allocations: dict[str, int], timestamp: float) -> None:
        txs = [
            Transaction(SYSTEM_ADDRESS, address, int(amount), nonce=i, timestamp=timestamp,
                        memo="genesis allocation")
            for i, (address, amount) in enumerate(allocations.items())
        ]
        genesis = Block(0, timestamp, txs, GENESIS_PREVIOUS_HASH, self.difficulty)
        genesis.mine()
        self._append(genesis)

    # ------------------------------------------------------------------ queries
    @property
    def height(self) -> int:
        return len(self.blocks) - 1

    @property
    def last_block(self) -> Block:
        return self.blocks[-1]

    def balance(self, address: str) -> int:
        return self.balances.get(address, 0)

    def pending_outgoing(self, address: str) -> int:
        return self._pending_out.get(address, 0)

    def spendable(self, address: str) -> int:
        return self.balance(address) - self.pending_outgoing(address)

    def transactions(self, include_genesis: bool = False) -> Iterator[tuple[Transaction, Block]]:
        for block in self.blocks if include_genesis else self.blocks[1:]:
            for tx in block.transactions:
                yield tx, block

    def block_of(self, txid: str) -> Block | None:
        index = self._tx_location.get(txid)
        return None if index is None else self.blocks[index]

    def is_confirmed(self, txid: str) -> bool:
        return txid in self._tx_location

    # --------------------------------------------------------------- validation
    def validate_transaction(self, tx: Transaction, reserved: int = 0) -> None:
        """Check protocol rules. ``reserved`` is extra balance the sender cannot spend
        (e.g. funds of transactions held for review)."""
        if tx.is_system:
            raise InvalidTransaction("system transactions are only allowed in genesis")
        if not isinstance(tx.amount, int) or tx.amount <= 0:
            raise InvalidTransaction("amount must be a positive integer")
        if tx.sender == tx.receiver:
            raise InvalidTransaction("sender and receiver must differ")
        if not tx.verify_signature():
            raise InvalidTransaction("invalid signature")
        if tx.nonce in self.used_nonces[tx.sender] or tx.nonce in self._pending_nonces[tx.sender]:
            raise InvalidTransaction(f"nonce {tx.nonce} already used (replay)")
        available = self.spendable(tx.sender) - reserved
        if tx.amount > available:
            raise InvalidTransaction(f"insufficient funds: has {available}, needs {tx.amount}")

    def add_to_mempool(self, tx: Transaction, reserved: int = 0) -> None:
        self.validate_transaction(tx, reserved)
        self.mempool.append(tx)
        self._pending_out[tx.sender] += tx.amount
        self._pending_nonces[tx.sender].add(tx.nonce)

    # ------------------------------------------------------------------- mining
    def mine_block(self, timestamp: float, max_transactions: int | None = None) -> Block:
        selected = self.mempool[:max_transactions] if max_transactions else list(self.mempool)
        self.mempool = self.mempool[len(selected):]
        for tx in selected:
            self._pending_out[tx.sender] -= tx.amount
            self._pending_nonces[tx.sender].discard(tx.nonce)
        block = Block(self.height + 1, timestamp, selected, self.last_block.hash, self.difficulty)
        block.mine()
        self._append(block)
        return block

    def _append(self, block: Block) -> None:
        for tx in block.transactions:
            if not tx.is_system:
                self.balances[tx.sender] -= tx.amount
                self.used_nonces[tx.sender].add(tx.nonce)
            self.balances[tx.receiver] += tx.amount
            self._tx_location[tx.txid] = block.index
        self.blocks.append(block)

    # ------------------------------------------------------------- integrity
    def verify_chain(self) -> tuple[bool, str]:
        """Re-check every block from scratch: hashes, links, PoW, Merkle roots,
        signatures and balances. Returns ``(ok, reason)``."""
        balances: dict[str, int] = defaultdict(int)
        nonces: dict[str, set[int]] = defaultdict(set)
        previous_hash = GENESIS_PREVIOUS_HASH
        for block in self.blocks:
            where = f"block #{block.index}"
            if block.previous_hash != previous_hash:
                return False, f"{where}: previous_hash does not match the previous block"
            if block.compute_merkle_root() != block.merkle_root:
                return False, f"{where}: Merkle root mismatch (a transaction was modified)"
            if block.compute_hash() != block.hash:
                return False, f"{where}: header hash mismatch"
            if not block.meets_difficulty():
                return False, f"{where}: Proof-of-Work does not meet difficulty"
            for tx in block.transactions:
                if tx.is_system:
                    if block.index != 0:
                        return False, f"{where}: system transaction outside genesis"
                else:
                    if not tx.verify_signature():
                        return False, f"{where}: bad signature on {tx.txid[:12]}"
                    if tx.nonce in nonces[tx.sender]:
                        return False, f"{where}: replayed nonce on {tx.txid[:12]}"
                    if balances[tx.sender] < tx.amount:
                        return False, f"{where}: overspend by {tx.sender}"
                    balances[tx.sender] -= tx.amount
                    nonces[tx.sender].add(tx.nonce)
                balances[tx.receiver] += tx.amount
            previous_hash = block.hash
        return True, f"chain of {len(self.blocks)} blocks is valid"
