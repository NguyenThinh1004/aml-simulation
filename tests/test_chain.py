import pytest
from eth_account import Account

from aml_simulation.chain import Blockchain, InvalidTransaction, Wallet, merkle_root


@pytest.fixture
def wallets():
    return Wallet.from_seed("alice", "alice"), Wallet.from_seed("bob", "bob")


@pytest.fixture
def chain(wallets):
    alice, bob = wallets
    return Blockchain({alice.address: 1_000, bob.address: 100}, difficulty=2)


def test_address_matches_ethereum_derivation(wallets):
    alice, _ = wallets
    assert Account.from_key(alice.private_key_hex).address == alice.address


def test_seeded_wallets_are_deterministic():
    assert Wallet.from_seed("x").address == Wallet.from_seed("x").address
    assert Wallet.from_seed("x").address != Wallet.from_seed("y").address


def test_signature_roundtrip_and_tamper_detection(wallets):
    alice, bob = wallets
    tx = alice.create_transaction(bob.address, 10, timestamp=1)
    assert tx.verify_signature()
    tx.amount = 999
    assert not tx.verify_signature()


def test_signature_from_wrong_key_rejected(wallets):
    alice, bob = wallets
    tx = alice.create_transaction(bob.address, 10, timestamp=1)
    tx.public_key = bob.public_key.hex()
    assert not tx.verify_signature()


def test_transfer_and_mining(chain, wallets):
    alice, bob = wallets
    chain.add_to_mempool(alice.create_transaction(bob.address, 300, timestamp=10))
    assert chain.spendable(alice.address) == 700
    block = chain.mine_block(timestamp=20)
    assert block.hash.startswith("00")
    assert block.previous_hash == chain.blocks[0].hash
    assert chain.balance(alice.address) == 700
    assert chain.balance(bob.address) == 400
    assert chain.verify_chain()[0]


def test_protocol_rules(chain, wallets):
    alice, bob = wallets
    with pytest.raises(InvalidTransaction, match="insufficient"):
        chain.add_to_mempool(bob.create_transaction(alice.address, 101, timestamp=1))
    tx = alice.create_transaction(bob.address, 5, timestamp=1)
    chain.add_to_mempool(tx)
    with pytest.raises(InvalidTransaction, match="replay"):
        chain.add_to_mempool(tx)
    with pytest.raises(InvalidTransaction, match="insufficient"):
        chain.add_to_mempool(alice.create_transaction(bob.address, 900, timestamp=2), reserved=200)


def test_tampering_breaks_chain(chain, wallets):
    alice, bob = wallets
    chain.add_to_mempool(alice.create_transaction(bob.address, 50, timestamp=1))
    chain.mine_block(timestamp=2)
    chain.add_to_mempool(alice.create_transaction(bob.address, 60, timestamp=3))
    chain.mine_block(timestamp=4)
    chain.blocks[1].transactions[0].amount = 1
    ok, reason = chain.verify_chain()
    assert not ok and "block #1" in reason


def test_merkle_root_order_sensitive():
    assert merkle_root(["a", "b", "c"]) != merkle_root(["b", "a", "c"])
    assert merkle_root(["a"]) == "a"
