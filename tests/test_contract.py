import pytest

from aml_simulation.aml import AMLMonitor, KYCLevel
from aml_simulation.chain import Blockchain, Wallet
from aml_simulation.onchain import ComplianceChain, ComplianceOracle


@pytest.fixture(scope="module")
def wallets():
    return {name: Wallet.from_seed(f"evm-{name}", name)
            for name in ["alice", "bob", "carol", "mallory"]}


@pytest.fixture
def evm(wallets):
    chain = ComplianceChain()
    for wallet in wallets.values():
        chain.add_wallet(wallet)
        chain.mint(wallet.address, 50_000)
    chain.set_kyc(wallets["alice"].address, "FULL")
    chain.set_kyc(wallets["bob"].address, "BASIC")
    return chain


def test_same_key_same_address_on_both_chains(evm, wallets):
    assert wallets["alice"].address in evm.w3.eth.accounts


def test_plain_transfer(evm, wallets):
    a, b = wallets["alice"].address, wallets["bob"].address
    outcome = evm.transfer(a, b, 500)
    assert outcome.ok and outcome.message == "success"
    assert evm.balance(b) == 50_500
    assert [e["event"] for e in outcome.events] == ["Transfer"]


def test_blacklisted_receiver_reverts(evm, wallets):
    a, m = wallets["alice"].address, wallets["mallory"].address
    evm.set_blacklisted(m, True, "OFAC")
    outcome = evm.transfer(a, m, 10)
    assert not outcome.ok and outcome.message.startswith("AddressBlacklisted")
    assert evm.balance(m) == 50_000


def test_kyc_limits(evm, wallets):
    carol, bob = wallets["carol"].address, wallets["bob"].address   # carol has KYC NONE
    outcome = evm.transfer(carol, bob, 3_001)
    assert outcome.message == "ExceedsTransferLimit(3000, 3001)"
    for _ in range(3):
        assert evm.transfer(carol, bob, 3_000).ok
    outcome = evm.transfer(carol, bob, 1_001)
    assert outcome.message == "ExceedsDailyLimit(10000, 10001)"
    evm.time_travel(86_400)
    assert evm.transfer(carol, bob, 1_001).ok


def test_large_transfer_is_escrowed_until_approved(evm, wallets):
    a, b = wallets["alice"].address, wallets["bob"].address
    outcome = evm.transfer(a, b, 12_000)
    assert outcome.ok and "held" in outcome.message
    assert evm.balance(b) == 50_000
    assert evm.balance(evm.address) == 12_000
    assert evm.pending()[0]["status"] == "PENDING"
    # only officers may decide
    assert evm.approve_pending(0, officer=a).message == "NotComplianceOfficer()"
    assert evm.approve_pending(0).ok
    assert evm.balance(b) == 62_000
    assert evm.approve_pending(0).message == "NotPending(0)"


def test_rejected_transfer_is_refunded(evm, wallets):
    a, b = wallets["alice"].address, wallets["bob"].address
    evm.transfer(a, b, 20_000)
    assert evm.reject_pending(0).ok
    assert evm.balance(a) == 50_000


def test_risk_scores(evm, wallets):
    a, b = wallets["alice"].address, wallets["bob"].address
    evm.set_risk_score(b, 70)
    assert "receiver risk score" in evm.transfer(a, b, 100).message
    evm.set_risk_score(b, 90)
    assert evm.transfer(b, a, 100).message == f"RiskTooHigh({b}, 90)"


def test_oracle_pushes_offchain_view(evm, wallets):
    a, m = wallets["alice"], wallets["mallory"]
    chain = Blockchain({a.address: 1_000, m.address: 1_000}, difficulty=1)
    monitor = AMLMonitor(chain)
    monitor.kyc.register(a.address, KYCLevel.FULL)
    monitor.add_sanction(m.address, "stolen funds")
    report = ComplianceOracle(monitor, evm).sync([a.address, m.address])
    assert report.outcome.ok and report.blacklisted == 1
    state = evm.account_state(m.address)
    assert state["blacklisted"] and state["risk score"] == 100
    assert evm.transfer(a.address, m.address, 1).message.startswith("AddressBlacklisted")
    assert any(e["event"] == "BlacklistUpdated" for e in evm.events())
