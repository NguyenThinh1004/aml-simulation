import itertools

import pytest

from aml_simulation.aml import (
    HOUR,
    AMLConfig,
    AMLMonitor,
    Decision,
    EntityType,
    KYCLevel,
    TxStatus,
    combine_scores,
)
from aml_simulation.aml.graph import compute_taint, find_fan_patterns, find_flow_patterns
from aml_simulation.chain import Blockchain, Wallet

INFO = {"name": "Originator", "account": "ACC-1"}


@pytest.fixture
def world():
    """Seven wallets with funds, a FULL-KYC registry and an exchange."""
    wallets = {name: Wallet.from_seed(f"test-{name}", name)
               for name in ["a", "b", "c", "d", "e", "f", "g", "x"]}
    chain = Blockchain({w.address: 100_000 for w in wallets.values()}, difficulty=1)
    monitor = AMLMonitor(chain)
    for name, w in wallets.items():
        entity = EntityType.EXCHANGE if name == "x" else EntityType.INDIVIDUAL
        monitor.kyc.register(w.address, KYCLevel.FULL, entity)
    return wallets, monitor


def send(monitor, sender, receiver, amount, t, info=INFO):
    return monitor.submit(sender.create_transaction(receiver.address, amount, t, info))


def test_combine_scores_is_noisy_or():
    assert combine_scores([]) == 0
    assert combine_scores([50, 50]) == 75
    assert combine_scores([100, 10]) == 100


def test_clean_transfer_is_accepted(world):
    w, monitor = world
    result = send(monitor, w["a"], w["b"], 500, 10)
    assert result.status == TxStatus.ACCEPTED and not result.hits
    assert monitor.chain.mempool == [result.tx]


def test_sanctioned_receiver_is_blocked(world):
    w, monitor = world
    monitor.add_sanction(w["b"].address, "OFAC SDN")
    result = send(monitor, w["a"], w["b"], 500, 10)
    assert result.decision == Decision.BLOCK
    assert not monitor.chain.mempool


def test_travel_rule_holds_and_officer_can_release(world):
    w, monitor = world
    result = send(monitor, w["a"], w["b"], 5_000, 10, info=None)
    assert result.status == TxStatus.HELD
    assert monitor.chain.spendable(w["a"].address) - monitor.held_amount(w["a"].address) == 95_000
    released = monitor.review(result.txid, approve=True)
    assert released.status == TxStatus.RELEASED
    monitor.mine(20)
    assert monitor.chain.balance(w["b"].address) == 105_000


def test_kyc_limit(world):
    w, monitor = world
    monitor.kyc.register(w["a"].address, KYCLevel.NONE)
    assert send(monitor, w["a"], w["b"], 2_000, 10).status == TxStatus.ACCEPTED
    assert send(monitor, w["a"], w["b"], 4_000, 20).status == TxStatus.HELD
    # 2000 + 2900 + 2900 + 2900 > 10 000 daily limit
    send(monitor, w["a"], w["b"], 2_900, 30)
    send(monitor, w["a"], w["b"], 2_900, 40)
    result = send(monitor, w["a"], w["b"], 2_900, 50)
    assert "KYC_LIMIT" in {h.rule for h in result.hits}


def test_structuring_detected_on_third_split(world):
    w, monitor = world
    results = [send(monitor, w["a"], w["b"], amount, t * HOUR)
               for t, amount in enumerate([9_500, 9_700, 9_400])]
    assert [r.decision for r in results[:2]] == [Decision.ALLOW, Decision.ALLOW]
    assert results[2].decision == Decision.HOLD
    alert = monitor.alerts[-1]
    assert alert.code == "STRUCTURING"
    assert set(alert.txids) == {r.txid for r in results}


def test_large_transaction_is_flagged(world):
    w, monitor = world
    result = send(monitor, w["a"], w["b"], 20_000, 10)
    assert result.decision == Decision.FLAG and result.status == TxStatus.FLAGGED


def _chain_of_txs(w, names, amounts, start=0):
    txs = []
    for i, (src, dst) in enumerate(itertools.pairwise(names)):
        txs.append(w[src].create_transaction(w[dst].address, amounts[i], start + i * HOUR, INFO))
    return txs


def test_flow_patterns_cycle_and_layering(world):
    w, _monitor = world
    cfg = AMLConfig()
    cycle = _chain_of_txs(w, ["a", "b", "c", "a"], [10_000, 9_700, 9_500])
    layering = _chain_of_txs(w, ["d", "e", "f", "g", "x"], [8_000, 7_800, 7_500, 7_300])
    noise = [w["e"].create_transaction(w["b"].address, 100, 0.5 * HOUR)]
    findings = find_flow_patterns(cycle + layering + noise, {w["x"].address}, cfg)
    codes = sorted(f.code for f in findings)
    assert codes == ["CYCLE", "LAYERING"]
    layer = next(f for f in findings if f.code == "LAYERING")
    assert layer.addresses[0] == w["d"].address and layer.addresses[-1] == w["x"].address


def test_flow_requires_value_preservation_and_timing(world):
    w, _ = world
    cfg = AMLConfig()
    too_small = _chain_of_txs(w, ["a", "b", "c", "d"], [10_000, 4_000, 3_900])
    too_slow = [
        w["a"].create_transaction(w["b"].address, 10_000, 0),
        w["b"].create_transaction(w["c"].address, 9_900, 2 * cfg.hop_window),
        w["c"].create_transaction(w["d"].address, 9_800, 2 * cfg.hop_window + HOUR),
    ]
    assert find_flow_patterns(too_small, set(), cfg) == []
    assert find_flow_patterns(too_slow, set(), cfg) == []


def test_fan_out_ignores_services(world):
    w, _ = world
    cfg = AMLConfig(fan_threshold=3)
    txs = [w["a"].create_transaction(w[n].address, 100, i) for i, n in enumerate("bcd")]
    assert [f.code for f in find_fan_patterns(txs, set(), cfg)] == ["FAN_OUT"]
    assert find_fan_patterns(txs, {w["a"].address}, cfg) == []


def test_haircut_taint(world):
    w, monitor = world
    chain = monitor.chain
    # a (dirty source) -> b, which already holds 100 000 clean tokens.
    for tx in [w["a"].create_transaction(w["b"].address, 100_000, 1),
               w["b"].create_transaction(w["c"].address, 50_000, 2)]:
        chain.add_to_mempool(tx)
    chain.mine_block(3)
    taint = compute_taint((tx for tx, _ in chain.transactions(include_genesis=True)),
                          {w["a"].address})
    assert taint[w["b"].address].ratio == pytest.approx(0.5)
    assert taint[w["c"].address].tainted_in == pytest.approx(25_000)


def test_graph_findings_feed_watchlist_and_screening(world):
    w, monitor = world
    for tx in _chain_of_txs(w, ["d", "e", "f", "g"], [8_000, 7_800, 7_500], start=10):
        assert monitor.submit(tx).status == TxStatus.ACCEPTED
    monitor.mine(5 * HOUR)
    assert any(f.code == "LAYERING" for f in monitor.findings)
    hop = monitor.wallet_risk[w["e"].address]
    assert hop.components["graph"] > 0
    # Intermediaries with weaker KYC cross the watchlist line and get held.
    monitor.kyc.register(w["f"].address, KYCLevel.NONE)
    monitor.update_risk()
    assert monitor.wallet_risk[w["f"].address].score >= monitor.config.watchlist_score
    result = send(monitor, w["f"], w["a"], 100, 6 * HOUR)
    assert result.status == TxStatus.HELD
    assert any(h.rule == "WATCHLIST" for h in result.hits)
