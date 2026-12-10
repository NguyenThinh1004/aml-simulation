import pytest

from aml_simulation.aml import TxStatus
from aml_simulation.simulation import SimulationConfig, evaluate, run_simulation


@pytest.fixture(scope="module")
def result():
    return run_simulation(SimulationConfig(seed=7, n_users=40, days=5, normal_tx_per_block=5,
                                           difficulty=1))


def test_simulation_is_deterministic():
    config = {"seed": 3, "n_users": 15, "days": 2, "normal_tx_per_block": 3, "difficulty": 1,
              "typologies": {"structuring": 1}}
    a = run_simulation(SimulationConfig(**config))
    b = run_simulation(SimulationConfig(**config))
    assert [s.txid for s in a.submissions] == [s.txid for s in b.submissions]


def test_chain_stays_valid(result):
    assert result.chain.verify_chain()[0]
    assert result.chain.height == 5 * 24


def test_every_typology_is_detected(result):
    evaluation = evaluate(result)
    table = evaluation.by_typology.set_index("typology")
    assert set(table.index) == {"structuring", "smurfing", "layering", "round_trip",
                                "sanctioned_source"}
    assert (table["cases detected"] == table["cases"]).all()


def test_detection_quality(result):
    summary = evaluate(result).summary.set_index("level")
    overall = summary.loc["transactions (incl. post-block analysis)"]
    assert overall["recall"] >= 0.7
    assert overall["precision"] >= 0.6
    assert overall["FPR"] < 0.03


def test_sanctioned_hacker_is_blocked_after_listing(result):
    hacker = next(a for c in result.cases if c.typology == "sanctioned_source"
                  for a in c.actors if a.role == "hacker")
    listed_at = next(c.sanctions[0].time for c in result.cases if c.sanctions)
    after = [s for s in result.submissions
             if s.result.tx.sender == hacker.address and s.time > listed_at]
    assert after and all(s.result.status in (TxStatus.BLOCKED, TxStatus.INVALID) for s in after)


def test_review_and_mine(result):
    monitor = result.monitor
    txid = next(iter(monitor.held))
    assert monitor.review(txid, approve=True).status in (TxStatus.RELEASED, TxStatus.INVALID)
    result.mine_next_block()
    assert result.chain.verify_chain()[0]
