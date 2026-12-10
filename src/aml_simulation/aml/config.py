"""Tunable thresholds of the AML engine (all amounts in whole tokens, times in seconds)."""

from __future__ import annotations

from dataclasses import dataclass, field

HOUR = 3600
DAY = 24 * HOUR


@dataclass
class KYCLimits:
    per_transaction: int | None
    daily: int | None


def _default_kyc_limits() -> dict[str, KYCLimits]:
    return {
        "NONE": KYCLimits(per_transaction=3_000, daily=10_000),
        "BASIC": KYCLimits(per_transaction=10_000, daily=30_000),
        "FULL": KYCLimits(per_transaction=None, daily=None),
    }


@dataclass
class AMLConfig:
    # --- transaction screening rules -------------------------------------------------
    large_tx_threshold: int = 10_000          # reporting threshold (like a CTR)
    structuring_lower_ratio: float = 0.8      # "just below" = [0.8 * T, T)
    structuring_window: int = DAY
    structuring_min_count: int = 3
    velocity_window: int = HOUR
    velocity_max_tx: int = 6
    travel_rule_threshold: int = 1_000        # FATF Recommendation 16
    kyc_limits: dict[str, KYCLimits] = field(default_factory=_default_kyc_limits)

    # --- decision thresholds (scores are 0..100) --------------------------------------
    flag_score: float = 25
    hold_score: float = 60
    block_score: float = 95
    watchlist_score: float = 70               # wallet risk that puts a wallet on the watchlist

    # --- graph analytics ---------------------------------------------------------------
    analysis_window: int = 7 * DAY            # only recent history is pattern-matched
    hop_window: int = 12 * HOUR               # max delay between consecutive hops of a flow
    flow_ratio_min: float = 0.85              # a hop forwards at least 85% of what came in
    max_hops: int = 8
    min_cycle_hops: int = 3
    min_layering_hops: int = 3
    fan_window: int = DAY
    fan_threshold: int = 6                    # distinct counterparties for fan-in / fan-out
    smurf_window: int = 2 * DAY
    smurf_min_mules: int = 3
    smurf_ratio_min: float = 0.5
    smurf_min_total: int = 3_000               # ignore immaterial amounts
    taint_alert_ratio: float = 0.10           # alert when >= 10% of inflows are tainted

    # --- wallet risk weights --------------------------------------------------------
    kyc_base_risk: dict[str, float] = field(
        default_factory=lambda: {"NONE": 20.0, "BASIC": 8.0, "FULL": 0.0}
    )
    screening_weight: float = 0.7
