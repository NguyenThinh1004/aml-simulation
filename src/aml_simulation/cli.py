"""Command-line entry point: ``aml-simulation run | dashboard | build-contract``."""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
from pathlib import Path

import pandas as pd


def _run(args: argparse.Namespace) -> None:
    from .simulation import TYPOLOGIES, SimulationConfig, evaluate, run_simulation

    typologies = {name: args.cases for name in TYPOLOGIES if name not in args.skip}
    config = SimulationConfig(seed=args.seed, n_users=args.users, days=args.days,
                              normal_tx_per_block=args.tx_per_block,
                              difficulty=args.difficulty, typologies=typologies)
    started = time.perf_counter()
    result = run_simulation(config)
    elapsed = time.perf_counter() - started
    evaluation = evaluate(result)
    monitor = result.monitor
    ok, reason = result.chain.verify_chain()

    pd.set_option("display.width", 200)
    pd.set_option("display.max_columns", 20)
    print(f"Simulated {args.days} days in {elapsed:.1f}s (seed {args.seed})")
    print(f"  blocks mined:        {result.chain.height}")
    print(f"  transfers submitted: {len(result.submissions)}")
    print(f"  alerts raised:       {len(monitor.alerts)}")
    print(f"  held for review:     {len(monitor.held)}")
    print(f"  wallets on watchlist:{len(monitor.watchlist):>4}")
    print(f"  chain integrity:     {'OK' if ok else 'BROKEN'} - {reason}")
    for title, frame in (("Detection quality", evaluation.summary),
                         ("By typology", evaluation.by_typology),
                         ("Transfer outcomes", evaluation.statuses),
                         ("Alerts by detector", evaluation.by_detector)):
        print(f"\n== {title} ==")
        print(frame.to_string(index=False))


def _dashboard(args: argparse.Namespace) -> None:
    app = Path(__file__).parent / "dashboard" / "app.py"
    raise SystemExit(subprocess.call([sys.executable, "-m", "streamlit", "run", str(app),
                                      *args.streamlit_args]))


def _build_contract(args: argparse.Namespace) -> None:
    from .onchain.deploy import build_artifact

    path = build_artifact(force=True)
    print(f"compiled contract written to {path}")


def main(argv: list[str] | None = None) -> None:
    from .simulation import TYPOLOGIES

    parser = argparse.ArgumentParser(
        prog="aml-simulation",
        description="Simulation of anti-money-laundering mechanisms on a blockchain.")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run a simulation and print the evaluation")
    run.add_argument("--seed", type=int, default=42)
    run.add_argument("--users", type=int, default=80)
    run.add_argument("--days", type=int, default=7)
    run.add_argument("--tx-per-block", type=float, default=8.0,
                     help="average normal transfers per block (one block per simulated hour)")
    run.add_argument("--cases", type=int, default=2, help="cases per laundering typology")
    run.add_argument("--skip", nargs="*", default=[], choices=list(TYPOLOGIES),
                     help="typologies to leave out")
    run.add_argument("--difficulty", type=int, default=2, help="Proof-of-Work leading zeros")
    run.set_defaults(func=_run)

    dashboard = sub.add_parser(
        "dashboard", help="open the Streamlit dashboard (extra flags go to streamlit run)")
    dashboard.set_defaults(func=_dashboard)

    build = sub.add_parser("build-contract", help="recompile contracts/AMLToken.sol")
    build.set_defaults(func=_build_contract)

    args, extra = parser.parse_known_args(argv)
    if extra and args.command != "dashboard":
        parser.error(f"unrecognized arguments: {' '.join(extra)}")
    args.streamlit_args = extra
    args.func(args)
