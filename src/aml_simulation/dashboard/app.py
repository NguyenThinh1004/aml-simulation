"""Streamlit dashboard for the AML simulation.

Run with ``uv run aml-simulation dashboard`` (or ``streamlit run`` on this file).
"""

from __future__ import annotations

from collections import Counter

import pandas as pd
import plotly.graph_objects as go
import streamlit as st
from pyvis.network import Network

from aml_simulation.aml import AMLConfig, Decision, KYCLevel, TxStatus
from aml_simulation.aml.graph import build_graph
from aml_simulation.aml.rules import default_rules
from aml_simulation.simulation import (
    TYPOLOGIES,
    SimulationConfig,
    SimulationResult,
    evaluate,
    run_simulation,
)

st.set_page_config(page_title="AML Simulation", layout="wide")

# ----------------------------------------------------------------- palette
# Reference data-viz palette: categorical slots for series, status colours for states
# (always shown together with a text label).
SERIES = ["#257de0", "#f47230"]
STATUS_COLOR = {
    "accepted": "#0aac23",
    "released": "#257de0",
    "flagged": "#fbb315",
    "held": "#f18a59",
    "rejected": "#dc3c3d",
    "blocked": "#dc3c3d",
    "invalid": "#9c9c9c",
}
RISK_LEVELS = [  # (lower bound, label, colour)
    (85, "critical", "#dc3c3d"),
    (70, "high", "#f18a59"),
    (40, "medium", "#fbb315"),
    (0, "low", "#9c9c9c"),
]
SERVICE_COLOR = "#257de0"

# vis.js options: settle the layout before drawing, then fit everything in view.
GRAPH_OPTIONS = """
{
  "physics": {
    "solver": "forceAtlas2Based",
    "forceAtlas2Based": {"gravitationalConstant": -60, "springLength": 90,
                         "avoidOverlap": 0.4},
    "stabilization": {"enabled": true, "iterations": 400, "fit": true}
  },
  "edges": {
    "arrows": {"to": {"enabled": true, "scaleFactor": 0.5}},
    "scaling": {"min": 1, "max": 6},
    "smooth": {"type": "continuous"}
  },
  "nodes": {"font": {"size": 13, "face": "system-ui"}, "borderWidth": 1},
  "interaction": {"hover": true, "tooltipDelay": 100}
}
"""


def risk_level(score: float) -> tuple[str, str]:
    for bound, label, colour in RISK_LEVELS:
        if score >= bound:
            return label, colour
    return RISK_LEVELS[-1][1:]


def sim_time(seconds: float) -> str:
    day, rest = divmod(int(seconds), 86_400)
    return f"day {day + 1} {rest // 3600:02d}:{rest % 3600 // 60:02d}"


def style_figure(fig: go.Figure, height: int = 320) -> go.Figure:
    fig.update_layout(height=height, margin={"l": 10, "r": 10, "t": 30, "b": 10},
                      legend={"orientation": "h", "y": 1.12, "x": 0, "traceorder": "normal"},
                      bargap=0.35, bargroupgap=0.08)
    fig.update_xaxes(showgrid=False)
    fig.update_yaxes(gridwidth=1)
    return fig


# ------------------------------------------------------------- simulation
def sidebar() -> SimulationConfig | None:
    st.sidebar.header("Simulation")
    with st.sidebar.form("config"):
        seed = st.number_input("Random seed", 0, 10_000, 42)
        users = st.slider("Users", 20, 200, 80, step=10)
        days = st.slider("Days (one block per hour)", 2, 14, 7)
        tx_rate = st.slider("Normal transfers per block", 2.0, 20.0, 8.0, step=1.0)
        cases = st.slider("Cases per typology", 0, 4, 2)
        typologies = st.multiselect("Laundering typologies", list(TYPOLOGIES),
                                    default=list(TYPOLOGIES))
        st.subheader("AML thresholds")
        large = st.number_input("Reporting threshold", 1_000, 100_000, 10_000, step=1_000)
        travel = st.number_input("Travel Rule threshold", 0, 50_000, 1_000, step=500)
        hold = st.slider("Hold score", 30, 95, 60)
        watch = st.slider("Watchlist score", 30, 95, 70)
        submitted = st.form_submit_button("Run simulation", type="primary")
    if not submitted and "result" in st.session_state:
        return None
    aml = AMLConfig(large_tx_threshold=int(large), travel_rule_threshold=int(travel),
                    hold_score=hold, watchlist_score=watch)
    return SimulationConfig(seed=int(seed), n_users=users, days=days,
                            normal_tx_per_block=tx_rate,
                            typologies={t: cases for t in typologies}, aml=aml)


def run(config: SimulationConfig) -> None:
    with st.spinner("Mining blocks and screening transfers..."):
        st.session_state.result = run_simulation(config)
    for key in ("evm", "evm_accounts", "tampered", "last_outcome"):
        st.session_state.pop(key, None)


def tx_table(result: SimulationResult, txs, show_truth: bool) -> pd.DataFrame:
    monitor = result.monitor
    truth = {s.txid: s.typology for s in result.submissions}
    rows = []
    for tx in txs:
        screening = monitor.results.get(tx.txid)
        row = {
            "txid": tx.txid[:12],
            "time": sim_time(tx.timestamp),
            "from": result.label_of(tx.sender),
            "to": result.label_of(tx.receiver),
            "amount": tx.amount,
            "status": screening.status.value if screening else "genesis",
            "rules": ", ".join(sorted({h.rule for h in screening.hits})) if screening else "",
        }
        if show_truth:
            row["ground truth"] = truth.get(tx.txid) or ""
        rows.append(row)
    return pd.DataFrame(rows)


# ------------------------------------------------------------------- tabs
def tab_overview(result: SimulationResult) -> None:
    monitor, chain = result.monitor, result.chain
    st.markdown(
        "A mini blockchain (ECDSA-signed transfers, Merkle roots, Proof-of-Work) runs normal "
        "traffic mixed with money-laundering cases. A compliance node screens every transfer "
        "before the mempool and analyses the transaction graph after every block.")
    cols = st.columns(6)
    cols[0].metric("Blocks", chain.height)
    cols[1].metric("Transfers submitted", len(result.submissions))
    cols[2].metric("Alerts", len(monitor.alerts))
    cols[3].metric("Held for review", len(monitor.held))
    cols[4].metric("Watchlist", len(monitor.watchlist))
    cols[5].metric("Sanctioned", len(monitor.sanctions))

    left, right = st.columns(2)
    with left:
        st.subheader("Screening outcomes")
        counts = Counter((s.result.status.value, "illicit" if s.typology else "normal")
                         for s in result.submissions)
        statuses = [s.value for s in TxStatus if any(k[0] == s.value for k in counts)]
        groups = ["normal", "illicit"]
        totals = {g: sum(n for (_, grp), n in counts.items() if grp == g) or 1 for g in groups}
        fig = go.Figure()
        for status in statuses:
            raw = [counts[(status, g)] for g in groups]
            fig.add_bar(name=status, y=groups, orientation="h",
                        x=[n / totals[g] for n, g in zip(raw, groups)], customdata=raw,
                        marker={"color": STATUS_COLOR[status],
                                    "line": {"color": "#ffffff", "width": 2}},
                        hovertemplate="%{y}: %{customdata} " + status
                                      + " (%{x:.1%})<extra></extra>")
        fig.update_layout(barmode="stack", xaxis_tickformat=".0%",
                          xaxis_title="share of submitted transfers")
        st.plotly_chart(style_figure(fig, 260))
        st.caption("Normal traffic is almost always accepted; illicit transfers are flagged, "
                   "held, blocked, or fail because an earlier step was stopped.")
    with right:
        st.subheader("Alerts per simulated day")
        frame = pd.DataFrame([{"day": int(a.timestamp // 86_400) + 1, "source": a.source}
                              for a in monitor.alerts])
        if not frame.empty:
            daily = frame.groupby("day").size().reindex(
                range(1, result.config.days + 1), fill_value=0)
            fig = go.Figure(go.Bar(x=daily.index, y=daily.values, marker_color=SERIES[0],
                                   hovertemplate="day %{x}: %{y} alerts<extra></extra>"))
            fig.update_layout(xaxis_title="day", yaxis_title="alerts", showlegend=False)
            st.plotly_chart(style_figure(fig, 260))

    st.subheader("Screening rules")
    st.dataframe(pd.DataFrame([{"rule": r.code, "what it checks": r.description}
                               for r in default_rules()]), hide_index=True)


def tab_blocks(result: SimulationResult, show_truth: bool) -> None:
    chain = result.chain
    index = st.slider("Block", 0, chain.height, min(chain.height, 1))
    block = chain.blocks[index]
    cols = st.columns(4)
    cols[0].metric("Height", block.index)
    cols[1].metric("Transactions", len(block.transactions))
    cols[2].metric("Nonce (PoW)", block.nonce)
    cols[3].metric("Time", sim_time(block.timestamp))
    st.code(f"hash          {block.hash}\nprevious_hash {block.previous_hash}\n"
            f"merkle_root   {block.merkle_root}\ndifficulty    {block.difficulty} "
            "leading hex zeros", language=None)
    st.dataframe(tx_table(result, block.transactions, show_truth), hide_index=True)

    st.subheader("Integrity check")
    c1, c2, c3 = st.columns(3)
    tampered = st.session_state.get("tampered")
    if c1.button("Verify whole chain"):
        ok, reason = chain.verify_chain()
        (st.success if ok else st.error)(reason)
    if c2.button("Tamper: add 1 000 to the first transfer of this block",
                 disabled=index == 0 or not block.transactions or tampered is not None):
        tx = block.transactions[0]
        st.session_state.tampered = (index, tx.amount)
        tx.amount += 1_000
        st.rerun()
    if tampered and c3.button("Undo tampering"):
        block_index, amount = tampered
        chain.blocks[block_index].transactions[0].amount = amount
        del st.session_state["tampered"]
        st.rerun()
    if tampered:
        st.warning(f"Block #{tampered[0]} was modified. Verify the chain to see the "
                   "Merkle root and signature checks catch it.")


def tab_alerts(result: SimulationResult) -> None:
    monitor = result.monitor
    alerts = pd.DataFrame([{
        "id": a.alert_id, "time": sim_time(a.timestamp), "source": a.source, "code": a.code,
        "score": a.score, "message": a.message,
        "wallets": ", ".join(result.label_of(x) for x in a.addresses[:6])
                   + (" ..." if len(a.addresses) > 6 else ""),
    } for a in monitor.alerts])
    st.subheader(f"Alerts ({len(alerts)})")
    if not alerts.empty:
        c1, c2 = st.columns(2)
        sources = c1.multiselect("Source", sorted(alerts.source.unique()))
        codes = c2.multiselect("Code", sorted(alerts.code.unique()))
        view = alerts
        if sources:
            view = view[view.source.isin(sources)]
        if codes:
            view = view[view.code.isin(codes)]
        st.dataframe(view.iloc[::-1], hide_index=True, column_config={
            "score": st.column_config.ProgressColumn("score", min_value=0, max_value=100,
                                                     format="%.0f")})

    st.subheader(f"Review queue ({len(monitor.held)} held)")
    st.caption("Held transfers keep their funds reserved until a compliance officer decides. "
               "Approved transfers enter the mempool and are mined in the next block.")
    for txid, screening in list(monitor.held.items())[:25]:
        tx = screening.tx
        with st.container(border=True):
            c1, c2, c3 = st.columns([6, 1, 1])
            c1.markdown(f"**{result.label_of(tx.sender)} → {result.label_of(tx.receiver)}**: "
                        f"{tx.amount:,} tokens, {sim_time(tx.timestamp)}, score "
                        f"{screening.score:.0f}")
            c1.caption("; ".join(h.reason for h in screening.hits))
            if c2.button("Approve", key=f"ok-{txid}"):
                outcome = monitor.review(txid, approve=True, note="dashboard")
                st.session_state.last_outcome = f"{txid[:12]}: {outcome.status.value}"
                st.rerun()
            if c3.button("Reject", key=f"no-{txid}"):
                monitor.review(txid, approve=False, note="dashboard")
                st.session_state.last_outcome = f"{txid[:12]}: rejected"
                st.rerun()
    if len(monitor.held) > 25:
        st.caption(f"... and {len(monitor.held) - 25} more")
    if st.session_state.get("last_outcome"):
        st.info(st.session_state.last_outcome)
    if st.button(f"Mine next block ({len(result.chain.mempool)} in mempool)"):
        result.mine_next_block()
        st.rerun()


def tab_graph(result: SimulationResult, show_truth: bool) -> None:
    monitor = result.monitor
    txs = [tx for tx, _ in result.chain.transactions()]
    graph = build_graph(txs)
    c1, c2 = st.columns([2, 1])
    scope = c1.radio("Show", ["Suspicious wallets and their counterparties", "All wallets"],
                     horizontal=True)
    hide_services = c2.checkbox("Hide exchange and merchants", value=True)

    flagged_edges = {(a, b) for f in monitor.findings for a, b in
                     zip(f.addresses, f.addresses[1:])}
    for f in monitor.findings:
        if f.code in ("SMURFING", "FAN_OUT", "FAN_IN"):
            flagged_edges |= {(tx.sender, tx.receiver) for tx in txs if tx.txid in f.txids}

    if scope.startswith("Suspicious"):
        core = {r.address for r in monitor.wallet_risk.values() if r.score >= 40}
        core |= {a for f in monitor.findings for a in f.addresses} | set(monitor.sanctions)
        nodes = set(core)
        for address in core:
            if address in graph:
                nodes |= set(graph.successors(address)) | set(graph.predecessors(address))
    else:
        nodes = set(graph.nodes)
    if hide_services:
        nodes -= monitor.kyc.services()
    sub = graph.subgraph(nodes)

    net = Network(height="640px", width="100%", directed=True, cdn_resources="in_line",
                  bgcolor="#ffffff", font_color="#191919")
    net.set_options(GRAPH_OPTIONS)
    for address in sub.nodes:
        risk = monitor.wallet_risk.get(address)
        score = risk.score if risk else 0.0
        service = monitor.kyc.is_service(address)
        level, colour = ("service", SERVICE_COLOR) if service else risk_level(score)
        if address in monitor.sanctions:
            level, colour = "sanctioned", "#dc3c3d"
        actor = result.actors.get(address)
        label = result.label_of(address) if (show_truth or not actor or actor.case_id is None) \
            else f"wallet {address[2:8]}"
        title = (f"{label}\n{address}\nrisk {score:.0f} ({level})\n"
                 f"KYC {monitor.kyc.level(address).name}\n"
                 + "\n".join((risk.reasons if risk else [])[:4]))
        net.add_node(address, label=label, title=title, color=colour,
                     shape="box" if service else "dot",
                     size=10 + min(25, sub.degree(address) * 1.5))
    for a, b, data in sub.edges(data=True):
        hot = (a, b) in flagged_edges
        net.add_edge(a, b, value=max(1, data["amount"] / 2_000),
                     title=f"{data['count']} transfer(s), {data['amount']:,} tokens",
                     color="#f18a59" if hot else "#c2c2c2")
    st.caption(f"{sub.number_of_nodes()} wallets, {sub.number_of_edges()} edges. Node colour = "
               "risk level (grey low, yellow medium, orange high, red critical / sanctioned, "
               "blue box = service). Orange edges belong to a detected pattern. Hover for details.")
    # The HTML is generated here from our own data, so embedding it with JavaScript is safe.
    # Once the initial layout has settled, freeze physics so the view stays fitted.
    freeze = "() => { network.setOptions({physics: false}); network.fit(); }"
    html = net.generate_html(notebook=False).replace(
        "return network;",
        f"network.once('stabilizationIterationsDone', {freeze});"
        f" setTimeout({freeze}, 4000); return network;")
    st.iframe(html, height=660)

    st.subheader("Detected patterns")
    st.dataframe(pd.DataFrame([{
        "pattern": f.code, "score": f.score, "description": f.message,
        "wallets": " → ".join(result.label_of(a) if show_truth else a[:8]
                              for a in f.addresses[:8]),
    } for f in monitor.findings]), hide_index=True)


def tab_wallets(result: SimulationResult, show_truth: bool) -> None:
    monitor = result.monitor
    rows = []
    for risk in sorted(monitor.wallet_risk.values(), key=lambda r: -r.score):
        actor = result.actors.get(risk.address)
        row = {
            "wallet": result.label_of(risk.address) if show_truth else risk.address[:10],
            "address": risk.address,
            "risk": risk.score,
            "level": risk_level(risk.score)[0],
            "KYC": monitor.kyc.level(risk.address).name,
            "balance": result.chain.balance(risk.address),
            **{k: v for k, v in risk.components.items()},
            "top reason": risk.reasons[0] if risk.reasons else "",
        }
        if show_truth:
            row["ground truth"] = (actor.case_id or "normal") if actor else "?"
        rows.append(row)
    frame = pd.DataFrame(rows)
    st.dataframe(frame, hide_index=True, column_config={
        "risk": st.column_config.ProgressColumn("risk", min_value=0, max_value=100,
                                                format="%.0f"),
        "address": None})
    st.caption("Wallet risk = noisy-OR of KYC level, screening hits (weighted 0.7), graph "
               "patterns, taint share and sanctions. Wallets at or above the watchlist score "
               "have their outgoing transfers held.")

    st.subheader("Wallet detail")
    options = frame.address.tolist()
    if not options:
        return
    address = st.selectbox("Wallet", options,
                           format_func=lambda a: f"{result.label_of(a) if show_truth else a}")
    risk = monitor.wallet_risk[address]
    c1, c2 = st.columns([1, 2])
    with c1:
        st.metric("Risk score", f"{risk.score:.0f}")
        st.caption(f"Level: {risk_level(risk.score)[0]}")
        for reason in risk.reasons:
            st.markdown(f"- {reason}")
    with c2:
        txs = [tx for tx, _ in result.chain.transactions()
               if address in (tx.sender, tx.receiver)]
        txs += [s.tx for s in monitor.held.values() if address in (s.tx.sender, s.tx.receiver)]
        st.dataframe(tx_table(result, txs, show_truth), hide_index=True)


def tab_evaluation(result: SimulationResult) -> None:
    evaluation = evaluate(result)
    st.markdown("Every laundering transfer is labelled at generation time, so detection can be "
                "scored. *Real-time* counts only the decision at submission; *overall* also "
                "counts transfers named later by graph analysis or follow-up alerts.")
    st.dataframe(evaluation.summary, hide_index=True)

    table = evaluation.by_typology
    if not table.empty:
        realtime = table["flagged in real time"] / table["transfers planned"]
        overall = table["flagged overall"] / table["transfers planned"]
        st.subheader("Share of planned illicit transfers flagged")
        fig = go.Figure()
        fig.add_bar(name="real-time screening", x=table.typology, y=realtime,
                    marker_color=SERIES[0], hovertemplate="%{x}: %{y:.0%}<extra>real-time</extra>")
        fig.add_bar(name="incl. post-block analysis", x=table.typology, y=overall,
                    marker_color=SERIES[1], hovertemplate="%{x}: %{y:.0%}<extra>overall</extra>")
        fig.update_layout(barmode="group", yaxis_tickformat=".0%", yaxis_range=[0, 1])
        st.plotly_chart(style_figure(fig, 340))
        st.dataframe(table, hide_index=True)

    c1, c2 = st.columns(2)
    with c1:
        st.subheader("Alerts by detector")
        det = evaluation.by_detector.sort_values("alerts")
        fig = go.Figure(go.Bar(x=det.alerts, y=det.source + " / " + det.code, orientation="h",
                               marker_color=SERIES[0],
                               hovertemplate="%{y}: %{x}<extra></extra>"))
        st.plotly_chart(style_figure(fig, 30 + 24 * len(det)))
    with c2:
        st.subheader("Transfer outcomes")
        st.dataframe(evaluation.statuses, hide_index=True)


def tab_onchain(result: SimulationResult) -> None:
    from aml_simulation.onchain import ComplianceChain, ComplianceOracle

    st.markdown(
        "`AMLToken.sol` is an ERC-20 token that enforces AML rules **inside the smart contract**: "
        "blacklist, frozen accounts, KYC transfer limits, risk scores and escrow of large or "
        "risky transfers. Heavy analytics (graph patterns, taint) stay off-chain; a "
        "**compliance oracle** writes their results to the contract. The contract runs on an "
        "in-process EVM (py-evm). Simulation wallets are imported with the same keys, so the "
        "addresses are identical on both chains.")
    monitor = result.monitor

    if "evm" not in st.session_state:
        if st.button("Deploy AMLToken and import wallets", type="primary"):
            with st.spinner("Deploying contract..."):
                evm = ComplianceChain()
                picks: list[str] = []
                for level in (KYCLevel.FULL, KYCLevel.BASIC, KYCLevel.NONE):
                    picks += [a.address for a in result.actors.values()
                              if a.role == "user" and a.kyc == level][:2]
                picks += [r.address for r in monitor.watchlist[:4]]
                picks += list(monitor.sanctions)[:1]
                picks = list(dict.fromkeys(picks))
                for address in picks:
                    actor = result.actors[address]
                    evm.add_wallet(actor.wallet, actor.wallet.label)
                    evm.mint(address, max(5_000, min(50_000, result.chain.balance(address))))
                st.session_state.evm = evm
                st.session_state.evm_accounts = picks
                st.session_state.oracle = ComplianceOracle(monitor, evm)
            st.rerun()
        return

    evm = st.session_state.evm
    accounts = st.session_state.evm_accounts
    oracle = st.session_state.oracle
    st.caption(f"Contract at `{evm.address}`, compliance officer `{evm.officer}`")

    if st.button("Sync off-chain AML results to the contract (oracle)"):
        report = oracle.sync(accounts)
        msg = (f"Synced {report.accounts} accounts: {report.blacklisted} blacklisted, "
               f"{report.high_risk} at or above the hold score. Gas used "
               f"{report.outcome.gas_used:,}.")
        (st.success if report.outcome.ok else st.error)(msg)

    st.subheader("On-chain account state")
    st.dataframe(pd.DataFrame([evm.account_state(a) for a in accounts]), hide_index=True,
                 column_config={"address": None})

    st.subheader("Try a transfer")
    with st.form("transfer"):
        c1, c2, c3 = st.columns(3)
        sender = c1.selectbox("From", accounts, format_func=evm.label)
        receiver = c2.selectbox("To", accounts, index=min(1, len(accounts) - 1),
                                format_func=evm.label)
        amount = c3.number_input("Amount", 1, 1_000_000, 500)
        if st.form_submit_button("Send"):
            outcome = evm.transfer(sender, receiver, int(amount))
            message = outcome.message
            for address, label in evm.labels.items():
                message = message.replace(address, label)
            if not outcome.ok:
                st.error(f"Reverted: {message}")
            elif outcome.message.startswith("held"):
                st.warning(outcome.message)
            else:
                st.success(f"Transferred {amount:,} tokens (gas {outcome.gas_used:,})")

    st.subheader("Escrowed transfers")
    pending = pd.DataFrame(evm.pending())
    if pending.empty:
        st.caption("No transfer has been held yet. Try one at or above 10 000 tokens, or to a "
                   "high-risk account after syncing.")
    else:
        st.dataframe(pending, hide_index=True)
        open_ids = pending[pending.status == "PENDING"].id.tolist()
        if open_ids:
            c1, c2, c3 = st.columns([2, 1, 1])
            pick = c1.selectbox("Pending transfer", open_ids)
            if c2.button("Approve"):
                outcome = evm.approve_pending(int(pick))
                (st.success if outcome.ok else st.error)(outcome.message)
                st.rerun()
            if c3.button("Reject"):
                outcome = evm.reject_pending(int(pick))
                (st.success if outcome.ok else st.error)(outcome.message)
                st.rerun()

    st.subheader("Event log")
    events = [{"block": e["block"], "event": e["event"],
               "details": ", ".join(f"{k}={v}" for k, v in e.items()
                                    if k not in ("block", "log_index", "event"))}
              for e in evm.events()]
    st.dataframe(pd.DataFrame(events).iloc[::-1], hide_index=True)
    if st.button("Reset on-chain demo"):
        for key in ("evm", "evm_accounts", "oracle"):
            st.session_state.pop(key, None)
        st.rerun()


# ------------------------------------------------------------------- main
def main() -> None:
    st.title("Anti-Money-Laundering on a Blockchain")
    config = sidebar()
    if config is not None:
        run(config)
    result: SimulationResult = st.session_state.result
    show_truth = st.sidebar.toggle("Show ground-truth labels", value=True,
                                   help="Reveal which wallets belong to laundering cases "
                                        "(the engine never sees this).")
    st.sidebar.caption(f"Decision ladder: {', '.join(d.name for d in Decision)}")

    tabs = st.tabs(["Overview", "Block explorer", "Alerts & review", "Transaction graph",
                    "Wallet risk", "Evaluation", "On-chain (Solidity)"])
    with tabs[0]:
        tab_overview(result)
    with tabs[1]:
        tab_blocks(result, show_truth)
    with tabs[2]:
        tab_alerts(result)
    with tabs[3]:
        tab_graph(result, show_truth)
    with tabs[4]:
        tab_wallets(result, show_truth)
    with tabs[5]:
        tab_evaluation(result)
    with tabs[6]:
        tab_onchain(result)


main()
