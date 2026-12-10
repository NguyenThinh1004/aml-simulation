# AML Simulation: Anti-Money-Laundering on a Blockchain

A simulation of how anti-money-laundering (AML) controls work on blockchain transactions.
It has two layers:

1. **A mini blockchain written in Python.** It has ECDSA-signed transfers, Merkle roots,
   Proof-of-Work and a mempool. A **compliance node** screens every transfer before it reaches the
   mempool and analyses the transaction graph after every block. The simulator mixes normal traffic
   with five money-laundering typologies. Every transfer has a ground-truth label, so detection can
   be measured.
2. **A Solidity smart contract (`AMLToken`)** that enforces AML rules on-chain: blacklist, frozen
   accounts, KYC transfer limits, risk scores and escrow of suspicious transfers. A **compliance
   oracle** pushes the results of the off-chain analysis into the contract.

A Streamlit dashboard shows everything: blocks, alerts, the review queue, the transaction graph,
wallet risk, evaluation metrics and the on-chain contract.

## Quick start

Requires [uv](https://docs.astral.sh/uv/) and Python 3.12.

```bash
uv sync                                   # install dependencies
uv run aml-simulation run --seed 42       # run a simulation and print the evaluation
uv run aml-simulation dashboard           # open the dashboard at http://localhost:8501
uv run pytest                             # run the test suite
```

The compiled contract is committed in `src/aml_simulation/contracts/AMLToken.json`, so no
Solidity compiler is needed. If you edit `AMLToken.sol`, `uv run aml-simulation build-contract`
(or the next deployment) recompiles it with solc 0.8.24. The compiler is downloaded once, which
needs internet.

CLI options:

```
aml-simulation run [--seed N] [--users N] [--days N] [--tx-per-block X] [--cases N]
                   [--skip TYPOLOGY ...] [--difficulty N]
aml-simulation dashboard [streamlit flags, e.g. --server.port 8600]
aml-simulation build-contract
```

## Background: what AML means for blockchains

Money laundering usually has three stages:

- **Placement**: dirty money enters the system.
- **Layering**: it is moved around to hide where it came from.
- **Integration**: it comes back out looking legitimate.

Public blockchains are pseudonymous: every transfer is visible, but addresses are not tied to
identities. Regulators (FATF Recommendations 15/16, the EU AMLR, the US Bank Secrecy Act)
therefore require *virtual asset service providers* (exchanges, custodians) to do the following:

| Control | In this project |
|---|---|
| Know Your Customer (KYC) with risk-based limits | `KYCRegistry`, `KYCLimitRule`, contract `limits` |
| Sanctions screening | `SanctionsList`, `SanctionsRule`, contract `blacklisted` |
| Transaction monitoring with rules | `aml/rules.py` |
| Large-transaction reporting | `LargeTransactionRule`, contract `reportingThreshold` |
| Travel Rule (originator data with transfers) | `TravelRule` |
| Blockchain analytics (tracing flows) | `aml/graph.py`: patterns and taint |
| Holding suspicious transfers for review | `Decision.HOLD`, review queue, contract escrow |

## Architecture

```mermaid
flowchart LR
    W[Wallet<br/>signs tx] --> V{Protocol checks<br/>signature, balance, nonce}
    V -- invalid --> X[Rejected]
    V --> S{AML screening<br/>sanctions, KYC, rules, watchlist}
    S -- ALLOW / FLAG --> M[Mempool]
    S -- HOLD --> R[Review queue<br/>officer approves / rejects]
    S -- BLOCK --> X
    R -- approve --> M
    M --> B[Mine block<br/>Proof-of-Work]
    B --> G[Graph analysis<br/>cycles, layering, smurfing, taint]
    G --> K[Wallet risk scores]
    K -- watchlist --> S
    K -- oracle --> C[AMLToken.sol<br/>on-chain enforcement]
```

The loop between *wallet risk* and *screening* is the point of the design. Graph analysis can only
see a pattern after a few hops are confirmed. Once it does, the wallets involved go on a watchlist,
and their next transfers are held. The remaining steps of the scheme are stopped.

### Project layout

```
src/aml_simulation/
  chain/        crypto.py, wallet.py, transaction.py, block.py, blockchain.py
  aml/          config.py, kyc.py, rules.py, graph.py, risk.py, monitor.py, models.py
  simulation/   scenarios.py (actors, normal traffic, typologies), simulator.py, metrics.py
  contracts/    AMLToken.sol, AMLToken.json (compiled ABI + bytecode)
  onchain/      deploy.py (compile, deploy, call the contract), oracle.py
  dashboard/    app.py (Streamlit)
  cli.py
tests/          chain, AML rules and graph, contract, simulation, dashboard
```

## 1. The blockchain (`chain/`)

- **Keys and addresses.** secp256k1 keys; an address is the last 20 bytes of
  `keccak256(public key)`, exactly as in Ethereum. The same wallet can therefore also sign
  transactions on the EVM that runs the contract.
- **Transactions.** Sender, receiver, amount, nonce, timestamp, Travel Rule originator data and an
  ECDSA signature over the canonical JSON payload. The `txid` is the SHA-256 of that payload.
- **Blocks.** Index, timestamp, previous hash, Merkle root of the txids, difficulty and nonce. Mining
  searches for a nonce whose header hash starts with `difficulty` hex zeros.
- **Account model.** Balances and per-sender nonces, as in Ethereum. Nonces only need to be
  *unique* (replay protection), not consecutive. This is a deliberate change from Ethereum, so that a
  transfer held for compliance review can still be released later.
- **`verify_chain()`** replays everything from genesis. It checks links, hashes, PoW, Merkle roots,
  signatures, nonces and balances. The dashboard can tamper with a block to show the check failing.

## 2. The AML engine (`aml/`)

### Screening rules (before the mempool)

| Rule | Triggers when | Score | Minimum decision |
|---|---|---|---|
| `SANCTIONS` | sender or receiver is sanctioned | 100 | BLOCK |
| `WATCHLIST` | sender / receiver risk ≥ watchlist score (70) | risk | HOLD / FLAG |
| `KYC_LIMIT` | amount > per-transfer limit, or 24 h total > daily limit of the sender's KYC level | 60–65 | HOLD |
| `LARGE_TX` | amount ≥ reporting threshold (10 000) | 30 | FLAG |
| `STRUCTURING` | ≥ 3 transfers in [8 000, 10 000) within 24 h | 85+ | HOLD |
| `VELOCITY` | > 6 transfers within 1 h | 40 | FLAG |
| `TRAVEL_RULE` | amount ≥ 1 000 without originator name and account | 50 | HOLD |

KYC limits: `NONE` 3 000 per transfer and 10 000 per day; `BASIC` 10 000 and 30 000; `FULL`
unlimited.

Hit scores are combined with a **noisy-OR**: `100 · (1 − Π(1 − sᵢ/100))`. Independent signals
reinforce each other but the result never exceeds 100. The final decision is the stricter of
(a) the strongest *minimum decision* among the hits and (b) the score band: FLAG ≥ 25, HOLD ≥ 60,
BLOCK ≥ 95.

### Graph analytics (after each block)

These run on the confirmed history of the last 7 days.

- **Temporal flow paths.** Transfer `t2` continues `t1` if it leaves `t1`'s receiver after `t1`
  arrived, within 12 h, and moves 85–100 % of `t1`'s amount. Flows are never traced *through*
  exchanges or merchants, because funds are mixed there.
  - **CYCLE**: a flow of ≥ 3 hops that returns to its origin (round-tripping).
  - **LAYERING**: a flow of ≥ 3 hops (peel chains, layering through fresh wallets).
- **SMURFING**: a source pays ≥ 3 mules, and each mule forwards 50–100 % to the same collector within
  48 h (at least 3 000 tokens in total).
- **FAN_OUT / FAN_IN**: an individual pays, or is paid by, ≥ 6 distinct parties within 24 h.
- **Taint (haircut method).** Every coin held by a sanctioned address is tainted. A transfer
  carries the sender's tainted share of its balance. A wallet's taint score is the tainted share of
  everything it ever received.

### Wallet risk score

`risk = noisy-OR(KYC base risk, 0.7 × screening hits, graph patterns, taint %, sanctions)`.
The KYC base risk is 20 for NONE, 8 for BASIC and 0 for FULL. Wallets with risk ≥ 70 go on the
**watchlist**. From then on, their outgoing transfers are held and transfers to them are flagged.

## 3. Simulation and evaluation (`simulation/`)

- **Population**: 80 users (KYC 50 % FULL, 35 % BASIC, 15 % NONE), 8 merchants and one exchange.
- **Normal traffic** (Poisson, about 8 transfers per hourly block): purchases, P2P payments, exchange
  deposits and withdrawals, merchant cash-outs and rare large purchases. Amounts are log-normal.
  3 % of honest transfers above the Travel Rule threshold lack originator data.
- **Laundering typologies** (2 cases each by default):

| Typology | What happens |
|---|---|
| `structuring` | 4–6 transfers of 82–99 % of the reporting threshold within 20 h |
| `smurfing` | source → 5–8 mules → collector → cash-out at the exchange in chunks |
| `layering` | peel chain through 4–6 fresh wallets, each forwarding 90–99 % within 1–4 h |
| `round_trip` | funds pass through 2–3 shell accounts and return to the origin |
| `sanctioned_source` | a hacker spreads funds to distributors and is sanctioned 18 h later; distributors keep trying to cash out |

Laundering amounts are planned in advance. When the engine holds or blocks a step, later steps fail
for lack of funds, which shows up as *stopped* in the results.

Example output (`aml-simulation run --seed 42`):

| level | precision | recall | F1 | false-positive rate |
|---|---|---|---|---|
| transactions, real-time screening only | 0.74 | 0.47 | 0.58 | 0.8 % |
| transactions, incl. post-block analysis | 0.84 | 0.87 | 0.86 | 0.8 % |
| wallets | 1.00 | 0.90 | 0.95 | 0 % |

Rules alone catch less than half of the illicit transfers. Layering, round-trips and smurfing are
built from transfers that each look normal. Graph analysis and the watchlist feedback loop bring
recall to about 87 %. False positives come mostly from honest transfers without Travel Rule data
and from NONE-KYC users hitting their limits. Results across seeds are similar (F1 0.79–0.87 for
seeds 7, 42, 123 and 2024).

## 4. The smart contract (`contracts/AMLToken.sol`)

`AMLToken` is an ERC-20 token (no decimals) whose `transfer` / `transferFrom` go through
`_screenedTransfer`:

1. **Revert** if the sender or receiver is `blacklisted` or `frozen`
   (`AddressBlacklisted`, `AccountFrozen`).
2. **Revert** if the sender's `riskScore` ≥ `blockRiskScore` (85) (`RiskTooHigh`).
3. **Revert** if the amount breaks the sender's KYC limits
   (`ExceedsTransferLimit`, `ExceedsDailyLimit`).
4. **Escrow** the transfer if amount ≥ `reportingThreshold`, or if either party's risk ≥
   `holdRiskScore` (60). The tokens move to the contract, a `TransferHeld` event is emitted, and a
   compliance officer calls `approvePending(id)` or `rejectPending(id)` (refund).
5. Otherwise transfer normally.

Compliance officers manage `setKYC`, `setBlacklisted`, `setFrozen` and `setRiskScore`. The
**oracle** (`onchain/oracle.py`) sends one batched `setComplianceData` transaction with the KYC
level, risk score and sanctions status computed off-chain. Graph analytics is too expensive to run
in a contract, so the work is split: off-chain intelligence, on-chain enforcement.

The contract runs on **py-evm** through `web3.EthereumTesterProvider`. That is a real EVM, in
process, with no node to start. Simulation wallets are imported with their private keys, so they
have the same addresses on both chains.

## Dashboard tabs

| Tab | Shows |
|---|---|
| Overview | key figures, screening outcomes for normal vs illicit traffic, alerts per day, rule list |
| Block explorer | block headers and transfers, chain verification, tamper / undo demo |
| Alerts & review | filterable alert list; approve / reject held transfers; mine the next block |
| Transaction graph | interactive network coloured by risk; detected patterns highlighted |
| Wallet risk | all wallets with risk components and reasons; per-wallet history |
| Evaluation | precision / recall vs ground truth, per typology and per detector |
| On-chain (Solidity) | deploy `AMLToken`, sync the oracle, send transfers, approve escrow, event log |

All thresholds can be changed in the sidebar. The "Show ground-truth labels" toggle hides which
wallets belong to laundering cases, so the demo can be run "blind".

## Limitations

- The blockchain is a single node: there is no peer-to-peer network, fork choice or fees.
- Typologies and normal traffic are synthetic and simplified. The metrics show how the controls
  interact; they are not real-world detection rates.
- Detection uses rules, graph patterns and taint, not machine learning.
- Thresholds follow common regulatory values (10 000 reporting, 1 000 Travel Rule) but are not
  tuned for any jurisdiction.
