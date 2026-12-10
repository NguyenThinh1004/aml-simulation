"""Compile ``AMLToken.sol`` and run it on an in-process Ethereum test chain.

The compiled ABI and bytecode are cached in ``contracts/AMLToken.json`` with a hash
of the source, so the project runs without downloading ``solc`` unless the
contract changes. The EVM is py-evm behind ``web3.EthereumTesterProvider``: real
EVM execution, no external node.
"""

from __future__ import annotations

import ast
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from eth_abi import decode as abi_decode
from eth_tester.exceptions import TransactionFailed
from eth_utils import keccak, to_checksum_address
from web3 import EthereumTesterProvider, Web3
from web3.exceptions import ContractCustomError, ContractLogicError
from web3.logs import DISCARD

from ..chain import Wallet

CONTRACTS_DIR = Path(__file__).resolve().parent.parent / "contracts"
SOURCE_PATH = CONTRACTS_DIR / "AMLToken.sol"
ARTIFACT_PATH = CONTRACTS_DIR / "AMLToken.json"
SOLC_VERSION = "0.8.24"
EVM_VERSION = "shanghai"


def _source_hash() -> str:
    return hashlib.sha256(SOURCE_PATH.read_bytes()).hexdigest()


def compile_contract() -> dict[str, Any]:
    import solcx

    if SOLC_VERSION not in {str(v) for v in solcx.get_installed_solc_versions()}:
        solcx.install_solc(SOLC_VERSION)
    output = solcx.compile_standard(
        {
            "language": "Solidity",
            "sources": {"AMLToken.sol": {"content": SOURCE_PATH.read_text()}},
            "settings": {
                "optimizer": {"enabled": True, "runs": 200},
                "evmVersion": EVM_VERSION,
                "outputSelection": {"*": {"*": ["abi", "evm.bytecode.object"]}},
            },
        },
        solc_version=SOLC_VERSION,
    )
    contract = output["contracts"]["AMLToken.sol"]["AMLToken"]
    return {
        "contract": "AMLToken",
        "solc": SOLC_VERSION,
        "evm_version": EVM_VERSION,
        "source_sha256": _source_hash(),
        "abi": contract["abi"],
        "bytecode": "0x" + contract["evm"]["bytecode"]["object"],
    }


def build_artifact(force: bool = False) -> Path:
    if force or not _artifact_is_current():
        ARTIFACT_PATH.write_text(json.dumps(compile_contract(), indent=2))
    return ARTIFACT_PATH


def _artifact_is_current() -> bool:
    if not ARTIFACT_PATH.exists():
        return False
    return json.loads(ARTIFACT_PATH.read_text()).get("source_sha256") == _source_hash()


def load_artifact() -> dict[str, Any]:
    build_artifact()
    return json.loads(ARTIFACT_PATH.read_text())


# --------------------------------------------------------------------- client
KYC_LEVELS = ("NONE", "BASIC", "FULL")
PENDING_STATUS = ("NONE", "PENDING", "APPROVED", "REJECTED")


@dataclass
class TxOutcome:
    ok: bool
    message: str
    events: list[dict[str, Any]] = field(default_factory=list)
    gas_used: int = 0


class ErrorDecoder:
    """Turns revert data of custom Solidity errors into ``Name(arg, ...)`` text."""

    def __init__(self, abi: list[dict]) -> None:
        self._errors = {}
        for item in abi:
            if item["type"] == "error":
                types = [i["type"] for i in item["inputs"]]
                selector = keccak(text=f"{item['name']}({','.join(types)})")[:4].hex()
                self._errors[selector] = (item["name"], types)

    def decode(self, data: str | bytes | None) -> str:
        if isinstance(data, bytes):
            data = data.hex()
        data = (data or "").removeprefix("0x")
        name, types = self._errors.get(data[:8], (None, None))
        if name is None:
            return f"reverted ({data or 'no data'})"
        args = abi_decode(types, bytes.fromhex(data[8:])) if types else ()
        args = [to_checksum_address(a) if t == "address" else a for t, a in zip(types, args)]
        return f"{name}({', '.join(str(a) for a in args)})"

    def decode_exception(self, exc: Exception) -> str:
        """eth-tester reports reverts as ``execution reverted: b'<raw data>'``."""
        message = str(exc).removeprefix("execution reverted: ")
        if message[:2] in ("b'", 'b"'):
            try:
                return self.decode(ast.literal_eval(message))
            except (ValueError, SyntaxError):
                pass
        return message


class ComplianceChain:
    """An ``AMLToken`` deployed on a fresh in-process EVM, with helper methods."""

    def __init__(self, initial_supply: int = 10_000_000) -> None:
        artifact = load_artifact()
        self.w3 = Web3(EthereumTesterProvider())
        self.tester = self.w3.provider.ethereum_tester
        self.officer = self.w3.eth.accounts[0]
        factory = self.w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])
        receipt = self.w3.eth.wait_for_transaction_receipt(
            factory.constructor(initial_supply).transact({"from": self.officer}))
        self.address = receipt.contractAddress
        self.contract = self.w3.eth.contract(address=self.address, abi=artifact["abi"])
        self.errors = ErrorDecoder(artifact["abi"])
        self.labels: dict[str, str] = {self.officer: "officer", self.address: "contract"}
        self._event_types = [e["name"] for e in artifact["abi"] if e["type"] == "event"]

    # -------------------------------------------------------------- accounts
    def add_wallet(self, wallet: Wallet, label: str | None = None, eth: float = 1.0) -> str:
        """Import a simulation wallet (same secp256k1 key -> same address) and fund gas."""
        address = wallet.address
        if address not in self.w3.eth.accounts:
            self.tester.add_account(wallet.private_key_hex)
        self.w3.eth.wait_for_transaction_receipt(self.w3.eth.send_transaction(
            {"from": self.officer, "to": address, "value": self.w3.to_wei(eth, "ether")}))
        self.labels[address] = label or wallet.label or address[:10]
        return address

    def label(self, address: str) -> str:
        return self.labels.get(address, address[:10])

    # --------------------------------------------------------- transactions
    def _send(self, call, sender: str) -> TxOutcome:
        try:
            tx_hash = call.transact({"from": sender})
        except ContractCustomError as exc:
            return TxOutcome(False, self.errors.decode(exc.data))
        except (ContractLogicError, TransactionFailed) as exc:
            return TxOutcome(False, self.errors.decode_exception(exc))
        receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash)
        events = self._decode_events(receipt)
        if receipt.status != 1:
            return TxOutcome(False, "transaction failed", events, receipt.gasUsed)
        held = [e for e in events if e["event"] == "TransferHeld"]
        message = (f"held for review (#{held[0]['id']}): {held[0]['reason']}" if held
                   else "success")
        return TxOutcome(True, message, events, receipt.gasUsed)

    def _decode_events(self, receipt) -> list[dict[str, Any]]:
        decoded = []
        for name in self._event_types:
            event = getattr(self.contract.events, name)
            for log in event().process_receipt(receipt, errors=DISCARD):
                decoded.append({"event": name, "block": log.blockNumber,
                                "log_index": log.logIndex, **dict(log.args)})
        return sorted(decoded, key=lambda e: e["log_index"])

    def transfer(self, sender: str, to: str, amount: int) -> TxOutcome:
        return self._send(self.contract.functions.transfer(to, int(amount)), sender)

    def mint(self, to: str, amount: int) -> TxOutcome:
        return self._send(self.contract.functions.mint(to, int(amount)), self.officer)

    def set_kyc(self, account: str, level: str) -> TxOutcome:
        return self._send(self.contract.functions.setKYC(account, KYC_LEVELS.index(level)),
                          self.officer)

    def set_blacklisted(self, account: str, value: bool, reason: str = "") -> TxOutcome:
        return self._send(self.contract.functions.setBlacklisted(account, value, reason),
                          self.officer)

    def set_frozen(self, account: str, value: bool) -> TxOutcome:
        return self._send(self.contract.functions.setFrozen(account, value), self.officer)

    def set_risk_score(self, account: str, score: int) -> TxOutcome:
        return self._send(self.contract.functions.setRiskScore(account, int(score)),
                          self.officer)

    def set_compliance_data(self, accounts: list[str], levels: list[str], scores: list[int],
                            blacklist: list[bool]) -> TxOutcome:
        call = self.contract.functions.setComplianceData(
            accounts, [KYC_LEVELS.index(lv) for lv in levels], [int(s) for s in scores],
            blacklist)
        return self._send(call, self.officer)

    def approve_pending(self, pending_id: int, officer: str | None = None) -> TxOutcome:
        return self._send(self.contract.functions.approvePending(pending_id),
                          officer or self.officer)

    def reject_pending(self, pending_id: int, officer: str | None = None) -> TxOutcome:
        return self._send(self.contract.functions.rejectPending(pending_id),
                          officer or self.officer)

    def time_travel(self, seconds: int) -> None:
        """Move the chain clock forward (e.g. to reset daily limits)."""
        latest = self.w3.eth.get_block("latest").timestamp
        self.tester.time_travel(latest + seconds)
        self.tester.mine_blocks(1)

    # --------------------------------------------------------------- views
    def balance(self, account: str) -> int:
        return self.contract.functions.balanceOf(account).call()

    def account_state(self, account: str) -> dict[str, Any]:
        f = self.contract.functions
        return {
            "account": self.label(account),
            "address": account,
            "balance": f.balanceOf(account).call(),
            "kyc": KYC_LEVELS[f.kycLevel(account).call()],
            "risk score": f.riskScore(account).call(),
            "blacklisted": f.blacklisted(account).call(),
            "frozen": f.frozen(account).call(),
        }

    def pending(self) -> list[dict[str, Any]]:
        f = self.contract.functions
        rows = []
        for i in range(f.pendingCount().call()):
            sender, to, amount, created, status, reason = f.pendingTransfers(i).call()
            rows.append({"id": i, "from": self.label(sender), "to": self.label(to),
                         "amount": amount, "status": PENDING_STATUS[status], "reason": reason,
                         "created": created})
        return rows

    def events(self) -> list[dict[str, Any]]:
        rows = []
        for name in self._event_types:
            for log in getattr(self.contract.events, name).get_logs(from_block=0):
                args = {k: (self.label(v) if isinstance(v, str) and v.startswith("0x")
                            and len(v) == 42 else v) for k, v in dict(log.args).items()}
                rows.append({"block": log.blockNumber, "log_index": log.logIndex,
                             "event": name, **args})
        return sorted(rows, key=lambda r: (r["block"], r["log_index"]))

