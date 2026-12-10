"""Keys, addresses and ECDSA signatures.

The mini-chain uses the same primitives as Ethereum:

* private keys live on the secp256k1 curve,
* an address is the last 20 bytes of keccak256(uncompressed public key),
  written as an EIP-55 checksummed hex string.

Because addresses are derived exactly like Ethereum addresses, a wallet created
in the simulation can also sign transactions on the EVM that runs the Solidity
compliance contract (see :mod:`aml_simulation.onchain`).

Signatures use ECDSA over SHA-256 (DER encoded) via the ``cryptography`` package.
"""

from __future__ import annotations

import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from eth_utils import keccak, to_checksum_address

CURVE = ec.SECP256K1()
# Order of the secp256k1 group: valid private keys are in [1, N - 1].
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def generate_private_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(CURVE)


def private_key_from_seed(seed: str) -> ec.EllipticCurvePrivateKey:
    """Derive a deterministic key from a text seed (keeps simulations reproducible)."""
    digest = int.from_bytes(hashlib.sha256(seed.encode()).digest(), "big")
    return ec.derive_private_key(digest % (SECP256K1_N - 1) + 1, CURVE)


def private_key_to_hex(private_key: ec.EllipticCurvePrivateKey) -> str:
    return "0x" + private_key.private_numbers().private_value.to_bytes(32, "big").hex()


def public_key_bytes(private_key: ec.EllipticCurvePrivateKey) -> bytes:
    """Uncompressed SEC1 encoding: 0x04 || X (32 bytes) || Y (32 bytes)."""
    return private_key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def address_from_public_key(public_key: bytes) -> str:
    """Ethereum-style address: keccak256 of the 64-byte public key, last 20 bytes."""
    if len(public_key) != 65 or public_key[0] != 0x04:
        raise ValueError("expected an uncompressed secp256k1 public key")
    return to_checksum_address(keccak(public_key[1:])[-20:])


def sign(private_key: ec.EllipticCurvePrivateKey, message: bytes) -> str:
    return private_key.sign(message, ec.ECDSA(hashes.SHA256())).hex()


def verify(public_key: bytes, message: bytes, signature_hex: str) -> bool:
    try:
        key = ec.EllipticCurvePublicKey.from_encoded_point(CURVE, public_key)
        key.verify(bytes.fromhex(signature_hex), message, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return False
    return True
