import os
from typing import Any, Dict

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

DEK_SIZE_BYTES = 32
X25519_KEY_SIZE_BYTES = 32
WRAP_NONCE_SIZE_BYTES = 12
WRAP_INFO = b"sdv-v2-x25519-dek-wrap"


def _parse_hex_bytes(value: Any, field_name: str, expected_len: int | None = None) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field_name} must be a non-empty hex string.")
    clean = value.removeprefix("0x")
    if len(clean) % 2 != 0:
        raise ValueError(f"{field_name} must have even hex length.")
    try:
        raw = bytes.fromhex(clean)
    except ValueError as exc:
        raise ValueError(f"{field_name} contains invalid hex characters.") from exc
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(f"{field_name} must be {expected_len} bytes.")
    return raw


def _derive_wrap_key(
    private_key: X25519PrivateKey,
    peer_public_key: X25519PublicKey,
    salt: bytes,
) -> bytes:
    shared_secret = private_key.exchange(peer_public_key)
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=DEK_SIZE_BYTES,
        salt=salt,
        info=WRAP_INFO,
    )
    return hkdf.derive(shared_secret)


def wrap_dek_x25519(dek: bytes, recipient_pub_bytes: bytes) -> Dict[str, str]:
    """Wrap a 32-byte DEK using an ephemeral X25519 key pair, HKDF-SHA256, and AES-256-GCM."""
    if not isinstance(dek, (bytes, bytearray)) or len(dek) != DEK_SIZE_BYTES:
        raise ValueError(f"dek must be exactly {DEK_SIZE_BYTES} bytes.")
    if (
        not isinstance(recipient_pub_bytes, (bytes, bytearray))
        or len(recipient_pub_bytes) != X25519_KEY_SIZE_BYTES
    ):
        raise ValueError(
            f"recipient_pub_bytes must be exactly {X25519_KEY_SIZE_BYTES} bytes."
        )

    recipient_public = X25519PublicKey.from_public_bytes(bytes(recipient_pub_bytes))
    ephemeral_private = X25519PrivateKey.generate()
    ephemeral_public_bytes = ephemeral_private.public_key().public_bytes_raw()

    wrap_nonce = os.urandom(WRAP_NONCE_SIZE_BYTES)
    wrap_key = _derive_wrap_key(ephemeral_private, recipient_public, salt=wrap_nonce)
    wrapped_dek = AESGCM(wrap_key).encrypt(wrap_nonce, bytes(dek), None)

    return {
        "ephemeral_public_key": ephemeral_public_bytes.hex(),
        "wrap_nonce": wrap_nonce.hex(),
        "wrapped_dek": wrapped_dek.hex(),
    }


def unwrap_dek_x25519(recipient_priv_bytes: bytes, envelope: Dict[str, Any]) -> bytes:
    """Unwrap a 32-byte DEK from an X25519 envelope dictionary."""
    if (
        not isinstance(recipient_priv_bytes, (bytes, bytearray))
        or len(recipient_priv_bytes) != X25519_KEY_SIZE_BYTES
    ):
        raise ValueError(
            f"recipient_priv_bytes must be exactly {X25519_KEY_SIZE_BYTES} bytes."
        )
    if not isinstance(envelope, dict):
        raise ValueError("envelope must be a dictionary.")

    ephemeral_pub_bytes = _parse_hex_bytes(
        envelope.get("ephemeral_public_key"),
        "ephemeral_public_key",
        X25519_KEY_SIZE_BYTES,
    )
    wrap_nonce = _parse_hex_bytes(
        envelope.get("wrap_nonce"),
        "wrap_nonce",
        WRAP_NONCE_SIZE_BYTES,
    )
    wrapped_dek = _parse_hex_bytes(
        envelope.get("wrapped_dek"),
        "wrapped_dek",
    )

    recipient_private = X25519PrivateKey.from_private_bytes(bytes(recipient_priv_bytes))
    ephemeral_public = X25519PublicKey.from_public_bytes(ephemeral_pub_bytes)
    wrap_key = _derive_wrap_key(recipient_private, ephemeral_public, salt=wrap_nonce)

    try:
        dek = AESGCM(wrap_key).decrypt(wrap_nonce, wrapped_dek, None)
    except Exception as exc:
        raise ValueError("Failed to unwrap DEK with X25519 envelope.") from exc

    if len(dek) != DEK_SIZE_BYTES:
        raise ValueError(f"Unwrapped DEK has invalid length: {len(dek)} bytes.")
    return dek