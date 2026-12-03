import hashlib
import json
import os
from collections.abc import Mapping
from typing import Any, Dict, List, Union

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

try:
    from src.crypto.aad_builder import (
        NONCE_SIZE,
        TAG_SIZE,
        build_metadata,
        signer_id_from_ed25519_public_key,
    )
    from src.crypto.signature_manager import public_key_from_private
    from src.crypto.x25519_envelope import (
        X25519_KEY_SIZE_BYTES,
        unwrap_dek_x25519,
        wrap_dek_x25519,
    )
except ModuleNotFoundError:
    from aad_builder import (
        NONCE_SIZE,
        TAG_SIZE,
        build_metadata,
        signer_id_from_ed25519_public_key,
    )
    from signature_manager import public_key_from_private
    from x25519_envelope import (
        X25519_KEY_SIZE_BYTES,
        unwrap_dek_x25519,
        wrap_dek_x25519,
    )

V2_VERSION = 2
V2_KEM = "X25519-HKDF-SHA256"
V2_CIPHER = "AES-256-GCM"
V2_AAD_DOMAIN = b"vault-v2-aad"
V2_SIG_DOMAIN = b"vault-v2-signature"


class IntegrityError(RuntimeError, ValueError):
    """Raised when container decryption or integrity verification fails."""
    pass


def is_v2_container(container: Any) -> bool:
    """Return True if the container dictionary uses the v2 X25519 format."""
    return isinstance(container, dict) and container.get("version") == V2_VERSION


def is_v1_container(container: Any) -> bool:
    """Return True if the container dictionary uses the legacy v1 (secp256k1) format."""
    if not isinstance(container, dict) or container.get("version") == V2_VERSION:
        return False
    meta = container.get("metadata")
    return isinstance(meta, dict) and meta.get("version") == 1


def _normalize_x25519_public_key(pub_key_hex: str) -> str:
    """Validates and normalizes a 32-byte X25519 public key to lowercase hex."""
    if not isinstance(pub_key_hex, str) or not pub_key_hex:
        raise ValueError("X25519 public key must be a non-empty hex string.")
    clean_hex = pub_key_hex.removeprefix("0x").lower()
    raw = bytes.fromhex(clean_hex)
    if len(raw) != X25519_KEY_SIZE_BYTES:
        raise ValueError(f"X25519 public key must be {X25519_KEY_SIZE_BYTES} bytes.")
    return clean_hex


def _x25519_key_id(pub_key_hex: str) -> str:
    """Derives a deterministic SHA-256 key_id from an X25519 public key."""
    return hashlib.sha256(bytes.fromhex(pub_key_hex)).hexdigest()


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _build_aad_v2(metadata: dict, recipients: list[dict]) -> bytes:
    payload = {
        "version": V2_VERSION,
        "kem": V2_KEM,
        "cipher": V2_CIPHER,
        "metadata": metadata,
        "recipients": recipients,
    }
    return V2_AAD_DOMAIN + b"\x00" + _canonical_json_bytes(payload)


def _v2_signing_payload(container: dict) -> bytes:
    body = {
        "version": container["version"],
        "kem": container["kem"],
        "cipher": container["cipher"],
        "metadata": container["metadata"],
        "recipients": container["recipients"],
        "nonce": container["nonce"],
        "ciphertext": container["ciphertext"],
        "tag": container["tag"],
        "signer_id": container["signer_id"],
    }
    return V2_SIG_DOMAIN + b"\x00" + _canonical_json_bytes(body)


def validate_v2_container(container: dict) -> None:
    if not isinstance(container, dict) or container.get("version") != V2_VERSION:
        raise IntegrityError("Invalid or unsupported container version (expected v2).")
    required = (
        "version",
        "kem",
        "cipher",
        "metadata",
        "recipients",
        "nonce",
        "ciphertext",
        "tag",
        "signer_id",
        "signature",
    )
    for field in required:
        if field not in container:
            raise IntegrityError(f"Missing required v2 container field: '{field}'.")
    if container["kem"] != V2_KEM or container["cipher"] != V2_CIPHER:
        raise IntegrityError("Unsupported v2 container cryptographic parameters.")
    if not isinstance(container["recipients"], list) or len(container["recipients"]) < 2:
        raise IntegrityError("v2 container must contain at least 2 recipients.")
    if not isinstance(container["signer_id"], str) or not container["signer_id"]:
        raise IntegrityError("Missing signer_id in v2 container.")
    if not isinstance(container["signature"], str) or not container["signature"]:
        raise IntegrityError("Missing signature in v2 container.")


def _sign_v2_container(container_body: dict, signing_private_key: str) -> dict:
    priv_bytes = bytes.fromhex(signing_private_key.removeprefix("0x"))
    priv_key = Ed25519PrivateKey.from_private_bytes(priv_bytes)
    pub_bytes = priv_key.public_key().public_bytes_raw()
    signer_id = signer_id_from_ed25519_public_key(pub_bytes)

    container = dict(container_body)
    container["signer_id"] = signer_id
    signature = priv_key.sign(_v2_signing_payload(container))
    container["signature"] = signature.hex()
    return container


def verify_v2_container(container: dict, trusted_public_key_hex: str) -> None:
    """Verify the Ed25519 signature of a v2 container."""
    validate_v2_container(container)
    try:
        pub_bytes = bytes.fromhex(trusted_public_key_hex.removeprefix("0x"))
        pub_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        sig_bytes = bytes.fromhex(container["signature"])
        pub_key.verify(sig_bytes, _v2_signing_payload(container))
    except Exception as exc:
        raise IntegrityError("Signature verification failed. Container rejected.") from exc


class HybridVault:
    DEK_SIZE_BYTES = 32  # 256-bit symmetric key for AES-GCM

    @classmethod
    def encrypt_hybrid(
        cls,
        file_bytes: bytes,
        filename: str,
        recipients: Union[Dict[str, str], List[Dict[str, str]]],
        *,
        signing_private_key: str,
        registry=None,
        now=None,
    ) -> dict:
        """Encrypt and sign a v2 container using X25519 + HKDF-SHA256 + AES-256-GCM + Ed25519."""
        if not isinstance(file_bytes, (bytes, bytearray)):
            raise TypeError("file_bytes must be raw bytes or bytearray.")

        recipients_map: Dict[str, str] = {}
        explicit_key_ids: Dict[str, str] = {}

        if isinstance(recipients, dict):
            for uid, pk in recipients.items():
                recipients_map[uid] = _normalize_x25519_public_key(pk)
        elif isinstance(recipients, list):
            for entry in recipients:
                if not isinstance(entry, dict) or "id" not in entry or "public_key" not in entry:
                    raise ValueError("Each recipient in list must contain 'id' and 'public_key'.")
                recipient_id = entry["id"]
                if recipient_id in recipients_map:
                    raise ValueError(f"Duplicate recipient identifier detected: '{recipient_id}'.")
                normalized_pub = _normalize_x25519_public_key(entry["public_key"])
                recipients_map[recipient_id] = normalized_pub
                derived_key_id = _x25519_key_id(normalized_pub)
                if entry.get("key_id"):
                    if str(entry["key_id"]).lower() != derived_key_id:
                        raise ValueError(
                            f"Recipient '{recipient_id}' key_id does not match its public_key."
                        )
                    explicit_key_ids[recipient_id] = derived_key_id
        else:
            raise TypeError("recipients must be a dictionary or a list of dictionaries.")

        if len(recipients_map) < 2:
            raise ValueError("Encryption requires at least 2 distinct authorized recipients.")

        _validate_lifecycle_for_encrypt(
            registry,
            recipients_map,
            explicit_key_ids,
            signing_private_key,
            now=now,
        )

        dek = os.urandom(cls.DEK_SIZE_BYTES)

        recipient_entries: list[dict] = []
        for uid in sorted(recipients_map.keys()):
            pub_hex = recipients_map[uid]
            envelope = wrap_dek_x25519(dek, bytes.fromhex(pub_hex))
            recipient_entries.append(
                {
                    "id": uid,
                    "key_id": explicit_key_ids.get(uid, _x25519_key_id(pub_hex)),
                    "ephemeral_public_key": envelope["ephemeral_public_key"],
                    "wrap_nonce": envelope["wrap_nonce"],
                    "wrapped_dek": envelope["wrapped_dek"],
                }
            )

        metadata = build_metadata(filename=filename)
        aad_bytes = _build_aad_v2(metadata, recipient_entries)

        nonce = os.urandom(NONCE_SIZE)
        ciphertext_with_tag = AESGCM(dek).encrypt(nonce, bytes(file_bytes), aad_bytes)
        ciphertext = ciphertext_with_tag[:-TAG_SIZE]
        tag = ciphertext_with_tag[-TAG_SIZE:]

        container_body = {
            "version": V2_VERSION,
            "kem": V2_KEM,
            "cipher": V2_CIPHER,
            "metadata": metadata,
            "recipients": recipient_entries,
            "nonce": nonce.hex(),
            "ciphertext": ciphertext.hex(),
            "tag": tag.hex(),
        }
        return _sign_v2_container(container_body, signing_private_key)


encrypt_hybrid = HybridVault.encrypt_hybrid
encrypt_hybrid_v2 = HybridVault.encrypt_hybrid


def _secp256k1_key_id_from_private(private_key_hex: str) -> str:
    """Derives the SHA-256 key_id of the compressed secp256k1 public key from a private key."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    clean_hex = private_key_hex.removeprefix("0x")
    priv = ec.derive_private_key(int(clean_hex, 16), ec.SECP256K1())
    pub_bytes = priv.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.CompressedPoint,
    )
    return hashlib.sha256(pub_bytes).hexdigest()


def decrypt_hybrid_v1(
    container: dict,
    user_id: str,
    private_key: str,
    *,
    trusted_signers: Mapping[str, str],
    registry=None,
    now=None,
    recovery: bool = False,
) -> bytes:
    """Decrypt a legacy v1 (ECIES/secp256k1) container after authenticating its Ed25519 signature."""
    try:
        from ecies import decrypt as ecies_decrypt
    except ImportError as exc:
        raise RuntimeError(
            "Legacy v1 decryption requires 'eciespy' and 'coincurve'."
        ) from exc

    try:
        from src.crypto.aad_builder import (
            ContainerFormatError,
            aad_from_container,
            validate_container,
        )
        from src.crypto.signature_manager import (
            SignatureVerificationError,
            verify_container,
        )
    except ModuleNotFoundError:
        from aad_builder import (
            ContainerFormatError,
            aad_from_container,
            validate_container,
        )
        from signature_manager import (
            SignatureVerificationError,
            verify_container,
        )

    try:
        validate_container(container)
    except ContainerFormatError as exc:
        raise IntegrityError("Invalid or unsigned v1 container.") from exc

    if not isinstance(trusted_signers, Mapping) or not trusted_signers:
        raise IntegrityError("A non-empty trusted signer registry is required.")

    trusted_public_key = trusted_signers.get(container["signer_id"])
    if not isinstance(trusted_public_key, str):
        raise IntegrityError("Unknown or untrusted document signer.")

    try:
        verify_container(container, trusted_public_key)
    except (SignatureVerificationError, ContainerFormatError, ValueError) as exc:
        raise IntegrityError("Signature verification failed. Container rejected.") from exc

    _validate_lifecycle_for_decrypt(
        registry,
        container,
        user_id,
        now=now,
        recovery=recovery,
    )

    recipient_entry = next(
        (rec for rec in container["recipients"] if rec.get("id") == user_id),
        None,
    )
    if recipient_entry is None:
        raise ValueError(
            f"Access denied: User '{user_id}' is not authorized for this container."
        )

    expected_key_id = recipient_entry.get("key_id")
    if isinstance(expected_key_id, str) and expected_key_id:
        try:
            derived_key_id = _secp256k1_key_id_from_private(private_key)
        except Exception as exc:
            raise ValueError(
                "Decryption error: Incorrect private key or corrupted container."
            ) from exc
        if derived_key_id != expected_key_id.lower():
            raise ValueError(
                f"Decryption error: Private key does not match registered key_id for user '{user_id}'."
            )

    try:
        enc_dek_bytes = bytes.fromhex(recipient_entry["encrypted_key"])
        dek = ecies_decrypt(private_key, enc_dek_bytes)
    except Exception as exc:
        raise ValueError(
            "Decryption error: Incorrect private key or corrupted container."
        ) from exc

    aad_data = aad_from_container(container)
    nonce = bytes.fromhex(container["nonce"])
    ciphertext = bytes.fromhex(container["ciphertext"])
    tag = bytes.fromhex(container["tag"])

    try:
        return AESGCM(dek).decrypt(nonce, ciphertext + tag, aad_data)
    except Exception as exc:
        raise IntegrityError(
            "Integrity failure: The file or metadata has been tampered with."
        ) from exc


def decrypt_hybrid(
    container: dict,
    user_id: str,
    private_key: str,
    *,
    trusted_signers: Mapping[str, str],
    registry=None,
    now=None,
    recovery: bool = False,
) -> bytes:
    """Decrypt a v2 (X25519) or legacy v1 (secp256k1) container ONLY after authenticating the Ed25519 signature."""
    if is_v1_container(container):
        return decrypt_hybrid_v1(
            container,
            user_id,
            private_key,
            trusted_signers=trusted_signers,
            registry=registry,
            now=now,
            recovery=recovery,
        )

    validate_v2_container(container)

    if not isinstance(trusted_signers, Mapping) or not trusted_signers:
        raise IntegrityError("A non-empty trusted signer registry is required.")

    trusted_public_key = trusted_signers.get(container["signer_id"])
    if not isinstance(trusted_public_key, str):
        raise IntegrityError("Unknown or untrusted document signer.")

    verify_v2_container(container, trusted_public_key)

    _validate_lifecycle_for_decrypt(
        registry,
        container,
        user_id,
        now=now,
        recovery=recovery,
    )

    recipient_entry = next(
        (rec for rec in container["recipients"] if rec.get("id") == user_id),
        None,
    )
    if recipient_entry is None:
        raise ValueError(
            f"Access denied: User '{user_id}' is not authorized for this container."
        )

    try:
        priv_bytes = bytes.fromhex(private_key.removeprefix("0x"))
        derived_pub_hex = (
            X25519PrivateKey.from_private_bytes(priv_bytes)
            .public_key()
            .public_bytes_raw()
            .hex()
        )
        derived_key_id = _x25519_key_id(derived_pub_hex)
    except Exception as exc:
        raise ValueError(
            "Decryption error: Incorrect private key or corrupted container."
        ) from exc

    expected_key_id = recipient_entry.get("key_id")
    if not isinstance(expected_key_id, str) or expected_key_id.lower() != derived_key_id:
        raise ValueError(
            f"Decryption error: Private key does not match registered key_id for user '{user_id}'."
        )

    try:
        dek = unwrap_dek_x25519(priv_bytes, recipient_entry)
    except Exception as exc:
        raise ValueError(
            "Decryption error: Incorrect private key or corrupted container."
        ) from exc

    aad_data = _build_aad_v2(container["metadata"], container["recipients"])
    nonce = bytes.fromhex(container["nonce"])
    ciphertext = bytes.fromhex(container["ciphertext"])
    tag = bytes.fromhex(container["tag"])

    try:
        return AESGCM(dek).decrypt(nonce, ciphertext + tag, aad_data)
    except Exception as exc:
        raise IntegrityError(
            "Integrity failure: The file or metadata has been tampered with."
        ) from exc


decrypt_hybrid_v2 = decrypt_hybrid
decrypt_container = decrypt_hybrid


def _extract_recipient_key_id(container: dict, user_id: str) -> str:
    """Returns the recipient key_id recorded in the container for user_id."""
    for rec in container.get("recipients", []):
        if isinstance(rec, dict) and rec.get("id") == user_id:
            key_id = rec.get("key_id")
            if not isinstance(key_id, str) or not key_id:
                raise ValueError(f"Missing key_id for user '{user_id}' in container.")
            return key_id
    raise ValueError(f"Access denied: User '{user_id}' is not authorized for this container.")


def _validate_lifecycle_for_encrypt(
    registry,
    recipients_map: Dict[str, str],
    explicit_key_ids: Dict[str, str],
    signing_private_key: str,
    now=None,
) -> None:
    """Validate X25519 recipients and Ed25519 signer against the lifecycle registry."""
    if registry is None:
        return
    try:
        from src.crypto.key_lifecycle import check_key_usable
    except ModuleNotFoundError:
        from key_lifecycle import check_key_usable

    for recipient_id, pub_hex in recipients_map.items():
        derived_key_id = _x25519_key_id(pub_hex)
        key_id = explicit_key_ids.get(recipient_id, derived_key_id)
        if key_id != derived_key_id:
            raise ValueError(
                f"Recipient '{recipient_id}' key_id does not match its public_key."
            )
        entry = check_key_usable(registry, key_id, "encrypt_to", now=now)
        if entry.get("user_id") != recipient_id:
            raise ValueError(f"Recipient key does not belong to user '{recipient_id}'.")
        registered_pub = entry.get("public_key")
        if (
            not isinstance(registered_pub, str)
            or _normalize_x25519_public_key(registered_pub) != pub_hex
        ):
            raise ValueError(
                f"Recipient '{recipient_id}' public_key does not match the registered key."
            )

    pub_hex = public_key_from_private(signing_private_key)
    signer_id = signer_id_from_ed25519_public_key(bytes.fromhex(pub_hex))
    check_key_usable(registry, signer_id, "sign", now=now)


def _validate_lifecycle_for_decrypt(
    registry,
    container: dict,
    user_id: str,
    recipient_key_id: str | None = None,
    *,
    now=None,
    recovery: bool = False,
) -> str | None:
    """Validate signer and recipient key states before unlocking or decrypting."""
    if registry is None:
        return recipient_key_id
    try:
        from src.crypto.key_lifecycle import check_key_usable
    except ModuleNotFoundError:
        from key_lifecycle import check_key_usable

    signer_id = container.get("signer_id")
    if not isinstance(signer_id, str) or not signer_id:
        raise IntegrityError("Missing signer_id in container.")
    check_key_usable(registry, signer_id, "verify", now=now)

    resolved_key_id = recipient_key_id or _extract_recipient_key_id(container, user_id)
    entry = check_key_usable(registry, resolved_key_id, "decrypt", now=now, recovery=recovery)
    if entry.get("user_id") != user_id:
        raise ValueError(
    f"Decryption error: Private key does not match registered key_id for user '{user_id}'.")
    return resolved_key_id

