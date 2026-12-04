"""Regression tests for PR #41 review feedback.

1. hybrid_vault.py must validate recipient public_key <-> key_id binding on both
   encryption and decryption (preventing decryption with a different private key).
2. VaultService.open_file() must retain fail-closed decryption support for legacy
   v1 (secp256k1) containers.
"""

import json
import os

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.crypto.aad_builder import (
    NONCE_SIZE,
    TAG_SIZE,
    build_aad,
    build_metadata,
    build_recipient_entry,
)
from src.crypto.hybrid_vault import (
    decrypt_hybrid,
    encrypt_hybrid,
    _sign_v2_container,
)
from src.crypto.key_lifecycle import generate_key, generate_key_material, load_registry
from src.crypto.secure_keystore import decrypt_private_key, load_keystore
from src.crypto.signature_manager import sign_container
from src.crypto.x25519_envelope import wrap_dek_x25519
from src.services.vault_service import VaultService

REG_PW = "PR41-Registry-Pass-2026!"
KEY_PW = "PR41-Key-Pass-2026!"
FAST = {"scrypt_n": 16384, "registry_password": REG_PW}


def test_encrypt_hybrid_rejects_mismatched_key_id_and_public_key():
    alice = generate_key_material("X25519")
    bob = generate_key_material("X25519")
    eve = generate_key_material("X25519")
    signer = generate_key_material("Ed25519")

    # Bob's entry claims Bob's key_id, but supplies Eve's public_key
    recipients = [
        {"id": "alice", "public_key": alice["public_key"], "key_id": alice["key_id"]},
        {"id": "bob", "public_key": eve["public_key"], "key_id": bob["key_id"]},
    ]
    with pytest.raises(ValueError, match="key_id does not match"):
        encrypt_hybrid(
            b"secret",
            "doc.txt",
            recipients,
            signing_private_key=signer["private_key"],
        )


def test_decrypt_hybrid_rejects_different_private_key_even_if_dek_wrapped_for_it():
    """Even if a crafted container wraps Bob's DEK for Eve's key while listing Bob's key_id,
    decrypt_hybrid must reject Eve's private key because it does not match Bob's key_id."""
    alice = generate_key_material("X25519")
    bob = generate_key_material("X25519")
    eve = generate_key_material("X25519")
    signer = generate_key_material("Ed25519")

    container = encrypt_hybrid(
        b"confidential",
        "doc.txt",
        {"alice": alice["public_key"], "bob": bob["public_key"]},
        signing_private_key=signer["private_key"],
    )

    # Craft a validly signed v2 container where Bob's entry keeps Bob's key_id
    # but wraps the DEK for Eve's public key.
    dek = os.urandom(32)
    eve_env = wrap_dek_x25519(dek, bytes.fromhex(eve["public_key"]))
    for rec in container["recipients"]:
        if rec["id"] == "bob":
            rec["ephemeral_public_key"] = eve_env["ephemeral_public_key"]
            rec["wrap_nonce"] = eve_env["wrap_nonce"]
            rec["wrapped_dek"] = eve_env["wrapped_dek"]

    body = {k: v for k, v in container.items() if k not in ("signer_id", "signature")}
    crafted = _sign_v2_container(body, signer["private_key"])
    trusted = {signer["key_id"]: signer["public_key"]}

    with pytest.raises(ValueError, match="Decryption error"):
        decrypt_hybrid(crafted, "bob", eve["private_key"], trusted_signers=trusted)


def test_vault_service_open_file_decrypts_legacy_v1_secp256k1_container(tmp_path):
    ecies = pytest.importorskip("ecies")
    pytest.importorskip("coincurve")

    service = VaultService(tmp_path / "vault", REG_PW)
    alice = generate_key(
        service.registry_path, "alice", "secp256k1", KEY_PW, service.keystore_dir, **FAST
    )
    bob = generate_key(
        service.registry_path, "bob", "secp256k1", KEY_PW, service.keystore_dir, **FAST
    )
    sender = generate_key(
        service.registry_path, "sender", "Ed25519", KEY_PW, service.keystore_dir, **FAST
    )
    signer_priv = decrypt_private_key(
        load_keystore(service.keystore_dir / sender["keystore_file"]),
        KEY_PW,
        expected_usage="signing",
        expected_key_id=sender["key_id"],
    )

    # Build a legacy v1 (ECIES/secp256k1) signed container
    plaintext = b"legacy v1 confidential document"
    dek = os.urandom(32)
    recipients = [
        build_recipient_entry(
            "alice", ecies.encrypt(alice["public_key"], dek).hex(), key_id=alice["key_id"]
        ),
        build_recipient_entry(
            "bob", ecies.encrypt(bob["public_key"], dek).hex(), key_id=bob["key_id"]
        ),
    ]
    metadata = build_metadata(filename="legacy_v1.txt")
    aad = build_aad(metadata, recipients)
    nonce = os.urandom(NONCE_SIZE)
    ct_tag = AESGCM(dek).encrypt(nonce, plaintext, aad)
    v1_container = sign_container(
        metadata, recipients, nonce, ct_tag[:-TAG_SIZE], ct_tag[-TAG_SIZE:], signer_priv
    )

    container_path = tmp_path / "legacy_v1.sdv"
    container_path.write_text(json.dumps(v1_container), encoding="utf-8")
    output_path = tmp_path / "recovered.txt"

    result = service.open_file(
        container_path,
        "alice",
        output_path,
        lambda _entry: KEY_PW,
    )

    assert result["version"] == 1
    assert result["verified"] is True
    assert output_path.read_bytes() == plaintext

@pytest.fixture
def legacy_v1_case(tmp_path):
    """Build a *real* signed legacy container for negative compatibility tests."""
    ecies = pytest.importorskip("ecies")
    pytest.importorskip("coincurve")
    service = VaultService(tmp_path / "legacy-vault", REG_PW)
    alice = generate_key(
        service.registry_path, "alice", "secp256k1", KEY_PW,
        service.keystore_dir, **FAST
    )
    bob = generate_key(
        service.registry_path, "bob", "secp256k1", KEY_PW,
        service.keystore_dir, **FAST
    )
    signer = generate_key(
        service.registry_path, "sender", "Ed25519", KEY_PW,
        service.keystore_dir, **FAST
    )
    private = decrypt_private_key(
        load_keystore(service.keystore_dir / signer["keystore_file"]),
        KEY_PW, expected_usage="signing", expected_key_id=signer["key_id"],
    )
    key = os.urandom(32)
    recipients = [
        build_recipient_entry(user, ecies.encrypt(entry["public_key"], key).hex(),
                              key_id=entry["key_id"])
        for user, entry in (("alice", alice), ("bob", bob))
    ]
    metadata = build_metadata(filename="legacy.txt")
    nonce = os.urandom(NONCE_SIZE)
    encrypted = AESGCM(key).encrypt(nonce, b"legacy document", build_aad(metadata, recipients))
    container = sign_container(
        metadata, recipients, nonce, encrypted[:-TAG_SIZE], encrypted[-TAG_SIZE:], private,
    )
    document_path = tmp_path / "legacy.json"
    return service, signer, container, document_path, tmp_path / "should-not-exist.txt"


@pytest.mark.parametrize("modify", ["metadata", "signature", "recipients"])
def test_legacy_v1_tampering_never_creates_output(legacy_v1_case, modify):
    """A malformed or tampered v1 must fail before writing the destination."""
    from src.crypto.hybrid_vault import IntegrityError
    import copy

    service, _signer, original, document_path, target = legacy_v1_case
    altered = copy.deepcopy(original)
    if modify == "metadata":
        altered["metadata"]["filename"] = "tampered.txt"
    elif modify == "signature":
        altered["signature"] = "00" * 64
    else:
        altered["recipients"].pop()
    document_path.write_text(json.dumps(altered), encoding="utf-8")
    with pytest.raises((IntegrityError, ValueError)):
        service.open_file(document_path, "alice", target, lambda _entry: KEY_PW)
    assert not target.exists()


def test_legacy_v1_revoked_signer_never_creates_output(legacy_v1_case):
    from src.crypto.key_lifecycle import KeyLifecycleError
    service, signer, container, document_path, target = legacy_v1_case
    document_path.write_text(json.dumps(container), encoding="utf-8")
    service.revoke(signer["key_id"], "compromised signing key")
    with pytest.raises(KeyLifecycleError, match="revoked"):
        service.open_file(document_path, "alice", target, lambda _entry: KEY_PW)
    assert not target.exists()


def test_legacy_v1_wrong_recipient_never_creates_output(legacy_v1_case):
    from src.crypto.key_lifecycle import KeyLifecycleError
    service, _signer, container, document_path, target = legacy_v1_case
    document_path.write_text(json.dumps(container), encoding="utf-8")
    with pytest.raises(KeyLifecycleError):
        service.open_file(document_path, "mallory", target, lambda _entry: KEY_PW)
    assert not target.exists()
