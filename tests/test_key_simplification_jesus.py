"""Jesus: Ed25519 D6 signing and verification without secp256k1."""

import copy
import json

from src.crypto.key_lifecycle import get_active_key
from src.services.signature_service import SignatureService
from src.services.vault_service import VaultService

REGISTRY_PASSWORD = "Jesus-Registry-Pass-2026"
KEY_PASSWORD = "Jesus-Keystore-Pass-2026"


def _signed_document(tmp_path):
    vault = VaultService(tmp_path / "vault", REGISTRY_PASSWORD)
    vault.init_user("alice", KEY_PASSWORD)
    vault.init_user("bob", KEY_PASSWORD)
    source = tmp_path / "secret.txt"
    source.write_bytes(b"Signed and encrypted v2")
    protected = tmp_path / "secret.json"
    vault.protect_file(source, "alice", ["alice", "bob"], protected,
                       lambda _entry: KEY_PASSWORD)
    return vault, json.loads(protected.read_text(encoding="utf-8"))


def test_v2_signature_is_ed25519_without_any_legacy_key(tmp_path):
    vault, container = _signed_document(tmp_path)
    assert {item["algorithm"] for item in vault.list_keys()} == {"Ed25519", "X25519"}
    assert SignatureService(vault).verify_document(container)["status"] == "VALID"


def test_modified_v2_and_revoked_signer_rejected(tmp_path):
    vault, container = _signed_document(tmp_path)
    verifier = SignatureService(vault)
    modified = copy.deepcopy(container)
    modified["metadata"]["filename"] = "another.txt"
    assert verifier.verify_document(modified)["status"] == "REJECTED"
    signer_id = container["signer_id"]
    vault.revoke(signer_id, "Signer compromised")
    assert verifier.verify_document(container)["status"] == "REJECTED"


def test_retired_ed25519_can_verify_historical_v2_but_cannot_sign_new(tmp_path):
    import pytest
    from src.crypto.secure_keystore import decrypt_private_key, load_keystore
    from src.crypto.key_lifecycle import KeyLifecycleError
    from src.crypto.aad_builder import build_metadata, build_recipient_entry

    vault, container = _signed_document(tmp_path)
    signer_id = container["signer_id"]
    
    # 1. Recover the private key of the signer BEFORE rotating
    registry = vault.registry()
    signer_entry = registry["keys"][signer_id]
    retired_private_key = decrypt_private_key(
        load_keystore(vault.keystore_dir / signer_entry["keystore_file"]), 
        KEY_PASSWORD,
        expected_usage="signing", 
        expected_key_id=signer_id
    )

    # 2. Rotate the key (the old one becomes 'retired')
    vault.rotate("alice", "Ed25519", KEY_PASSWORD)
    verifier = SignatureService(vault)
    
    # 3. Historical verification still works
    assert verifier.verify_document(container)["status"] == "VALID"
    
    # 4. The active key has changed
    assert get_active_key(vault.registry(), "alice", "Ed25519")["key_id"] != signer_id

    # 5. NEW: Explicitly verify the retired key CANNOT sign new documents
    with pytest.raises(KeyLifecycleError, match="Signing rejected by D6 policy"):
        verifier.sign_container(
            metadata=build_metadata("new_secret.txt"),
            recipients=[
                build_recipient_entry("alice", "aa" * 33), 
                build_recipient_entry("bob", "bb" * 33)
            ],
            nonce=b"\x01" * 12,
            ciphertext=b"new_encrypted_data",
            tag=b"\x02" * 16,
            private_key_hex=retired_private_key
        )


def test_invalid_container_rejected_without_exposing_secrets(tmp_path):
    vault = VaultService(tmp_path / "vault", REGISTRY_PASSWORD)
    verifier = SignatureService(vault)
    assert verifier.verify_document(None)["status"] == "REJECTED"
    assert verifier.verify_document({})["status"] == "REJECTED"
    assert verifier.verify_document([])["status"] == "REJECTED"


def test_legacy_v1_signature_uses_ed25519_without_secp256k1(tmp_path):
    from src.crypto.aad_builder import build_metadata, build_recipient_entry
    from src.crypto.signature_manager import sign_container_with_registry
    from src.crypto.secure_keystore import decrypt_private_key, load_keystore

    vault = VaultService(tmp_path / "vault", REGISTRY_PASSWORD)
    created = vault.init_user("alice", KEY_PASSWORD)
    signer = next(e for e in created if e["algorithm"] == "Ed25519")
    private = decrypt_private_key(
        load_keystore(vault.keystore_dir / signer["keystore_file"]), KEY_PASSWORD,
        expected_usage="signing", expected_key_id=signer["key_id"],
    )
    legacy = sign_container_with_registry(
        vault.registry(), build_metadata("old.txt"),
        [build_recipient_entry("alice", "aa" * 40),
         build_recipient_entry("bob", "bb" * 40)],
        b"\x01" * 12, b"encrypted", b"\x02" * 16, private,
    )
    verifier = SignatureService(vault)
    assert verifier.verify_document(legacy)["status"] == "VALID"
    vault.rotate("alice", "Ed25519", KEY_PASSWORD)
    assert verifier.verify_document(legacy)["status"] == "VALID"
    vault.revoke(signer["key_id"], "compromised")
    assert verifier.verify_document(legacy)["status"] == "REJECTED"
