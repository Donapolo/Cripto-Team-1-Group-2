"""Jonathan: new v2-only protection and existing v1/v2 compatibility."""
import json

import pytest

from src.crypto.key_lifecycle import generate_key
from src.services.vault_service import VaultService, NEW_PROFILE_ALGORITHMS

REGISTRY_PASSWORD = "Jonathan-Registry-Pass-2026"
KEY_PASSWORD = "Jonathan-Keystore-Pass-2026"


def test_new_v2_profiles_and_documents_never_create_secp256k1(tmp_path):
    service = VaultService(tmp_path / "vault", REGISTRY_PASSWORD)
    assert NEW_PROFILE_ALGORITHMS == ("X25519", "Ed25519")
    for user in ("alice", "bob"):
        created = service.init_user(user, KEY_PASSWORD)
        assert {entry["algorithm"] for entry in created} == {"X25519", "Ed25519"}
    before = {e["key_id"] for e in service.list_keys()}
    source = tmp_path / "input.pdf"
    source.write_bytes(b"%PDF-1.4\n" + bytes(range(128)))
    protected = tmp_path / "input.json"
    result = service.protect_file(source, "alice", ["alice", "bob"], protected,
                                  lambda _entry: KEY_PASSWORD)
    assert result["version"] == 2
    container = json.loads(protected.read_text(encoding="utf-8"))
    assert container["version"] == 2
    assert container["kem"] == "X25519-HKDF-SHA256"
    assert {e["algorithm"] for e in service.list_keys()} == {"Ed25519", "X25519"}
    assert {e["key_id"] for e in service.list_keys()} == before
    restored = tmp_path / "recovered.pdf"
    opened = service.open_file(protected, "bob", restored, lambda _entry: KEY_PASSWORD)
    assert opened["verified"] is True
    assert restored.read_bytes() == source.read_bytes()


def test_existing_secp256k1_key_is_not_removed_by_protect_or_open_v2(tmp_path):
    service = VaultService(tmp_path / "vault", REGISTRY_PASSWORD)
    legacy = generate_key(service.registry_path, "alice", "secp256k1", KEY_PASSWORD,
                          service.keystore_dir, registry_password=REGISTRY_PASSWORD,
                          scrypt_n=16384)
    keystore_path = service.keystore_dir / legacy["keystore_file"]
    before = keystore_path.read_bytes()
    service.init_user("alice", KEY_PASSWORD)
    service.init_user("bob", KEY_PASSWORD)
    source = tmp_path / "note.txt"
    source.write_text("Keep the previous key intact.", encoding="utf-8")
    container = tmp_path / "note.json"
    service.protect_file(source, "alice", ["alice", "bob"], container,
                         lambda _entry: KEY_PASSWORD)
    output = tmp_path / "note-recovered.txt"
    service.open_file(container, "bob", output, lambda _entry: KEY_PASSWORD)
    assert output.read_bytes() == source.read_bytes()
    assert keystore_path.read_bytes() == before
    assert {e["algorithm"] for e in service.list_keys()} == {"X25519", "Ed25519", "secp256k1"}


def test_new_profile_rejects_explicit_secp256k1(tmp_path):
    service = VaultService(tmp_path / "vault", REGISTRY_PASSWORD)
    with pytest.raises(ValueError, match="Unsupported key algorithm"):
        service.init_user("alice", KEY_PASSWORD, algorithm="secp256k1")
    assert not service.registry_path.exists()
