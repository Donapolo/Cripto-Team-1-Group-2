"""Yuki: default profile policy, historic keys and expiry regressions."""

from datetime import datetime, timezone

from src.crypto.key_lifecycle import generate_key, load_registry
from src.services.key_service import KeyService
from src.services.vault_service import VaultService

REGISTRY_PASSWORD = "Yuki-Registry-Pass-2026"
KEY_PASSWORD = "Yuki-Keystore-Pass-2026"


def test_fresh_profile_has_exactly_two_key_pairs(tmp_path):
    service = KeyService(tmp_path / "vault", REGISTRY_PASSWORD)
    assert service.required_algorithms() == ("X25519", "Ed25519")
    created = service.initialize_profile("alice", KEY_PASSWORD)
    assert {e["algorithm"] for e in created} == {"X25519", "Ed25519"}
    assert len(created) == 2
    assert len(VaultService(service.data_dir, REGISTRY_PASSWORD).list_keys()) == 2
    assert service.list_profiles() == ["alice"]
    assert service.profile_status()[0]["legacy"] is False


def test_existing_legacy_key_kept_when_completing_and_backing_up_profile(tmp_path):
    vault_dir = tmp_path / "vault"
    service = KeyService(vault_dir, REGISTRY_PASSWORD)
    old = generate_key(service.registry_path, "alice", "secp256k1", KEY_PASSWORD,
                       service.keystore_dir, registry_password=REGISTRY_PASSWORD,
                       scrypt_n=16384)
    before = service.keystore_dir.joinpath(old["keystore_file"]).read_bytes()
    new = service.initialize_profile("alice", KEY_PASSWORD)
    assert {e["algorithm"] for e in new} == {"X25519", "Ed25519"}
    assert service.keystore_dir.joinpath(old["keystore_file"]).read_bytes() == before
    assert service.profile_status()[0]["legacy"] is True
    registry = load_registry(service.registry_path, REGISTRY_PASSWORD)
    assert registry["keys"][old["key_id"]]["status"] == "active"
    service.backup_vault(tmp_path / "backup")
    restored = KeyService(tmp_path / "restored", REGISTRY_PASSWORD)
    restored.restore_vault(tmp_path / "backup")
    assert restored.keystore_dir.joinpath(old["keystore_file"]).read_bytes() == before
    assert len(VaultService(restored.data_dir, REGISTRY_PASSWORD).list_keys()) == 3


def test_expired_active_keys_are_not_reported_ready(tmp_path):
    service = KeyService(tmp_path / "vault", REGISTRY_PASSWORD)
    old_time = datetime(2020, 1, 1, tzinfo=timezone.utc)
    for algo in ("X25519", "Ed25519"):
        generate_key(service.registry_path, "alice", algo, KEY_PASSWORD,
                     service.keystore_dir, registry_password=REGISTRY_PASSWORD,
                     scrypt_n=16384, validity_days=1, now=old_time)
    status = service.profile_status()[0]
    assert status["keys"]["X25519"] == "expired"
    assert status["keys"]["Ed25519"] == "expired"
    assert status["ready"] is False
    assert service.list_profiles() == []
