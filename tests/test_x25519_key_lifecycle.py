"""Yuki - llaves X25519 en el ciclo de vida (D6) y KeyService para la interfaz guiada."""

import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

from src.crypto.key_backup import KeyBackupError
from src.crypto.key_lifecycle import (
    KeyLifecycleError,
    check_key_usable,
    generate_key,
    handle_compromise,
    load_registry,
    revoke_key,
    rotate_key,
)
from src.crypto.secure_keystore import KeystoreError, decrypt_private_key, load_keystore
from src.services import key_service
from src.services.key_service import KeyService, VaultLockedError

PASSWORD = "StrongPass!2026"
REG_PW = "RegistryPass!2026"
RAPIDO = {"scrypt_n": 16384, "registry_password": REG_PW}
T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _publica(private_hex):
    priv = x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex(private_hex))
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


# ---------- ciclo de vida con X25519 ----------

def test_x25519_key_is_registered_and_its_keystore_opens(tmp_path):
    reg, ks = tmp_path / "registry.json", tmp_path / "keystores"
    entry = generate_key(reg, "alice", "X25519", PASSWORD, ks, now=T0, **RAPIDO)
    assert entry["algorithm"] == "X25519" and len(bytes.fromhex(entry["public_key"])) == 32
    keystore = load_keystore(ks / entry["keystore_file"])
    assert keystore["metadata"]["usage"] == "decryption"
    privada = decrypt_private_key(keystore, PASSWORD, expected_usage="decryption",
                                  expected_key_id=entry["key_id"])
    assert hashlib.sha256(_publica(privada)).hexdigest() == entry["key_id"]
    with pytest.raises(KeystoreError):
        decrypt_private_key(keystore, "wrong password")
    assert check_key_usable(load_registry(reg, REG_PW), entry["key_id"], "encrypt_to", now=T0)
    with pytest.raises(KeyLifecycleError, match="not valid"):
        check_key_usable(load_registry(reg, REG_PW), entry["key_id"], "sign", now=T0)


def test_x25519_rotation_and_revocation_follow_the_policy(tmp_path):
    reg, ks = tmp_path / "registry.json", tmp_path / "keystores"
    vieja = generate_key(reg, "alice", "X25519", PASSWORD, ks, now=T0, **RAPIDO)
    nueva = rotate_key(reg, "alice", "X25519", PASSWORD, ks, now=T0 + timedelta(days=1), **RAPIDO)
    registry = load_registry(reg, REG_PW)
    with pytest.raises(KeyLifecycleError, match="retired"):
        check_key_usable(registry, vieja["key_id"], "encrypt_to", now=T0)
    assert check_key_usable(registry, vieja["key_id"], "decrypt", now=T0)  # documentos viejos

    revoke_key(reg, nueva["key_id"], "laptop stolen", registry_password=REG_PW, now=T0)
    registry = load_registry(reg, REG_PW)
    with pytest.raises(KeyLifecycleError, match="revoked"):
        check_key_usable(registry, nueva["key_id"], "decrypt", now=T0)
    assert check_key_usable(registry, nueva["key_id"], "decrypt", now=T0, recovery=True)


def test_x25519_compromise_asks_to_reencrypt(tmp_path):
    reg, ks = tmp_path / "registry.json", tmp_path / "keystores"
    entry = generate_key(reg, "alice", "X25519", PASSWORD, ks, now=T0, **RAPIDO)
    result = handle_compromise(reg, entry["key_id"], "leaked", PASSWORD, ks, now=T0, **RAPIDO)
    assert result["replacement"]["algorithm"] == "X25519"
    assert any("Re-encrypt" in paso for paso in result["actions_required"])


def test_registry_rejects_x25519_entry_with_wrong_public_key(tmp_path):
    reg, ks = tmp_path / "registry.json", tmp_path / "keystores"
    entry = generate_key(reg, "alice", "X25519", PASSWORD, ks, now=T0, **RAPIDO)
    datos = json.loads(reg.read_text(encoding="utf-8"))
    datos["keys"][entry["key_id"]]["public_key"] = "00" * 33  # tamano de secp256k1
    reg.write_text(json.dumps(datos), encoding="utf-8")
    with pytest.raises(KeyLifecycleError):
        load_registry(reg, REG_PW)


def test_legacy_secp256k1_keys_still_work(tmp_path):
    reg, ks = tmp_path / "registry.json", tmp_path / "keystores"
    legado = generate_key(reg, "alice", "secp256k1", PASSWORD, ks, now=T0, **RAPIDO)
    generate_key(reg, "alice", "X25519", PASSWORD, ks, now=T0, **RAPIDO)  # conviven
    registry = load_registry(reg, REG_PW)
    assert check_key_usable(registry, legado["key_id"], "decrypt", now=T0)
    assert load_keystore(ks / legado["keystore_file"])["metadata"]["algorithm"] == "secp256k1"


# ---------- KeyService ----------

@pytest.fixture
def service(tmp_path):
    return KeyService(tmp_path / "vault", REG_PW)


def test_initialize_profile_creates_every_needed_key(service):
    assert not service.vault_exists and service.list_profiles() == []
    entries = service.initialize_profile("alice", PASSWORD)
    algoritmos = {e["algorithm"] for e in entries}
    assert {"X25519", "Ed25519"} <= algoritmos
    assert ("secp256k1" in algoritmos) == key_service.LEGACY_ENCRYPTION_KEY
    assert service.list_profiles() == ["alice"]
    status = service.profile_status()[0]
    assert status["ready"] and "key_id" not in json.dumps(status)  # sin identificadores
    with pytest.raises(KeyLifecycleError, match="already exists"):
        service.initialize_profile("alice", PASSWORD)


def test_initialize_profile_without_legacy_key(service, monkeypatch):
    monkeypatch.setattr(key_service, "LEGACY_ENCRYPTION_KEY", False)
    entries = service.initialize_profile("bob", PASSWORD)
    assert sorted(e["algorithm"] for e in entries) == ["Ed25519", "X25519"]


def test_initialize_profile_completes_a_partial_profile(service):
    generate_key(service.registry_path, "carol", "Ed25519", PASSWORD, service.keystore_dir,
                 registry_password=REG_PW)
    assert service.list_profiles() == []  # le falta X25519
    nuevas = service.initialize_profile("carol", PASSWORD)
    assert "Ed25519" not in {e["algorithm"] for e in nuevas}
    assert service.list_profiles() == ["carol"]


def test_revoked_key_makes_the_profile_not_ready(service):
    entries = service.initialize_profile("alice", PASSWORD)
    x = next(e for e in entries if e["algorithm"] == "X25519")
    revoke_key(service.registry_path, x["key_id"], "stolen", registry_password=REG_PW)
    assert service.list_profiles() == []
    assert service.profile_status()[0]["keys"]["X25519"] == "revoked"


def test_lock_forgets_the_registry_password(service, tmp_path):
    service.initialize_profile("alice", PASSWORD)
    before = service.registry_path.read_bytes()
    service.lock()
    assert service.locked
    for action in (service.list_profiles, lambda: service.backup_vault(tmp_path / "b"),
                   lambda: service.initialize_profile("bob", PASSWORD)):
        with pytest.raises(VaultLockedError):
            action()
    assert service.registry_path.read_bytes() == before
    assert not (tmp_path / "b").exists()


def test_wrong_registry_password_is_rejected(service, tmp_path):
    service.initialize_profile("alice", PASSWORD)
    with pytest.raises(KeyLifecycleError, match="integrity"):
        KeyService(service.data_dir, "wrong password").list_profiles()


def test_backup_and_restore_vault_with_x25519(service, tmp_path):
    entries = service.initialize_profile("alice", PASSWORD)
    summary = service.backup_vault(tmp_path / "backup")
    assert summary["keys_in_registry"] == len(entries)

    fresh = KeyService(tmp_path / "restored", REG_PW)
    fresh.restore_vault(tmp_path / "backup")
    assert fresh.list_profiles() == ["alice"]
    x = next(e for e in entries if e["algorithm"] == "X25519")
    keystore = load_keystore(fresh.keystore_dir / x["keystore_file"])
    assert decrypt_private_key(keystore, PASSWORD, expected_key_id=x["key_id"])


def test_old_backup_cannot_undo_an_x25519_revocation(service, tmp_path):
    entries = service.initialize_profile("alice", PASSWORD)
    x = next(e for e in entries if e["algorithm"] == "X25519")
    service.backup_vault(tmp_path / "before")
    revoke_key(service.registry_path, x["key_id"], "stolen", registry_password=REG_PW)
    with pytest.raises(KeyBackupError, match="undo"):
        service.restore_vault(tmp_path / "before", overwrite=True)
    assert service.profile_status()[0]["keys"]["X25519"] == "revoked"
