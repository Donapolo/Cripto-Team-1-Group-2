"""Real v2 preflight and backend contract tests; no Qt dependency."""

import copy
import json
from pathlib import Path

import pytest

from desktop.file_selection import check_open_source, check_protect_source
from desktop.guided_operations import prepare_open_operation, prepare_protect_operation
from src.crypto.hybrid_vault import encrypt_hybrid
from src.crypto.key_lifecycle import generate_key_material


def _real_v2_container():
    alice = generate_key_material("X25519")
    bob = generate_key_material("X25519")
    signer = generate_key_material("Ed25519")
    return encrypt_hybrid(
        b"real test bytes", "report.pdf",
        {"alice": alice["public_key"], "bob": bob["public_key"]},
        signing_private_key=signer["private_key"],
    )


def test_new_v2_container_is_recognized_without_claiming_verified(tmp_path):
    source = tmp_path / "report.json"
    source.write_text(json.dumps(_real_v2_container()), encoding="utf-8")
    check = check_open_source(source, tmp_path / "vault")
    assert check.ok, check.message
    assert check.claimed_filename == "report.pdf"
    assert "NOT verified" in check.message
    assert not check_protect_source(source, tmp_path / "vault").ok


def test_v2_malformed_metadata_and_recipients_are_rejected_early(tmp_path):
    container = _real_v2_container()
    for broken in (
        {**container, "metadata": None},
        {**container, "metadata": {"filename": 4}},
        {**container, "recipients": ["alice", "bob"]},
        {**container, "version": 100},
        {**container, "signature": ""},
    ):
        path = tmp_path / "bad.json"
        path.write_text(json.dumps(broken), encoding="utf-8")
        assert not check_open_source(path, tmp_path / "vault").ok


def test_preflight_is_not_a_signature_verifier(tmp_path):
    container = _real_v2_container()
    container["signature"] = "ab" * 64
    source = tmp_path / "tampered.json"
    source.write_text(json.dumps(container), encoding="utf-8")
    assert check_open_source(source, tmp_path / "vault").ok
    # Backend open_file must still reject the modified signed container.


def test_protect_request_adds_owner_as_a_recipient_and_rejects_collisions(tmp_path):
    source = tmp_path / "report.pdf"
    source.write_bytes(b"pdf content")
    output = tmp_path / "report.json"
    payload = prepare_protect_operation(str(source), "alice", "bob", str(output), tmp_path / "vault")
    assert payload["signer_profile"] == "alice"
    assert payload["recipient_profiles"] == ["alice", "bob"]
    with pytest.raises(ValueError):
        prepare_protect_operation(str(source), "alice", "alice", str(output), tmp_path / "vault")
    output.write_text("existing")
    with pytest.raises(ValueError, match="exists"):
        prepare_protect_operation(str(source), "alice", "bob", str(output), tmp_path / "vault")


def test_open_request_supports_v2_and_preserves_user_output_choice(tmp_path):
    source = tmp_path / "report.json"
    source.write_text(json.dumps(_real_v2_container()), encoding="utf-8")
    output = tmp_path / "recovered.pdf"
    payload = prepare_open_operation(str(source), "bob", str(output), tmp_path / "vault")
    assert payload == {
        "container_path": str(source), "output_path": str(output), "recipient_profile": "bob"
    }
    with pytest.raises(ValueError, match="profile"):
        prepare_open_operation(str(source), "", str(output), tmp_path / "vault")
    with pytest.raises(ValueError, match="Vault"):
        prepare_open_operation(str(source), "bob", str(tmp_path / "vault" / "keys.json"), tmp_path / "vault")


def test_genuine_backend_v2_roundtrip_and_rejection(tmp_path):
    """Use the real VaultService contract that the desktop worker invokes."""
    from src.services.vault_service import VaultService
    vault = tmp_path / "vault"
    vault.mkdir()
    service = VaultService(vault, "Test-Registry-Pass-2026!")
    key_password = "Test-Keystore-Pass-2026!"
    service.init_user("alice", key_password)
    service.init_user("bob", key_password)
    source = tmp_path / "reporte.pdf"
    payload = b"%PDF-1.7\n" + bytes(range(256))
    source.write_bytes(payload)
    protected = tmp_path / "reporte.json"
    recovered = tmp_path / "recuperado.pdf"
    provider = lambda _entry: key_password
    request = prepare_protect_operation(str(source), "alice", "bob", str(protected), vault)
    protection = service.protect_file(**request, password_provider=provider)
    assert protection["version"] == 2
    assert check_open_source(protected, vault).ok
    open_args = prepare_open_operation(str(protected), "bob", str(recovered), vault)
    recovered_info = service.open_file(**open_args, password_provider=provider)
    assert recovered_info["verified"] is True
    assert recovered.read_bytes() == payload

    altered = json.loads(protected.read_text())
    altered["metadata"]["filename"] = "changed.pdf"
    modified = tmp_path / "modified.json"
    modified.write_text(json.dumps(altered), encoding="utf-8")
    bad_target = tmp_path / "must-not-exist.pdf"
    def fail_before_password(_entry):
        pytest.fail("Tampered document must be rejected before requesting key password")
    from src.crypto.hybrid_vault import IntegrityError
    with pytest.raises(IntegrityError):
        service.open_file(
            **prepare_open_operation(str(modified), "bob", str(bad_target), vault),
            password_provider=fail_before_password,
        )
    assert not bad_target.exists()
