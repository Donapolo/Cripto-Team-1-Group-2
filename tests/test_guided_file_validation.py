"""Preflight-only tests: no claim of cryptographic authenticity."""

import json
from pathlib import Path

import pytest

from desktop.file_selection import (
    check_open_source,
    check_output_target,
    check_protect_source,
    suggested_protected_name,
)
from src.crypto.aad_builder import build_container, build_metadata


def example_container(filename="report.pdf"):
    """Valid structure, intentionally NOT a cryptographically verified signature."""
    return build_container(
        build_metadata(filename),
        [{"id": "alice", "encrypted_key": "aa11", "key_id": "key-1"}],
        nonce=b"\x01" * 12,
        ciphertext=b"opaque contents",
        tag=b"\x02" * 16,
        signature=b"\x03" * 64,
        signer_id="a" * 64,
    )


@pytest.mark.parametrize("filename", ["report.pdf", "notes.docx", "photo.png", "video.mp4", "budget.xlsx", "extensionless"])
def test_protect_accepts_arbitrary_document_types(tmp_path, filename):
    file = tmp_path / filename
    file.write_bytes(b"example content")
    assert check_protect_source(file, tmp_path / "vault").ok
    assert suggested_protected_name(file) == Path(filename).stem + ".json"


def test_protect_rejects_internal_vault_and_symlink_to_it(tmp_path):
    vault = tmp_path / "vault"
    keys = vault / "keystores"
    keys.mkdir(parents=True)
    private_file = keys / "alice_ed25519.json"
    private_file.write_text("{}")
    result = check_protect_source(private_file, vault)
    assert not result.ok
    assert "Vault" in result.message
    alias = tmp_path / "alias.json"
    try:
        alias.symlink_to(private_file)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation requires privilege on this system")
    assert not check_protect_source(alias, vault).ok


def test_protect_rejects_sensitive_copied_keystore(tmp_path):
    copied_keystore = tmp_path / "copied.json"
    copied_keystore.write_text(json.dumps({
        "metadata": {}, "kdf_parameters": {}, "encrypted_private_key": "ffff"
    }))
    assert not check_protect_source(copied_keystore, tmp_path / "vault").ok


def test_protect_rejects_already_protected_files(tmp_path):
    container = tmp_path / "report.pdf.sdv.json"
    container.write_text("{}")
    result = check_protect_source(container, tmp_path / "vault")
    assert not result.ok
    assert "already" in result.message.lower()


def test_protect_accepts_ordinary_json_including_bad_json(tmp_path):
    source = tmp_path / "document.json"
    source.write_text("{unfinished", encoding="utf-8")
    assert check_protect_source(source, tmp_path / "vault").ok


def test_open_rejects_empty_json_and_json_keystore(tmp_path):
    empty = tmp_path / "empty.json"
    empty.write_text("{}", encoding="utf-8")
    assert not check_open_source(empty, tmp_path / "vault").ok
    keystore = tmp_path / "alice_ed25519.json"
    keystore.write_text(json.dumps({"metadata": {}, "kdf_parameters": {}}))
    assert not check_open_source(keystore, tmp_path / "vault").ok


def test_open_rejects_wrong_extension_and_corrupted_format(tmp_path):
    source = tmp_path / "report.pdf"
    source.write_bytes(b"abc")
    assert not check_open_source(source, tmp_path / "vault").ok
    json_file = tmp_path / "fake.json"
    json_file.write_text("not a JSON file")
    assert not check_open_source(json_file, tmp_path / "vault").ok


def test_open_recognizes_structural_container_but_does_not_claim_verified(tmp_path):
    source = tmp_path / "report.json"
    source.write_text(json.dumps(example_container()), encoding="utf-8")
    status = check_open_source(source, tmp_path / "vault")
    assert status.ok
    assert status.claimed_filename == "report.pdf"
    assert "NOT verified" in status.message
    # An invalid signature is purposely accepted for preflight: actual signature
    # and D6 access checks are entirely the cryptographic service's job.


def test_open_rejects_invalid_container_metadata(tmp_path):
    container = example_container()
    container["metadata"]["key_wrap_algorithm"] = "unknown"
    source = tmp_path / "not-supported.json"
    source.write_text(json.dumps(container))
    assert not check_open_source(source, tmp_path / "vault").ok


def test_open_refuses_vault_keystores_even_with_json_suffix(tmp_path):
    vault = tmp_path / "vault"
    vault.mkdir()
    source = vault / "protected.sdv.json"
    source.write_text(json.dumps(example_container()))
    assert not check_open_source(source, vault).ok


def test_preview_rejects_unbounded_json_parse(monkeypatch, tmp_path):
    import desktop.file_selection as selection
    monkeypatch.setattr(selection, "MAX_CONTAINER_PREVIEW_BYTES", 10)
    source = tmp_path / "large.sdv.json"
    source.write_text(json.dumps(example_container()))
    result = check_open_source(source, tmp_path / "vault")
    assert not result.ok
    assert "streaming" in result.message.lower()


def test_output_avoids_overwrites_and_internal_vault_storage(tmp_path):
    vault = tmp_path / "vault"
    vault.mkdir()
    source = tmp_path / "report.pdf"
    source.write_text("data")
    safe_path = tmp_path / "report.json"
    assert check_output_target(safe_path, vault, source_path=source, protected=True).ok
    bad_ext = tmp_path / "report.enc"
    assert not check_output_target(bad_ext, vault, source_path=source, protected=True).ok
    assert not check_output_target(source, vault, source_path=source, protected=False).ok
    assert not check_output_target(vault / "keys.sdv.json", vault, source_path=source, protected=True).ok
    safe_path.write_text("existing")
    assert not check_output_target(safe_path, vault, source_path=source, protected=True).ok
    assert not check_output_target(tmp_path / "missing" / "file.pdf.sdv.json", vault,
                                   source_path=source, protected=True).ok


def test_protect_rejects_valid_sdv_container_with_simple_json_name(tmp_path):
    container = tmp_path / "report.json"
    container.write_text(json.dumps(example_container()), encoding="utf-8")
    status = check_protect_source(container, tmp_path / "vault")
    assert not status.ok
    assert "already" in status.message.lower()


def test_protect_allows_ordinary_json_with_simple_name(tmp_path):
    document = tmp_path / "report.json"
    document.write_text(json.dumps({"report": "example"}), encoding="utf-8")
    assert check_protect_source(document, tmp_path / "vault").ok
    assert suggested_protected_name(document) == "report-protected.json"


def test_json_source_proposal_does_not_overwrite_its_input(tmp_path):
    source = tmp_path / "settings.json"
    source.write_text("{\"type\": \"ordinary\"}", encoding="utf-8")
    proposed = tmp_path / suggested_protected_name(source)
    assert proposed != source
    assert proposed.name == "settings-protected.json"
    assert check_output_target(proposed, tmp_path / "vault", source_path=source, protected=True).ok
