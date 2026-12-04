"""Guided UX tests. No cryptographic success is simulated by the preview UI."""

import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

pytest.importorskip("PySide6")

from desktop.app import create_window
from desktop.context import DesktopContext
from desktop.ui.views.home_view import HomeView
from src.crypto.aad_builder import build_container, build_metadata
import json


@pytest.fixture
def window(tmp_path):
    app, main = create_window(tmp_path / "isolated-vault")
    yield main
    main.close()


def test_first_run_guides_user_to_setup_without_claiming_authentication(window):
    home = window._pages["home"]
    assert isinstance(home, HomeView)
    assert home.current_stage == "onboarding"
    assert "No vault registry found" in home.status_label.text()
    home.onboarding_view.primary_button.click()
    assert window.current_page == "keys"


def test_home_replaces_four_technical_cards_with_three_actions(window, tmp_path):
    home = window._pages["home"]
    # Presence only; no attempt is made to authenticate this intentionally fake file.
    vault = window.context.data_dir
    vault.mkdir(parents=True, exist_ok=True)
    (vault / "registry.json").write_text("not authenticated", encoding="utf-8")
    window.navigate("home")
    assert home.current_stage == "home"
    home.show_stage("protect")
    assert home.current_stage == "protect"
    home.protect_view.back_requested.emit()
    assert home.current_stage == "home"
    home.show_stage("open")
    assert home.current_stage == "open"
    home.open_view.back_requested.emit()
    assert home.current_stage == "home"


def test_protect_wizard_rejects_missing_file_and_same_recipient(window, tmp_path):
    view = window._pages["home"].protect_view
    view.go_to_step(0)
    assert not view.next_button.isEnabled()
    source = tmp_path / "document.txt"
    source.write_text("example", encoding="utf-8")
    view.set_source(str(source))
    assert view.next_button.isEnabled()
    view.next_step()
    assert view.current_step == 1
    view.set_profiles(["alice", "bob"])
    view.owner_combo.setCurrentIndex(1)
    view.recipient_combo.setCurrentIndex(1)
    assert not view.next_button.isEnabled()
    view.recipient_combo.setCurrentIndex(2)
    assert view.next_button.isEnabled()
    view.next_step()
    assert view.current_step == 2
    assert not view.protect_button.isEnabled()  # Explicitly waiting on X25519 service.
    # Protect requires a valid output path before enabling the action.
    assert not view.protect_button.isEnabled()

    # The guided UI explains protection without exposing algorithm details.
    assert "encrypted and signed automatically" in view.availability_note.text()
    assert "Only the selected profiles can recover it." in view.availability_note.text()

def test_open_wizard_requires_existing_json_and_a_profile(window, tmp_path):
    view = window._pages["home"].open_view
    view.go_to_step(0)
    view.set_source(str(tmp_path / "missing.json"))
    assert not view.next_button.isEnabled()
    source = tmp_path / "protected.sdv.json"
    example = build_container(
        build_metadata("document.pdf"),
        [{"id": "alice", "encrypted_key": "aa11"}],
        nonce=b"\x01" * 12, ciphertext=b"encrypted", tag=b"\x02" * 16,
        signature=b"\x03" * 64, signer_id="a" * 64,
    )
    source.write_text(json.dumps(example), encoding="utf-8")
    view.set_source(str(source))
    assert view.next_button.isEnabled()
    view.next_step()
    assert not view.next_button.isEnabled()
    view.set_profiles(["alice", "bob"])
    view.profile_combo.setCurrentIndex(2)
    assert view.next_button.isEnabled()
    view.next_step()
    assert not view.open_button.isEnabled()
    assert not (tmp_path / "recovered.txt").exists()


def test_existing_technical_pages_remain_navigable_for_legacy_support(window):
    assert len(window._page_indices) == 6
    assert window._nav_buttons["crypto"].isHidden()
    window.navigate("crypto")
    assert window.current_page == "crypto"
    assert window.advanced_toggle.isChecked()
    assert not window._nav_buttons["crypto"].isHidden()


def test_non_secret_profile_choice_is_reset_when_vault_folder_changes(tmp_path):
    context = DesktopContext(data_dir=tmp_path / "one")
    signals = []
    context.active_profile_changed.connect(signals.append)
    context.select_profile("alice")
    assert context.active_profile == "alice"
    context.set_data_dir(tmp_path / "two")
    assert context.active_profile == ""
    assert signals == ["alice", ""]


def test_open_wizard_rejects_keystore_and_empty_json_before_next(window, tmp_path):
    view = window._pages["home"].open_view
    empty = tmp_path / "alice_ed25519.json"
    empty.write_text("{}", encoding="utf-8")
    view.go_to_step(0)
    view.set_source(str(empty))
    assert not view.next_button.isEnabled()
    assert "Invalid or unsupported" in view.file_status_label.text()


def test_protect_wizard_refuses_files_inside_vault_data_dir(window, tmp_path):
    view = window._pages["home"].protect_view
    key_dir = window.context.data_dir / "keystores"
    key_dir.mkdir(parents=True, exist_ok=True)
    secret = key_dir / "alice_ed25519.json"
    secret.write_text("{}", encoding="utf-8")
    view.go_to_step(0)
    view.set_source(str(secret))
    assert not view.next_button.isEnabled()
    assert "Vault data folder" in view.file_status_label.text()


def test_vault_folder_cannot_change_during_file_operation(tmp_path):
    context = DesktopContext(data_dir=tmp_path / "first")
    context.set_crypto_busy(True)
    with pytest.raises(ValueError, match="file operation"):
        context.set_data_dir(tmp_path / "second")
    assert context.data_dir == (tmp_path / "first").resolve()
    context.set_crypto_busy(False)
    context.set_data_dir(tmp_path / "second")
    assert context.data_dir == (tmp_path / "second").resolve()
