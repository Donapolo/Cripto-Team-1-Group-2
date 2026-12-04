"""Armando UX v2: actual KeyService -> KeysView -> guided Home integration.

Requires PySide6; uses real authenticated D6 registry in a temporary folder.
"""
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

pytest.importorskip("PySide6")

from desktop.app import create_window

REGISTRY_PW = "Ux-Integration-Registry-Pass-2026!"
KEYSTORE_PW = "Ux-Integration-Keystore-Pass-2026!"


@pytest.fixture
def main(tmp_path):
    _app, window = create_window(tmp_path / "fresh-vault")
    yield window
    window.close()


def test_creating_profiles_populates_guided_views_and_lock_clears_them(main):
    keys = main._pages["keys"]
    protect = main._pages["home"].protect_view
    opening = main._pages["home"].open_view

    assert not protect._profiles
    assert not opening.profile_combo.count() > 1

    service = main.context.make_service(REGISTRY_PW)
    assert keys.create_profile("alice", KEYSTORE_PW, new_service=service)
    assert keys.create_profile("bob", KEYSTORE_PW)
    assert protect._profiles == ["alice", "bob"]
    assert [opening.profile_combo.itemData(i) for i in range(1, opening.profile_combo.count())] == ["alice", "bob"]

    protect.owner_combo.setCurrentIndex(protect.owner_combo.findData("alice"))
    protect.recipient_combo.setCurrentIndex(protect.recipient_combo.findData("bob"))
    assert main.context.active_profile == "alice"
    # Another successful operation refreshes without wiping valid selections.
    keys.operation_completed.emit("test-refresh", None)
    assert protect.owner_combo.currentData() == "alice"
    assert protect.recipient_combo.currentData() == "bob"

    assert keys.lock()
    assert main.context.active_profile == ""
    assert protect._profiles == []
    assert opening.profile_combo.count() == 1
    assert not protect.protect_button.isEnabled()
    assert not opening.open_button.isEnabled()

    assert keys.unlock(REGISTRY_PW)
    assert protect._profiles == ["alice", "bob"]


def test_revoked_profile_disappears_from_protect_but_can_still_open_with_x25519(main):
    keys = main._pages["keys"]
    protect = main._pages["home"].protect_view
    opening = main._pages["home"].open_view
    service = main.context.make_service(REGISTRY_PW)
    assert keys.create_profile("alice", KEYSTORE_PW, new_service=service)
    assert "alice" in protect._profiles

    # Revoke only signing key; its X25519 decryption identity remains non-revoked.
    signer = next(e for e in keys._service.list_keys()
                  if e["user_id"] == "alice" and e["algorithm"] == "Ed25519")
    keys._service.revoke(signer["key_id"], "test")
    keys.refresh()
    keys.operation_completed.emit("revoke", None)

    assert "alice" not in protect._profiles
    assert "alice" in protect._recipient_profiles  # X25519 can still receive.
    assert opening.profile_combo.findData("alice") >= 0


def test_changing_vault_folder_clears_profile_options_and_locks(main, tmp_path):
    keys = main._pages["keys"]
    protect = main._pages["home"].protect_view
    assert keys.create_profile("alice", KEYSTORE_PW,
                               new_service=main.context.make_service(REGISTRY_PW))
    assert protect._profiles == ["alice"]
    main.context.set_data_dir(tmp_path / "other-vault")
    assert not keys.unlocked
    assert not protect._profiles
    assert main._pages["home"].open_view.profile_combo.count() == 1


def test_wrong_password_does_not_expose_profiles(main):
    keys = main._pages["keys"]
    assert keys.create_profile("alice", KEYSTORE_PW,
                               new_service=main.context.make_service(REGISTRY_PW))
    assert keys.lock()
    assert not keys.unlock("wrong-password")
    assert main._pages["home"].protect_view._profiles == []


def test_recipient_with_revoked_signer_can_be_selected_but_not_as_owner(main):
    keys = main._pages["keys"]
    protect = main._pages["home"].protect_view
    assert keys.create_profile("alice", KEYSTORE_PW,
                               new_service=main.context.make_service(REGISTRY_PW))
    assert keys.create_profile("bob", KEYSTORE_PW)
    signer = next(e for e in keys._service.list_keys()
                  if e["user_id"] == "bob" and e["algorithm"] == "Ed25519")
    keys._service.revoke(signer["key_id"], "test")
    keys.refresh()
    keys.operation_completed.emit("revoke", None)
    assert protect.owner_combo.findData("bob") == -1
    assert protect.recipient_combo.findData("bob") >= 0
    assert protect.owner_combo.findData("alice") >= 0
