"""Windows/PySide6 real end-to-end guided encryption and opening tests.

Run with QT_QPA_PLATFORM=offscreen for CI. Uses genuine D6 registry,
Ed25519 signature and X25519 encryption; only password dialogs are automated.
"""
import json
import os
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication
from desktop.app import create_window

REGISTRY_PASSWORD = "Guided-V2-Registry-Pass-2026!"
KEY_PASSWORD = "Guided-V2-Keystore-Pass-2026!"


@pytest.fixture
def main(tmp_path, monkeypatch):
    monkeypatch.setattr("desktop.ui.dialogs.password_dialog.ask_password",
                        lambda *_args, **_kw: KEY_PASSWORD)
    _app, window = create_window(tmp_path / "vault")
    keys = window._pages["keys"]
    assert keys.create_profile("alice", KEY_PASSWORD,
                               new_service=window.context.make_service(REGISTRY_PASSWORD))
    assert keys.create_profile("bob", KEY_PASSWORD)
    yield window
    _wait_for_worker(window)
    window.close()


def _wait_for_worker(main, seconds=30):
    deadline = time.monotonic() + seconds
    app = QApplication.instance()
    while time.monotonic() < deadline:
        app.processEvents()
        if main._guided_thread is None and not main.context.crypto_busy:
            return
        time.sleep(0.01)
    pytest.fail("Guided crypto worker did not finish within test timeout")


def _configure_protect(main, source, output):
    home = main._pages["home"]
    home.show_stage("protect")
    view = home.protect_view
    view.set_source(str(source))
    view.owner_combo.setCurrentIndex(view.owner_combo.findData("alice"))
    view.recipient_combo.setCurrentIndex(view.recipient_combo.findData("bob"))
    view.go_to_step(2)
    view.output_input.setText(str(output))
    view._refresh()
    return view


def _configure_open(main, source, output):
    home = main._pages["home"]
    home.show_stage("open")
    view = home.open_view
    view.set_source(str(source))
    view.profile_combo.setCurrentIndex(view.profile_combo.findData("bob"))
    view.go_to_step(2)
    view.output_input.setText(str(output))
    view._refresh()
    return view


def test_real_protect_then_verify_and_open_v2_from_guided_ui(main, tmp_path):
    source = tmp_path / "sample.pdf"
    source.write_bytes(b"%PDF-1.4\n" + bytes(range(256)))
    protected = tmp_path / "sample.json"
    recovered = tmp_path / "recovered.pdf"
    protect = _configure_protect(main, source, protected)
    assert main.page_title.text() == "Protect a File"
    assert protect.protect_button.isEnabled()
    protect.protect_button.click()
    _wait_for_worker(main)
    assert protected.is_file(), protect.action_status_label.text()
    assert json.loads(protected.read_text())["version"] == 2
    assert "Protected file saved" in protect.action_status_label.text()
    opening = _configure_open(main, protected, recovered)
    assert main.page_title.text() == "Open a Protected File"
    assert opening.open_button.isEnabled(), opening.file_status_label.text()
    opening.open_button.click()
    _wait_for_worker(main)
    assert recovered.read_bytes() == source.read_bytes()
    assert "Verified and recovered" in opening.action_status_label.text()


def test_tampered_v2_is_rejected_before_key_password(main, tmp_path, monkeypatch):
    source = tmp_path / "data.txt"
    source.write_bytes(b"secret document")
    protected = tmp_path / "data.json"
    protect = _configure_protect(main, source, protected)
    protect.protect_button.click()
    _wait_for_worker(main)
    tampered = json.loads(protected.read_text())
    tampered["metadata"]["filename"] = "other.txt"
    corrupt_path = tmp_path / "tampered.json"
    corrupt_path.write_text(json.dumps(tampered), encoding="utf-8")
    prompts = []
    monkeypatch.setattr("desktop.ui.dialogs.password_dialog.ask_password",
                        lambda *_args, **_kw: prompts.append(True) or KEY_PASSWORD)
    result_path = tmp_path / "should-not-exist.txt"
    opening = _configure_open(main, corrupt_path, result_path)
    opening.open_button.click()
    _wait_for_worker(main)
    assert not result_path.exists()
    assert not prompts, "Tampered signature should fail before prompting for a key"
    assert "rejected" in opening.action_status_label.text().lower()


def test_cancel_key_password_does_not_create_output(main, tmp_path, monkeypatch):
    monkeypatch.setattr("desktop.ui.dialogs.password_dialog.ask_password",
                        lambda *_args, **_kw: None)
    source = tmp_path / "cancel.pdf"
    source.write_bytes(b"must not create output")
    destination = tmp_path / "cancel.json"
    view = _configure_protect(main, source, destination)
    view.protect_button.click()
    _wait_for_worker(main)
    assert not destination.exists()
    assert "cancelled" in view.action_status_label.text().lower()


def test_vault_lock_clears_choices_and_rejects_guided_actions(main, tmp_path):
    view = main._pages["home"].protect_view
    assert "alice" in view._profiles
    assert main._pages["keys"].lock()
    assert not view._profiles
    assert not view.protect_button.isEnabled()
    assert not main.context.crypto_busy
