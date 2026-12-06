"""Regression: a successful output must not display an overwrite warning.

The backend still refuses to overwrite pre-existing output files. These tests
only check the guided UI's final status after the worker reports success.
"""

import json
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

pytest.importorskip("PySide6")

from desktop.app import create_window
from src.crypto.aad_builder import build_container, build_metadata


@pytest.fixture
def window(tmp_path):
    _app, main = create_window(tmp_path / "vault")
    yield main
    main.close()


def test_protect_success_does_not_show_its_own_overwrite_warning(window, tmp_path):
    view = window._pages["home"].protect_view
    source = tmp_path / "document.pdf"
    source.write_bytes(b"%PDF-1.4\nexample")
    destination = tmp_path / "document.json"
    view.set_source(str(source))
    view.set_profiles(["alice", "bob"])
    view.owner_combo.setCurrentIndex(view.owner_combo.findData("alice"))
    view.recipient_combo.setCurrentIndex(view.recipient_combo.findData("bob"))
    view.go_to_step(2)
    view.output_input.setText(str(destination))
    view._refresh()
    assert view.protect_button.isEnabled()

    # The worker has created the file, before it reports success to the UI.
    destination.write_text("saved", encoding="utf-8")
    view._refresh()
    assert "already exists" in view.output_status_label.text()
    assert not view.protect_button.isEnabled()

    view.set_operation_status(f"Protected file saved: {destination}")
    assert "Protected file saved" in view.action_status_label.text()
    assert not view.output_status_label.text()
    assert not view.protect_button.isEnabled()  # No overwrite on second click.

    # An unrelated existing file MUST still trigger the original safety check.
    other = tmp_path / "other.json"
    other.write_text("do not overwrite", encoding="utf-8")
    view.output_input.setText(str(other))
    view._refresh()
    assert "already exists" in view.output_status_label.text()
    assert not view.protect_button.isEnabled()
    assert not view.action_status_label.text()

    free = tmp_path / "free.json"
    view.output_input.setText(str(free))
    view._refresh()
    assert "destination ready" in view.output_status_label.text().lower()
    assert view.protect_button.isEnabled()


def test_open_success_does_not_show_its_own_overwrite_warning(window, tmp_path):
    view = window._pages["home"].open_view
    source = tmp_path / "document.json"
    source.write_text(json.dumps(build_container(
        build_metadata("document.pdf"),
        [{"id": "alice", "encrypted_key": "aa11"}],
        nonce=b"\x01" * 12, ciphertext=b"encrypted", tag=b"\x02" * 16,
        signature=b"\x03" * 64, signer_id="a" * 64,
    )), encoding="utf-8")
    destination = tmp_path / "recovered.pdf"
    view.set_source(str(source))
    view.set_profiles(["bob"])
    view.profile_combo.setCurrentIndex(view.profile_combo.findData("bob"))
    view.go_to_step(2)
    view.output_input.setText(str(destination))
    view._refresh()
    assert view.open_button.isEnabled()

    destination.write_bytes(b"recovered bytes")
    view._refresh()
    assert "already exists" in view.output_status_label.text()
    assert not view.open_button.isEnabled()

    view.set_operation_status(f"Verified and recovered file saved: {destination}")
    assert "Verified and recovered file saved" in view.action_status_label.text()
    assert not view.output_status_label.text()
    assert not view.open_button.isEnabled()

    # If completion is followed by an error, the existing-file warning returns.
    view.set_operation_status("Operation rejected (test): demonstration")
    assert "already exists" in view.output_status_label.text()

    other = tmp_path / "existing.pdf"
    other.write_bytes(b"preserve this")
    view.output_input.setText(str(other))
    view._refresh()
    assert "already exists" in view.output_status_label.text()
    assert not view.open_button.isEnabled()
