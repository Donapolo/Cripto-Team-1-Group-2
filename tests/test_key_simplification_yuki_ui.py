"""Yuki: UI profile creation never asks for an algorithm (Qt required)."""
import os
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import pytest
pytest.importorskip("PySide6")

from PySide6.QtWidgets import QApplication
from desktop.context import DesktopContext
from desktop.ui.views.keys_view import KeysView
from src.services.vault_service import VaultService


def test_ui_creates_two_keys_and_explains_legacy(tmp_path):
    app = QApplication.instance() or QApplication([])
    context = DesktopContext(data_dir=tmp_path / "vault")
    view = KeysView(context)
    registry_password = "RegistryPass-Yuki-2026!"
    result = view.create_profile(
        "alice", "KeystorePass-Yuki-2026!",
        new_service=context.make_service(registry_password),
    )
    assert len(result) == 2
    assert sorted(e["algorithm"] for e in view._service.list_keys()) == ["Ed25519", "X25519"]
    assert "2 key pair(s)" in view.log.toPlainText()
    assert view.advanced.isHidden()
    assert "secp256k1" not in view.summary.text()
    view.close()
