"""Armando: two-key-pair onboarding and guided profile UX."""
from datetime import datetime, timedelta, timezone

import pytest

from desktop.profile_selection import guided_profiles
from src.services.key_service import KeyService
from src.services.vault_service import VaultService

NOW = datetime.now(timezone.utc)


class FakeKeyService:
    def list_profiles(self):
        return ["alice", "bob"]


def _entry(user, algorithm, status="active"):
    return {
        "user_id": user, "algorithm": algorithm, "status": status,
        "expires_at": (NOW + timedelta(days=30)).isoformat(),
    }


def test_guided_user_needs_only_two_current_key_algorithms():
    entries = [
        _entry("alice", "Ed25519"), _entry("alice", "X25519"),
        _entry("bob", "Ed25519"), _entry("bob", "X25519"),
    ]
    selected = guided_profiles(FakeKeyService(), entries, now=NOW)
    assert selected.protect == ("alice", "bob")
    assert selected.recipients == ("alice", "bob")
    assert selected.open == ("alice", "bob")


def test_existing_secp256k1_is_only_for_historical_recovery():
    entries = [
        _entry("alice", "Ed25519"), _entry("alice", "X25519"),
        _entry("alice", "secp256k1"), _entry("historical", "secp256k1", "retired"),
    ]
    selected = guided_profiles(FakeKeyService(), entries, now=NOW)
    assert selected.protect == ("alice",)
    assert selected.recipients == ("alice",)
    assert selected.open == ("alice", "historical")


def test_actual_new_profile_appears_in_guided_selection_without_legacy(tmp_path):
    service = KeyService(tmp_path / "vault", "Registry-Pass-2026")
    new = service.initialize_profile("alice", "Keystore-Pass-2026")
    assert {entry["algorithm"] for entry in new} == {"Ed25519", "X25519"}
    keys = VaultService(service.data_dir, "Registry-Pass-2026").list_keys()
    selected = guided_profiles(service, keys)
    assert selected.protect == ("alice",)


def test_onboarding_describes_two_keys_without_technical_selection(tmp_path):
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication
    from desktop.context import DesktopContext
    from desktop.ui.views.onboarding_view import OnboardingView
    app = QApplication.instance() or QApplication([])
    view = OnboardingView(DesktopContext(data_dir=tmp_path / "fresh"))
    assert "signing key pair" in view.status_note.text()
    assert "document-access key pair" in view.status_note.text()
    assert "Ed25519" not in view.status_note.text()
    assert "secp256k1" not in view.status_note.text()
    view.close()
