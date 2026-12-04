"""Armando UX v2: profile choices respect D6 status without exposing secrets."""
from datetime import datetime, timedelta, timezone

import pytest

from desktop.profile_selection import guided_profiles


NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


class StubKeyService:
    def __init__(self, ready):
        self.ready = ready

    def list_profiles(self):
        return self.ready


def entry(user, algorithm, *, status="active", expires_delta=30):
    return {"user_id": user, "algorithm": algorithm, "status": status,
            "expires_at": (NOW + timedelta(days=expires_delta)).isoformat()}


def test_protect_requires_both_current_key_types_and_authenticated_keyservice():
    entries = [entry("alice", "X25519"), entry("alice", "Ed25519"),
               entry("bob", "X25519"), entry("bob", "Ed25519"),
               entry("untrusted", "X25519"), entry("untrusted", "Ed25519")]
    chosen = guided_profiles(StubKeyService(["alice", "bob"]), entries, now=NOW)
    assert chosen.protect == ("alice", "bob")
    assert chosen.recipients == ("alice", "bob", "untrusted")
    # Open lists potential profiles only; actual document authorization is checked later.
    assert chosen.open == ("alice", "bob", "untrusted")


def test_expired_or_retired_key_is_not_eligible_for_new_documents():
    entries = [entry("expired", "X25519", expires_delta=-1), entry("expired", "Ed25519"),
               entry("retired", "X25519", status="retired"), entry("retired", "Ed25519")]
    # The current KeyService reports 'active' while expired; the bridge rejects it.
    chosen = guided_profiles(StubKeyService(["expired", "retired"]), entries, now=NOW)
    assert chosen.protect == ()
    assert chosen.recipients == ()
    assert chosen.open == ("expired", "retired")


def test_revoked_keys_are_never_offered_for_open_and_revoked_signers_cannot_protect():
    entries = [entry("alice", "X25519", status="revoked"), entry("alice", "Ed25519"),
               entry("bob", "X25519"), entry("bob", "Ed25519", status="revoked")]
    chosen = guided_profiles(StubKeyService(["alice", "bob"]), entries, now=NOW)
    assert chosen.protect == ()
    assert chosen.recipients == ("bob",)
    assert chosen.open == ("bob",)


def test_invalid_or_timezone_naive_expiration_fails_closed_for_new_protection():
    bad = entry("alice", "Ed25519")
    bad["expires_at"] = "2028-01-01T12:00:00"  # Untrusted timezone-naive value.
    chosen = guided_profiles(StubKeyService(["alice"]), [entry("alice", "X25519"), bad], now=NOW)
    assert chosen.protect == ()
    assert chosen.open == ("alice",)
    with pytest.raises(ValueError, match="timezone"):
        guided_profiles(StubKeyService(["alice"]), [], now=NOW.replace(tzinfo=None))


def test_real_authenticated_keyservice_feeds_guided_choices(tmp_path):
    """Integration with Yuki's code; no Qt or mocked registry required."""
    from src.services.key_service import KeyService
    from src.services.vault_service import VaultService

    password = "RegistryPass!2026"
    service = KeyService(tmp_path / "vault", password)
    assert service.initialize_profile("alice", "KeystorePass!2026")
    entries = VaultService(service.data_dir, password).list_keys()
    chosen = guided_profiles(service, entries)
    assert chosen.protect == ("alice",)
    assert chosen.recipients == ("alice",)
    assert chosen.open == ("alice",)


def test_x25519_recipient_does_not_require_ed25519_signing_key():
    entries = [entry("owner", "X25519"), entry("owner", "Ed25519"),
               entry("receiver", "X25519"), entry("receiver", "Ed25519", status="revoked"),
               entry("expired_receiver", "X25519", expires_delta=-2)]
    chosen = guided_profiles(StubKeyService(["owner"]), entries, now=NOW)
    assert chosen.protect == ("owner",)
    assert chosen.recipients == ("owner", "receiver")
    assert chosen.open == ("expired_receiver", "owner", "receiver")


def test_legacy_secp256k1_only_identity_remains_available_to_open_v1():
    entries = [entry("legacy_alice", "secp256k1", status="retired"),
               entry("revoked_legacy", "secp256k1", status="revoked")]
    chosen = guided_profiles(StubKeyService([]), entries, now=NOW)
    assert chosen.protect == ()
    assert chosen.recipients == ()
    assert chosen.open == ("legacy_alice",)
