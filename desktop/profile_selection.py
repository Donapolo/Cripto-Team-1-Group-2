"""Non-secret profile options for guided desktop workflows.

The backend remains the authority. These lists are only navigation hints:
actual signing, decryption and container-recipient authorization are checked
again by cryptographic services when the operation is implemented.
"""

from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass(frozen=True)
class GuidedProfiles:
    protect: tuple[str, ...]
    open: tuple[str, ...]
    recipients: tuple[str, ...]  # Active X25519 holders eligible to receive new files.


def _usable_for_new_material(entry: dict, now: datetime) -> bool:
    if entry.get("status") != "active":
        return False
    try:
        expiration = datetime.fromisoformat(entry["expires_at"])
        # Fail closed for malformed or timezone-naive timestamps.
        return expiration.tzinfo is not None and expiration > now
    except (KeyError, TypeError, ValueError):
        return False


def guided_profiles(key_service, key_entries: list[dict], *, now=None) -> GuidedProfiles:
    """Select profiles from an *authenticated* registry, never a raw JSON file.

    Protect: KeyService.list_profiles() AND unexpired active X25519 + Ed25519.
    Recipients: active and unexpired X25519 (a signing key is not required).
    Open: any non-revoked X25519 or legacy secp256k1 key, including retired/expired.
    Legacy-only recipients must remain selectable for v1 document recovery.
    Merely listing an identity does NOT mean it can open a particular container.
    No registry password or private key is returned or cached here.
    """
    timestamp = now if now is not None else datetime.now(timezone.utc)
    if timestamp.tzinfo is None:
        raise ValueError("'now' must have a timezone")
    ready_from_service = set(key_service.list_profiles())
    current: dict[str, set[str]] = {}
    recoverable: set[str] = set()
    recipients: set[str] = set()
    for entry in key_entries:
        user = entry.get("user_id")
        algorithm = entry.get("algorithm")
        if not isinstance(user, str) or not user.strip():
            continue
        if algorithm in ("X25519", "secp256k1") and entry.get("status") in ("active", "retired"):
            recoverable.add(user)
        if algorithm in ("X25519", "Ed25519") and _usable_for_new_material(entry, timestamp):
            current.setdefault(user, set()).add(algorithm)
            if algorithm == "X25519":
                recipients.add(user)
    protect = tuple(sorted(user for user in ready_from_service
                           if current.get(user, set()) >= {"X25519", "Ed25519"}))
    return GuidedProfiles(protect=protect, open=tuple(sorted(recoverable)),
                          recipients=tuple(sorted(recipients)))
