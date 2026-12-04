"""Application-level operations for Secure Document Vault (v2 - X25519 + Ed25519).

No input() or getpass() calls live here. Passwords are provided by the caller
(CLI or PySide6 dialogs). New operations use X25519 + AES-256-GCM + Ed25519,
while open_file() retains fail-closed decryption support for legacy v1 (secp256k1)
containers.
"""

import json
import os
from pathlib import Path
from typing import Callable

from src.crypto.hybrid_vault import (
    IntegrityError,
    decrypt_hybrid,
    encrypt_hybrid,
    is_v1_container,
    is_v2_container,
    validate_v2_container,
    verify_v2_container,
)
from src.crypto.key_backup import (
    create_backup,
    create_vault_backup,
    restore_backup,
    restore_vault_backup,
    verify_backup,
)
from src.crypto.key_lifecycle import (
    KeyLifecycleError,
    build_trusted_signers,
    check_key_usable,
    generate_key,
    get_active_key,
    load_registry,
    revoke_key,
    rotate_key,
)
from src.crypto.secure_keystore import decrypt_private_key, load_keystore

PasswordProvider = Callable[[dict], str]
# The new-profile policy never creates secp256k1 keys. Legacy reads remain supported.
NEW_PROFILE_ALGORITHMS = ("X25519", "Ed25519")
SUPPORTED_ALGORITHMS = frozenset(NEW_PROFILE_ALGORITHMS)


def _write_new_file(path: Path, content: bytes) -> Path:
    """Create once, without overwriting a pre-existing document or symlink."""
    path.parent.mkdir(parents=True, exist_ok=True)
    created = False
    try:
        with path.open("xb") as f:
            created = True
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass  # Windows file permissions are handled by the platform.
            f.write(content)
    except BaseException:
        if created:
            path.unlink(missing_ok=True)
        raise
    return path


class VaultService:
    """Portable service layer. Never receives secrets as CLI arguments."""

    def __init__(self, data_dir: str | Path, registry_password: str):
        self.data_dir = Path(data_dir).expanduser()
        self.registry_path = self.data_dir / "registry.json"
        self.keystore_dir = self.data_dir / "keystores"
        self.registry_password = registry_password

    def registry(self) -> dict:
        return load_registry(self.registry_path, self.registry_password)

    def init_user(
        self,
        user_id: str,
        password: str,
        *,
        algorithm: str = "both",
        validity_days: int = 365,
    ) -> list[dict]:
        algorithms = NEW_PROFILE_ALGORITHMS if algorithm == "both" else (algorithm,)
        if not algorithms or any(a not in SUPPORTED_ALGORITHMS for a in algorithms):
            raise ValueError("Unsupported key algorithm. Use X25519 or Ed25519.")
        if self.registry_path.exists():
            registry = self.registry()
            for a in algorithms:
                if any(
                    e["user_id"] == user_id
                    and e["algorithm"] == a
                    and e["status"] == "active"
                    for e in registry["keys"].values()
                ):
                    raise KeyLifecycleError(
                        f"Active {a} key already exists for user {user_id}."
                    )
        return [
            generate_key(
                self.registry_path,
                user_id,
                a,
                password,
                self.keystore_dir,
                registry_password=self.registry_password,
                validity_days=validity_days,
            )
            for a in algorithms
        ]

    def rotate(
        self,
        user_id: str,
        algorithm: str,
        new_password: str,
        *,
        validity_days: int = 365,
    ) -> dict:
        return rotate_key(
            self.registry_path,
            user_id,
            algorithm,
            new_password,
            self.keystore_dir,
            registry_password=self.registry_password,
            validity_days=validity_days,
        )

    def revoke(self, key_id: str, reason: str) -> dict:
        return revoke_key(
            self.registry_path,
            key_id,
            reason,
            registry_password=self.registry_password,
        )

    def list_keys(self) -> list[dict]:
        return sorted(
            self.registry()["keys"].values(),
            key=lambda item: (item["user_id"], item["algorithm"], item["created_at"]),
        )

    def _unlock(
        self,
        entry: dict,
        password_provider: PasswordProvider,
        *,
        purpose: str,
    ) -> str:
        """Validate keystore metadata before requesting a password; authenticate after."""
        ks_path = self.keystore_dir / entry["keystore_file"]
        keystore = load_keystore(ks_path)
        meta = keystore["metadata"]
        expected_usage = "signing" if purpose == "sign" else "decryption"
        if (
            meta["key_id"] != entry["key_id"]
            or meta["algorithm"] != entry["algorithm"]
            or meta.get("user_id") != entry["user_id"]
            or meta["usage"] != expected_usage
        ):
            raise KeyLifecycleError(
                "Keystore identity or usage does not match the registry."
            )
        password = password_provider(entry)
        if not isinstance(password, str) or not password:
            raise ValueError("Keystore password is required.")
        try:
            return decrypt_private_key(
                keystore,
                password,
                expected_usage=expected_usage,
                expected_key_id=entry["key_id"],
            )
        finally:
            del password

    def protect_file(
        self,
        input_path: str | Path,
        signer_profile: str,
        recipient_profiles: list[str],
        output_path: str | Path,
        password_provider: PasswordProvider,
    ) -> dict:
        """Encrypt and sign a file into a v2 container (X25519 + AES-256-GCM + Ed25519)."""
        if len(recipient_profiles) < 2 or len(set(recipient_profiles)) != len(recipient_profiles):
            raise ValueError("Provide at least two distinct recipients.")
        destination = Path(output_path)
        if destination.exists():
            raise FileExistsError(f"Output file already exists: {destination}")

        registry = self.registry()
        signer = get_active_key(registry, signer_profile, "Ed25519")
        check_key_usable(registry, signer["key_id"], "sign")

        recipient_entries = []
        for user in recipient_profiles:
            entry = get_active_key(registry, user, "X25519")
            check_key_usable(registry, entry["key_id"], "encrypt_to")
            recipient_entries.append(
                {
                    "id": user,
                    "public_key": entry["public_key"],
                    "key_id": entry["key_id"],
                }
            )

        private_signing = self._unlock(signer, password_provider, purpose="sign")
        try:
            source = Path(input_path)
            content = source.read_bytes()
            container = encrypt_hybrid(
                content,
                source.name,
                recipient_entries,
                signing_private_key=private_signing,
                registry=registry,
            )
        finally:
            del private_signing

        encoded = (json.dumps(container, indent=2, sort_keys=True) + "\n").encode("utf-8")
        saved_path = _write_new_file(destination, encoded)
        return {
            "output_path": str(saved_path),
            "version": container["version"],
            "signer": signer_profile,
            "recipients": list(recipient_profiles),
        }

    def open_file(
        self,
        container_path: str | Path,
        recipient_profile: str,
        output_path: str | Path,
        password_provider: PasswordProvider,
    ) -> dict:
        """Verify signature and D6 policies fail-closed BEFORE prompting for a password.

        Supports both v2 (X25519) and legacy v1 (secp256k1) containers.
        """
        destination = Path(output_path)
        if destination.exists():
            raise FileExistsError(f"Output file already exists: {destination}")

        registry = self.registry()
        container = json.loads(Path(container_path).read_text(encoding="utf-8"))
        trusted_signers = build_trusted_signers(registry)

        # 1. Fail-closed structure, D6 signer status, and Ed25519 signature check
        if is_v2_container(container):
            validate_v2_container(container)
            signer_id = container["signer_id"]
            check_key_usable(registry, signer_id, "verify")
            trusted_pub = trusted_signers.get(signer_id)
            if not isinstance(trusted_pub, str):
                raise IntegrityError("Unknown or untrusted document signer.")
            verify_v2_container(container, trusted_pub)
            expected_algo = "X25519"
            container_version = container["version"]
        elif is_v1_container(container):
            from src.crypto.aad_builder import ContainerFormatError, validate_container
            from src.crypto.signature_manager import (
                SignatureVerificationError,
                verify_container,
            )

            try:
                validate_container(container)
            except ContainerFormatError as exc:
                raise IntegrityError("Invalid or unsigned v1 container.") from exc
            signer_id = container["signer_id"]
            check_key_usable(registry, signer_id, "verify")
            trusted_pub = trusted_signers.get(signer_id)
            if not isinstance(trusted_pub, str):
                raise IntegrityError("Unknown or untrusted document signer.")
            try:
                verify_container(container, trusted_pub)
            except (SignatureVerificationError, ContainerFormatError, ValueError) as exc:
                raise IntegrityError("Signature verification failed. Container rejected.") from exc
            expected_algo = "secp256k1"
            container_version = 1
        else:
            raise IntegrityError("Invalid or unsupported container version.")

        # 2. Validate recipient authorization and key status before password prompt
        recipient = next(
            (r for r in container["recipients"] if r.get("id") == recipient_profile),
            None,
        )
        if recipient is None or not recipient.get("key_id"):
            raise KeyLifecycleError("User has no registered recipient key in this document.")

        entry = check_key_usable(registry, recipient["key_id"], "decrypt")
        if entry["user_id"] != recipient_profile or entry["algorithm"] != expected_algo:
            raise KeyLifecycleError("Recipient identity or algorithm mismatch.")

        # 3. Unlock recipient private key and decrypt
        private_decryption = self._unlock(entry, password_provider, purpose="decrypt")
        try:
            plaintext = decrypt_hybrid(
                container,
                recipient_profile,
                private_decryption,
                trusted_signers=trusted_signers,
                registry=registry,
            )
            saved_path = _write_new_file(destination, plaintext)
        finally:
            del private_decryption

        return {
            "output_path": str(saved_path),
            "version": container_version,
            "signer_id": signer_id,
            "verified": True,
        }

    def encrypt_file(
        self,
        source: str | Path,
        output: str | Path,
        signer_user: str,
        recipients: list[str],
        password_provider: PasswordProvider,
    ) -> Path:
        """Backward-compatible wrapper around protect_file."""
        result = self.protect_file(
            input_path=source,
            signer_profile=signer_user,
            recipient_profiles=recipients,
            output_path=output,
            password_provider=password_provider,
        )
        return Path(result["output_path"])

    def decrypt_file(
        self,
        source: str | Path,
        output: str | Path,
        user_id: str,
        password_provider: PasswordProvider,
    ) -> Path:
        """Backward-compatible wrapper around open_file."""
        result = self.open_file(
            container_path=source,
            recipient_profile=user_id,
            output_path=output,
            password_provider=password_provider,
        )
        return Path(result["output_path"])

    def backup_keystore(self, key_id: str, output: str | Path) -> dict:
        """Single-keystore backup only; Yuki owns future full-vault backups."""
        entry = self.registry()["keys"].get(key_id)
        if entry is None:
            raise KeyLifecycleError("Unknown key_id.")
        return create_backup(self.keystore_dir / entry["keystore_file"], output)

    def restore_keystore(self, key_id: str, backup: str | Path) -> Path:
        """Restore only an existing registered identity, with no overwrites."""
        entry = self.registry()["keys"].get(key_id)
        if entry is None:
            raise KeyLifecycleError(
                "Unknown key_id; registry must be restored separately."
            )
        summary = verify_backup(backup, expected_key_id=key_id)
        if (
            summary["algorithm"] != entry["algorithm"]
            or summary["user_id"] != entry["user_id"]
        ):
            raise KeyLifecycleError(
                "Backup identity does not match the trusted registry."
            )
        return restore_backup(
            backup,
            self.keystore_dir / entry["keystore_file"],
            expected_key_id=key_id,
            overwrite=False,
        )

    def create_vault_backup(
        self,
        backup_dir: str | Path,
        *,
        overwrite: bool = False,
    ) -> dict:
        """Full backup: authenticated registry (with its state history) + every keystore."""
        return create_vault_backup(
            self.registry_path,
            self.keystore_dir,
            backup_dir,
            registry_password=self.registry_password,
            overwrite=overwrite,
        )

    def restore_vault_backup(
        self,
        backup_dir: str | Path,
        *,
        overwrite: bool = False,
    ) -> dict:
        """Full restore. Everything is checked before writing."""
        return restore_vault_backup(
            backup_dir,
            self.registry_path,
            self.keystore_dir,
            registry_password=self.registry_password,
            overwrite=overwrite,
        )