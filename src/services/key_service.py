"""KeyService (Yuki): perfiles y recuperacion del Vault para la interfaz guiada.

Contrato con Armando (onboarding y navegacion):
    initialize_profile(user_id, password) -> crea las llaves del perfil
    list_profiles()                      -> nombres de perfiles listos para usar
    profile_status()                     -> resumen por perfil (sin key IDs)
    lock()                               -> olvida la contrasena del registro
    backup_vault(carpeta) / restore_vault(carpeta)

Los perfiles nuevos reciben SOLO X25519 (intercambio de claves) y Ed25519 (firma).
El cifrado v2 esta integrado. Las claves secp256k1 existentes se mantienen para
abrir contenedores v1 y siguen participando en los respaldos/restauraciones.
Ninguna operacion de este servicio borra ni convierte claves historicas.

No guarda contrasenas en disco ni en configuracion. Python no puede borrar la
contrasena de memoria; lock() solo suelta la referencia.
"""

from datetime import datetime, timezone
from pathlib import Path

from src.crypto.key_backup import create_vault_backup, restore_vault_backup
from src.crypto.key_lifecycle import KeyLifecycleError, generate_key, load_registry

PROFILE_ALGORITHMS = ("X25519", "Ed25519")
# Keep legacy decryption support; do not create new secp256k1 keys by default.
# Existing legacy keys and backups remain untouched.
LEGACY_ENCRYPTION_KEY = False


class VaultLockedError(KeyLifecycleError):
    """La operacion necesita el Vault desbloqueado."""


class KeyService:
    def __init__(self, data_dir, registry_password):
        if not isinstance(registry_password, str) or not registry_password:
            raise ValueError("Registry password is required.")
        self.data_dir = Path(data_dir).expanduser()
        self.registry_path = self.data_dir / "registry.json"
        self.keystore_dir = self.data_dir / "keystores"
        self._registry_password = registry_password

    # ---- estado ----

    @property
    def locked(self):
        return self._registry_password is None

    @property
    def vault_exists(self):
        return self.registry_path.is_file()

    def lock(self):
        self._registry_password = None

    def _password(self):
        if self._registry_password is None:
            raise VaultLockedError("The vault is locked. Unlock it again to continue.")
        return self._registry_password

    def _registry(self):
        return load_registry(self.registry_path, self._password())

    # ---- perfiles ----

    def required_algorithms(self):
        extra = ("secp256k1",) if LEGACY_ENCRYPTION_KEY else ()
        return PROFILE_ALGORITHMS + extra

    def initialize_profile(self, user_id, password, *, validity_days=365):
        """Crea las llaves que le falten al perfil. Si ya esta completo, falla."""
        if not isinstance(password, str) or not password:
            raise ValueError("A keystore password is required.")
        reg_pw = self._password()
        activas = set()
        if self.vault_exists:
            activas = {e["algorithm"] for e in self._registry()["keys"].values()
                       if e["user_id"] == user_id and e["status"] == "active"}
        faltan = [a for a in self.required_algorithms() if a not in activas]
        if not faltan:
            raise KeyLifecycleError(f"Profile {user_id} already exists.")
        return [generate_key(self.registry_path, user_id, a, password, self.keystore_dir,
                             registry_password=reg_pw, validity_days=validity_days)
                for a in faltan]

    def profile_status(self):
        """Public-only status: ready requires valid active X25519 and Ed25519.

        A key can still be stored as ``active`` in D6 after its expiry date;
        such a key must not be advertised as ready for *new* operations.
        Existing retired/expired and secp256k1 keys are retained for history.
        """
        if not self.vault_exists:
            return []
        now = datetime.now(timezone.utc)
        profiles = {}
        priorities = {"active": 4, "expired": 3, "retired": 2, "revoked": 1}
        for entry in self._registry()["keys"].values():
            profile = profiles.setdefault(entry["user_id"], {
                "user_id": entry["user_id"], "keys": {},
            })
            state = entry["status"]
            if state == "active":
                try:
                    expires = datetime.fromisoformat(entry["expires_at"])
                    if expires.tzinfo is None or expires <= now:
                        state = "expired"
                except (KeyError, ValueError, TypeError):
                    state = "expired"  # fail closed for invalid expiry
            algorithm = entry["algorithm"]
            previous = profile["keys"].get(algorithm)
            if previous is None or priorities.get(state, 0) > priorities.get(previous, 0):
                profile["keys"][algorithm] = state
        for profile in profiles.values():
            profile["ready"] = all(
                profile["keys"].get(algorithm) == "active"
                for algorithm in PROFILE_ALGORITHMS
            )
            profile["legacy"] = "secp256k1" in profile["keys"]
        return sorted(profiles.values(), key=lambda profile: profile["user_id"])

    def list_profiles(self):
        """Profiles with active, unexpired X25519 and Ed25519 keys."""
        return [p["user_id"] for p in self.profile_status() if p["ready"]]

    # ---- recuperacion ----

    def backup_vault(self, backup_dir, *, overwrite=False):
        return create_vault_backup(self.registry_path, self.keystore_dir, backup_dir,
                                   registry_password=self._password(), overwrite=overwrite)

    def restore_vault(self, backup_dir, *, overwrite=False):
        return restore_vault_backup(backup_dir, self.registry_path, self.keystore_dir,
                                    registry_password=self._password(), overwrite=overwrite)
