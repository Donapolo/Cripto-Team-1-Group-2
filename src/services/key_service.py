"""KeyService (Yuki): perfiles y recuperacion del Vault para la interfaz guiada.

Contrato con Armando (onboarding y navegacion):
    initialize_profile(user_id, password) -> crea las llaves del perfil
    list_profiles()                      -> nombres de perfiles listos para usar
    profile_status()                     -> resumen por perfil (sin key IDs)
    lock()                               -> olvida la contrasena del registro
    backup_vault(carpeta) / restore_vault(carpeta)

Un perfil nuevo recibe X25519 (recibir documentos) y Ed25519 (firmar). Mientras el
cifrado v2 de Jonathan no este integrado, tambien recibe una llave secp256k1 de
transicion para que las vistas actuales sigan funcionando (LEGACY_ENCRYPTION_KEY).
Las llaves secp256k1 viejas nunca se borran ni se convierten.

No guarda contrasenas en disco ni en configuracion. Python no puede borrar la
contrasena de memoria; lock() solo suelta la referencia.
"""

from pathlib import Path

from src.crypto.key_backup import create_vault_backup, restore_vault_backup
from src.crypto.key_lifecycle import KeyLifecycleError, generate_key, load_registry

PROFILE_ALGORITHMS = ("X25519", "Ed25519")
# Cambiar a False cuando el contenedor v2 (X25519) reemplace al cifrado secp256k1.
LEGACY_ENCRYPTION_KEY = True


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
        """Un resumen por usuario: listo o no, y el estado de cada tipo de llave."""
        if not self.vault_exists:
            return []
        perfiles = {}
        for e in self._registry()["keys"].values():
            p = perfiles.setdefault(e["user_id"], {"user_id": e["user_id"], "keys": {}})
            if e["status"] == "active" or e["algorithm"] not in p["keys"]:
                p["keys"][e["algorithm"]] = e["status"]
        for p in perfiles.values():
            p["ready"] = all(p["keys"].get(a) == "active" for a in PROFILE_ALGORITHMS)
            p["legacy"] = "secp256k1" in p["keys"]
        return sorted(perfiles.values(), key=lambda p: p["user_id"])

    def list_profiles(self):
        """Nombres de los perfiles con X25519 y Ed25519 activas (para los combos)."""
        return [p["user_id"] for p in self.profile_status() if p["ready"]]

    # ---- recuperacion ----

    def backup_vault(self, backup_dir, *, overwrite=False):
        return create_vault_backup(self.registry_path, self.keystore_dir, backup_dir,
                                   registry_password=self._password(), overwrite=overwrite)

    def restore_vault(self, backup_dir, *, overwrite=False):
        return restore_vault_backup(backup_dir, self.registry_path, self.keystore_dir,
                                    registry_password=self._password(), overwrite=overwrite)
