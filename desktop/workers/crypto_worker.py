"""Non-blocking Qt worker for VaultService v2 (X25519 + Ed25519) flows."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from PySide6.QtCore import QObject, Signal, Slot

from src.crypto.key_lifecycle import KeyLifecycleError
from src.crypto.secure_keystore import KeystoreError
from src.services.vault_service import VaultService

try:
    from src.crypto.hybrid_vault import IntegrityError
except ImportError:  # pragma: no cover
    IntegrityError = RuntimeError  # type: ignore[misc, assignment]


class OperationCancelledError(RuntimeError):
    """Raised when the user cancels an operation or password prompt."""


class CryptoWorker(QObject):
    """Executes VaultService protect/open (and legacy encrypt/decrypt) off the UI thread.

    Password requests are bridged back to the main thread so Qt dialogs never
    run directly inside a worker thread.
    """

    password_requested = Signal(dict)
    progress = Signal(int, str)
    finished = Signal(object)
    error = Signal(str, str)

    def __init__(
        self,
        vault_service: VaultService,
        operation: str,
        params: dict,
        *,
        password_callback: Optional[Callable[[dict], str]] = None,
        parent: Optional[QObject] = None,
    ) -> None:
        super().__init__(parent)
        if operation not in {"protect", "open", "encrypt", "decrypt"}:
            raise ValueError(f"Unsupported crypto operation: {operation!r}")

        self._vault_service = vault_service
        self._operation = operation
        self._params = dict(params)
        self._password_callback = password_callback

        self._lock = threading.Lock()
        self._password_event = threading.Event()
        self._pending_password: Optional[str] = None
        self._password_cancelled = False
        self._cancelled = False

    def cancel(self) -> None:
        """Request cancellation of the operation or pending password wait."""
        with self._lock:
            self._cancelled = True
            self._password_cancelled = True
            self._pending_password = None
        self._password_event.set()

    def _check_cancelled(self) -> None:
        with self._lock:
            if self._cancelled:
                raise OperationCancelledError("Operation cancelled by user.")

    @Slot(str)
    def submit_password(self, password: str) -> None:
        """Provide password from the UI thread in response to password_requested."""
        with self._lock:
            self._pending_password = password
            self._password_cancelled = False
        self._password_event.set()

    @Slot()
    def cancel_password(self) -> None:
        """Notify the worker that the user cancelled the password dialog."""
        with self._lock:
            self._pending_password = None
            self._password_cancelled = True
        self._password_event.set()

    def _provide_password(self, key_entry: dict) -> str:
        """PasswordProvider passed to VaultService."""
        self._check_cancelled()

        if self._password_callback is not None:
            return self._password_callback(key_entry)

        with self._lock:
            if self._cancelled:
                raise OperationCancelledError("Operation cancelled by user.")
            self._password_event.clear()
            self._pending_password = None
            self._password_cancelled = False

        self.password_requested.emit(dict(key_entry))
        self._password_event.wait()

        with self._lock:
            if self._cancelled or self._password_cancelled:
                raise OperationCancelledError("Password entry cancelled.")
            secret = self._pending_password
            self._pending_password = None

        if not isinstance(secret, str) or not secret:
            raise ValueError("Keystore password is required.")
        return secret

    @Slot()
    def run(self) -> None:
        """Execute the configured VaultService operation and emit outcome signals."""
        try:
            self._check_cancelled()
            if self._operation == "protect":
                result: Any = self._run_protect()
            elif self._operation == "open":
                result = self._run_open()
            elif self._operation == "encrypt":
                result = self._run_encrypt()
            else:
                result = self._run_decrypt()

            self._check_cancelled()
            self.progress.emit(100, "Done.")
            self.finished.emit(result)
        except OperationCancelledError as exc:
            self.error.emit("cancelled", str(exc) or "Operation cancelled.")
        except FileExistsError as exc:
            self.error.emit("file_exists", f"Output file already exists: {exc}")
        except FileNotFoundError as exc:
            self.error.emit("file_not_found", f"File not found: {exc}")
        except KeyLifecycleError as exc:
            self.error.emit("lifecycle_error", str(exc))
        except KeystoreError as exc:
            self.error.emit("keystore_error", str(exc))
        except IntegrityError as exc:
            self.error.emit("integrity_error", str(exc))
        except ValueError as exc:
            self.error.emit("validation_error", str(exc))
        except Exception as exc:  # pragma: no cover
            self.error.emit("unexpected_error", f"Unexpected error: {exc}")

    def _extract_recipients(self) -> list[str]:
        raw = self._params.get("recipient_profiles", self._params.get("recipients")) or []
        if isinstance(raw, Iterable) and not isinstance(raw, (str, bytes)):
            return [str(r) for r in raw]
        return []

    def _run_protect(self) -> dict:
        self.progress.emit(10, "Preparing file protection...")
        input_path = Path(
            self._params["input_path"] if "input_path" in self._params else self._params["source"]
        )
        output_path = Path(
            self._params["output_path"] if "output_path" in self._params else self._params["output"]
        )
        signer_profile = str(
            self._params["signer_profile"]
            if "signer_profile" in self._params
            else self._params["signer_user"]
        )
        recipient_profiles = self._extract_recipients()

        self.progress.emit(40, "Encrypting and signing document...")
        return self._vault_service.protect_file(
            input_path=input_path,
            signer_profile=signer_profile,
            recipient_profiles=recipient_profiles,
            output_path=output_path,
            password_provider=self._provide_password,
        )

    def _run_open(self) -> dict:
        self.progress.emit(10, "Verifying document signature...")
        container_path = Path(
            self._params["container_path"]
            if "container_path" in self._params
            else self._params["source"]
        )
        output_path = Path(
            self._params["output_path"] if "output_path" in self._params else self._params["output"]
        )
        recipient_profile = str(
            self._params["recipient_profile"]
            if "recipient_profile" in self._params
            else self._params["user_id"]
        )

        self.progress.emit(40, "Decrypting document...")
        return self._vault_service.open_file(
            container_path=container_path,
            recipient_profile=recipient_profile,
            output_path=output_path,
            password_provider=self._provide_password,
        )

    def _run_encrypt(self) -> Path:
        result = self._run_protect()
        return Path(result["output_path"])

    def _run_decrypt(self) -> Path:
        result = self._run_open()
        return Path(result["output_path"])