"""Non-secret, preflight file checks for the guided desktop workflows.

This module never decrypts or verifies a digital signature. The cryptographic
service remains the sole authority for authenticity, authorization and output.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from src.crypto.aad_builder import ContainerFormatError, validate_container
from src.crypto.hybrid_vault import (
    IntegrityError, is_v1_container, is_v2_container, validate_v2_container,
)

# The current desktop preview parses JSON synchronously. Do not load an
# arbitrarily large untrusted container into GUI memory. Streaming validation
# should replace this guard before the large-file v2 flow is enabled.
MAX_CONTAINER_PREVIEW_BYTES = 64 * 1024 * 1024
MAX_KEYSTORE_PROBE_BYTES = 1024 * 1024


@dataclass(frozen=True)
class FileCheck:
    ok: bool
    message: str
    claimed_filename: str = ""


def _inside_vault(path: Path, vault_dir: str | Path) -> bool:
    """Resolve symlinks, so aliases cannot bypass the protected data folder."""
    try:
        return path.resolve().is_relative_to(Path(vault_dir).expanduser().resolve())
    except (OSError, RuntimeError, ValueError):
        # Fail closed on an unresolvable path.
        return True


def _looks_like_private_vault_file(path: Path) -> bool:
    if path.suffix.lower() != ".json":
        return False
    try:
        if path.stat().st_size > MAX_KEYSTORE_PROBE_BYTES:
            return False
        with path.open("r", encoding="utf-8-sig") as handle:
            data = json.load(handle)
    except (OSError, UnicodeError, ValueError, RecursionError):
        return False  # A malformed ordinary JSON can still be protected.
    if not isinstance(data, dict):
        return False
    return bool(
        {"encrypted_private_key", "kdf_parameters"}.issubset(data)
        or ("mac" in data and "keys" in data)
    )


def _looks_like_existing_sdv_file(path: Path) -> bool:
    """Recognize an SDV container even if its user-facing name ends in plain .json.

    This is *structural* detection, not authentication; no signature is trusted.
    Limit preflight parsing so an arbitrarily large JSON cannot stall the UI.
    """
    if path.suffix.lower() != ".json":
        return False
    try:
        if path.stat().st_size > MAX_CONTAINER_PREVIEW_BYTES:
            return False
        with path.open("r", encoding="utf-8-sig") as handle:
            candidate = json.load(handle)
        _validate_supported_structure(candidate)
    except (OSError, UnicodeError, ValueError, TypeError, KeyError, RecursionError):
        return False
    return True



def _validate_supported_structure(document: object) -> dict:
    """Recognize supported container envelopes, without authenticating their data.

    Signature, recipient identity, and tampering checks are exclusively handled
    by VaultService.open_file() after the user confirms the operation.
    """
    if not isinstance(document, dict):
        raise ValueError("SDV container must be a JSON object.")
    if is_v2_container(document):
        validate_v2_container(document)
        # v2's cryptographic validator has intentionally minimal preflight
        # shape checking; prevent malformed metadata from reaching the UI.
        metadata = document.get("metadata")
        if not isinstance(metadata, dict) or not isinstance(metadata.get("filename"), str):
            raise ValueError("Invalid v2 filename metadata.")
        recipients = document.get("recipients")
        if not all(isinstance(r, dict) and isinstance(r.get("id"), str)
                   and isinstance(r.get("key_id"), str) for r in recipients):
            raise ValueError("Invalid v2 recipient entries.")
    elif is_v1_container(document):
        validate_container(document)
    else:
        raise ValueError("Unsupported SDV container version.")
    return document


def check_protect_source(path: str | Path, vault_dir: str | Path) -> FileCheck:
    if not str(path).strip():
        return FileCheck(False, "Choose a file to protect.")
    source = Path(path).expanduser()
    if not source.is_file():
        return FileCheck(False, "The selected file does not exist or is not a regular file.")
    if _inside_vault(source, vault_dir):
        return FileCheck(False, "Files inside the Vault data folder cannot be protected.")
    if source.name.lower().endswith(".sdv.json") or _looks_like_existing_sdv_file(source):
        return FileCheck(False, "This already looks like a protected file. Choose the original document.")
    if _looks_like_private_vault_file(source):
        return FileCheck(False, "A Vault keystore or registry cannot be protected as a document.")
    try:
        with source.open("rb") as handle:
            handle.read(1)
    except OSError:
        return FileCheck(False, "The selected file cannot be read.")
    return FileCheck(True, "File ready. All ordinary formats are supported.")


def check_open_source(path: str | Path, vault_dir: str | Path) -> FileCheck:
    if not str(path).strip():
        return FileCheck(False, "Choose a protected file.")
    source = Path(path).expanduser()
    if not source.is_file():
        return FileCheck(False, "The selected protected file does not exist.")
    if _inside_vault(source, vault_dir):
        return FileCheck(False, "Vault configuration and keystore files cannot be opened as documents.")
    if source.suffix.lower() != ".json":
        return FileCheck(False, "Select an SDV JSON container, not an ordinary document.")
    try:
        if source.stat().st_size > MAX_CONTAINER_PREVIEW_BYTES:
            return FileCheck(
                False,
                "This container exceeds the preview limit (64 MiB). "
                "Large-container validation requires the future streaming service.",
            )
        with source.open("r", encoding="utf-8-sig") as handle:
            document = json.load(handle)
        _validate_supported_structure(document)
    except (OSError, UnicodeError, ValueError, TypeError, KeyError, RecursionError):
        return FileCheck(False, "Invalid or unsupported SDV container. Check that you selected a protected document.")
    # This is metadata claimed by an UNVERIFIED file. Never use it to write an
    # output path until the signature is cryptographically authenticated.
    claimed = document["metadata"].get("filename") or ""
    return FileCheck(
        True,
        "SDV container structure recognized. Signature and access are NOT verified yet.",
        claimed_filename=str(claimed),
    )


def check_output_target(
    path: str | Path,
    vault_dir: str | Path,
    *,
    source_path: str | Path,
    protected: bool,
) -> FileCheck:
    if not str(path).strip():
        return FileCheck(False, "Choose a destination file.")
    output = Path(path).expanduser()
    if protected and output.suffix.lower() != ".json":
        return FileCheck(False, "Protected files must use the .json extension.")
    if _inside_vault(output, vault_dir):
        return FileCheck(False, "Choose a location outside the Vault data folder.")
    try:
        if output.resolve() == Path(source_path).expanduser().resolve():
            return FileCheck(False, "The output must not overwrite the input file.")
        if output.exists() or output.is_symlink():
            return FileCheck(False, "A file already exists at this destination. Choose a different name.")
        if not output.parent.is_dir():
            return FileCheck(False, "The destination folder does not exist.")
    except (OSError, RuntimeError, ValueError):
        return FileCheck(False, "The destination path is invalid.")
    return FileCheck(True, "Output destination ready. The original file will be preserved.")


def suggested_protected_name(path: str | Path) -> str:
    """Simple user-facing name: report.pdf -> report.json.

    An ordinary JSON source needs a distinct name to avoid overwriting itself.
    """
    source = Path(path)
    if not source.name:
        return "protected-file.json"
    if source.suffix.lower() == ".json":
        return f"{source.stem}-protected.json"
    return f"{source.stem}.json"
