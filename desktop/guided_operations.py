"""UI-independent, non-secret preflight for the guided v2 workflows.

These checks are usability barriers; VaultService validates cryptographic
identity, signature and D6 permissions again when executing an operation.
"""
from __future__ import annotations

from pathlib import Path

from desktop.file_selection import check_open_source, check_output_target, check_protect_source


def prepare_protect_operation(source: str, owner: str, recipient: str, output: str,
                              vault_dir: str | Path) -> dict:
    source_check = check_protect_source(source, vault_dir)
    if not source_check.ok:
        raise ValueError(source_check.message)
    owner = str(owner or "").strip()
    recipient = str(recipient or "").strip()
    if not owner or not recipient or owner == recipient:
        raise ValueError("Choose your profile and a different recipient.")
    target = check_output_target(output, vault_dir, source_path=source, protected=True)
    if not target.ok:
        raise ValueError(target.message)
    # The owner MUST be included as a recipient: D6 expects at least two users.
    return {
        "input_path": str(Path(source).expanduser()),
        "output_path": str(Path(output).expanduser()),
        "signer_profile": owner,
        "recipient_profiles": [owner, recipient],
    }


def prepare_open_operation(source: str, profile: str, output: str,
                           vault_dir: str | Path) -> dict:
    source_check = check_open_source(source, vault_dir)
    if not source_check.ok:
        raise ValueError(source_check.message)
    profile = str(profile or "").strip()
    if not profile:
        raise ValueError("Choose your profile to open this protected file.")
    target = check_output_target(output, vault_dir, source_path=source, protected=False)
    if not target.ok:
        raise ValueError(target.message)
    return {
        "container_path": str(Path(source).expanduser()),
        "output_path": str(Path(output).expanduser()),
        "recipient_profile": profile,
    }
