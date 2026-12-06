import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from src.crypto.aad_builder import signer_id_from_ed25519_public_key
from src.crypto.hybrid_vault import IntegrityError, decrypt_hybrid, encrypt_hybrid
from src.crypto.signature_manager import generate_key_pair as generate_signing_key_pair


def _make_x25519_pair() -> dict[str, str]:
    priv = X25519PrivateKey.generate()
    pub = priv.public_key()
    priv_hex = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    ).hex()
    pub_hex = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()
    return {"private_key": priv_hex, "public_key": pub_hex}


@pytest.fixture
def setup_d6_environment():
    alice = _make_x25519_pair()
    bob = _make_x25519_pair()
    sender = generate_signing_key_pair()

    signer_id = signer_id_from_ed25519_public_key(bytes.fromhex(sender["public_key"]))
    trusted_signers = {signer_id: sender["public_key"]}
    recipients = {"alice": alice["public_key"], "bob": bob["public_key"]}

    payload = b"Contrato Confidencial D6"
    container = encrypt_hybrid(
        file_bytes=payload,
        filename="d6_contract.pdf",
        recipients=recipients,
        signing_private_key=sender["private_key"],
    )

    return {
        "container": container,
        "alice": alice,
        "bob": bob,
        "trusted_signers": trusted_signers,
        "payload": payload,
    }


def test_d6_authorized_recipient_grants_access(setup_d6_environment):
    env = setup_d6_environment
    result = decrypt_hybrid(
        env["container"],
        "alice",
        env["alice"]["private_key"],
        trusted_signers=env["trusted_signers"],
    )
    assert result == env["payload"]


def test_d6_wrong_private_key_denies_access(setup_d6_environment):
    env = setup_d6_environment
    wrong_key = _make_x25519_pair()["private_key"]

    with pytest.raises(ValueError, match="Decryption error"):
        decrypt_hybrid(
            env["container"],
            "alice",
            wrong_key,
            trusted_signers=env["trusted_signers"],
        )


def test_d6_wrong_recipient_key_rejected(setup_d6_environment):
    env = setup_d6_environment

    with pytest.raises(ValueError, match="Decryption error"):
        decrypt_hybrid(
            env["container"],
            "alice",
            env["bob"]["private_key"],
            trusted_signers=env["trusted_signers"],
        )


def test_d6_tampered_container_raises_integrity_error(setup_d6_environment):
    env = setup_d6_environment
    tampered = dict(env["container"])
    tampered["metadata"] = dict(tampered["metadata"], filename="alterado.pdf")

    with pytest.raises(IntegrityError):
        decrypt_hybrid(
            tampered,
            "alice",
            env["alice"]["private_key"],
            trusted_signers=env["trusted_signers"],
        )