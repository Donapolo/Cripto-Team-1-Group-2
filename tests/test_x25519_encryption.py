import copy
import os
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from src.crypto.aad_builder import signer_id_from_ed25519_public_key
from src.crypto.hybrid_vault import (
    IntegrityError,
    decrypt_hybrid,
    encrypt_hybrid,
    is_v2_container,
)
from src.crypto.x25519_envelope import unwrap_dek_x25519, wrap_dek_x25519


def _gen_x25519() -> tuple[str, str]:
    priv = X25519PrivateKey.generate()
    priv_hex = priv.private_bytes_raw().hex()
    pub_hex = priv.public_key().public_bytes_raw().hex()
    return priv_hex, pub_hex


def _gen_ed25519() -> tuple[str, str, str]:
    priv = Ed25519PrivateKey.generate()
    priv_hex = priv.private_bytes_raw().hex()
    pub_bytes = priv.public_key().public_bytes_raw()
    pub_hex = pub_bytes.hex()
    signer_id = signer_id_from_ed25519_public_key(pub_bytes)
    return priv_hex, pub_hex, signer_id


def test_x25519_envelope_roundtrip_and_wrong_key():
    dek = os.urandom(32)
    alice_priv, alice_pub = _gen_x25519()
    bob_priv, _ = _gen_x25519()

    envelope = wrap_dek_x25519(dek, bytes.fromhex(alice_pub))
    assert unwrap_dek_x25519(bytes.fromhex(alice_priv), envelope) == dek

    with pytest.raises(ValueError):
        unwrap_dek_x25519(bytes.fromhex(bob_priv), envelope)


def test_v2_encrypt_decrypt_roundtrip_multiple_recipients():
    alice_priv, alice_pub = _gen_x25519()
    bob_priv, bob_pub = _gen_x25519()
    signer_priv, signer_pub, signer_id = _gen_ed25519()

    plaintext = b"Confidential project document v2"
    container = encrypt_hybrid(
        plaintext,
        "report.txt",
        {"alice": alice_pub, "bob": bob_pub},
        signing_private_key=signer_priv,
    )

    assert is_v2_container(container)
    assert container["version"] == 2
    assert container["kem"] == "X25519-HKDF-SHA256"
    assert container["cipher"] == "AES-256-GCM"

    trusted = {signer_id: signer_pub}
    assert decrypt_hybrid(container, "alice", alice_priv, trusted_signers=trusted) == plaintext
    assert decrypt_hybrid(container, "bob", bob_priv, trusted_signers=trusted) == plaintext


def test_v2_rejects_fewer_than_two_or_duplicate_recipients():
    _, alice_pub = _gen_x25519()
    signer_priv, _, _ = _gen_ed25519()

    with pytest.raises(ValueError):
        encrypt_hybrid(
            b"data",
            "solo.txt",
            {"alice": alice_pub},
            signing_private_key=signer_priv,
        )

    with pytest.raises(ValueError):
        encrypt_hybrid(
            b"data",
            "dup.txt",
            [
                {"id": "alice", "public_key": alice_pub},
                {"id": "alice", "public_key": alice_pub},
            ],
            signing_private_key=signer_priv,
        )


def test_v2_rejects_tampered_ciphertext_metadata_and_signature():
    alice_priv, alice_pub = _gen_x25519()
    _, bob_pub = _gen_x25519()
    signer_priv, signer_pub, signer_id = _gen_ed25519()
    trusted = {signer_id: signer_pub}

    container = encrypt_hybrid(
        b"Secret payload",
        "secret.bin",
        {"alice": alice_pub, "bob": bob_pub},
        signing_private_key=signer_priv,
    )

    tampered_ct = copy.deepcopy(container)
    ct_bytes = bytearray(bytes.fromhex(tampered_ct["ciphertext"]))
    ct_bytes[0] ^= 0xFF
    tampered_ct["ciphertext"] = ct_bytes.hex()
    with pytest.raises(IntegrityError):
        decrypt_hybrid(tampered_ct, "alice", alice_priv, trusted_signers=trusted)

    tampered_meta = copy.deepcopy(container)
    tampered_meta["metadata"]["filename"] = "hacked.bin"
    with pytest.raises(IntegrityError):
        decrypt_hybrid(tampered_meta, "alice", alice_priv, trusted_signers=trusted)

    tampered_sig = copy.deepcopy(container)
    sig_bytes = bytearray(bytes.fromhex(tampered_sig["signature"]))
    sig_bytes[0] ^= 0x01
    tampered_sig["signature"] = sig_bytes.hex()
    with pytest.raises(IntegrityError):
        decrypt_hybrid(tampered_sig, "alice", alice_priv, trusted_signers=trusted)


def test_v2_rejects_untrusted_signer_and_unauthorized_recipient():
    alice_priv, alice_pub = _gen_x25519()
    _, bob_pub = _gen_x25519()
    charlie_priv, _ = _gen_x25519()
    signer_priv, signer_pub, signer_id = _gen_ed25519()
    _, other_pub, other_id = _gen_ed25519()

    container = encrypt_hybrid(
        b"Top secret",
        "top.txt",
        {"alice": alice_pub, "bob": bob_pub},
        signing_private_key=signer_priv,
    )

    with pytest.raises(IntegrityError):
        decrypt_hybrid(container, "alice", alice_priv, trusted_signers={other_id: other_pub})

    with pytest.raises(ValueError):
        decrypt_hybrid(container, "charlie", charlie_priv, trusted_signers={signer_id: signer_pub})