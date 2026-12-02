import pytest
from unittest.mock import MagicMock

# We import the service we want to test
from src.services.signature_service import SignatureService
from src.crypto.key_lifecycle import KeyLifecycleError
from src.crypto.signature_manager import SignatureVerificationError
from src.crypto.aad_builder import ContainerFormatError

@pytest.fixture
def mock_vault_service():
    """Mock the VaultService to avoid needing the real registry or crypto yet."""
    vault = MagicMock()
    # Default mock behavior: registry returns an empty dict
    vault.registry.return_value = {"version": "1.0", "keys": {}}
    return vault

@pytest.fixture
def signature_service(mock_vault_service):
    return SignatureService(mock_vault_service)

def test_verify_document_valid(signature_service, monkeypatch):
    """Test that a valid container returns a VALID status."""
    # Mock the underlying crypto verification to succeed silently
    monkeypatch.setattr("src.services.signature_service.verify_container_with_registry", lambda reg, cont: True)
    
    fake_container = {"signer_id": "test_signer_123"}
    result = signature_service.verify_document(fake_container)
    
    assert result["status"] == "VALID"
    assert result["signer_id"] == "test_signer_123"
    assert "authorized" in result["message"]

def test_verify_document_tampered(signature_service, monkeypatch):
    """Test that a tampered container returns a REJECTED status."""
    def raise_tampered(*args, **kwargs):
        raise SignatureVerificationError("Tampered container")
        
    monkeypatch.setattr("src.services.signature_service.verify_container_with_registry", raise_tampered)
    
    fake_container = {"signer_id": "test_signer_123"}
    result = signature_service.verify_document(fake_container)
    
    assert result["status"] == "REJECTED"
    assert "Invalid Signature" in result["message"]
    assert "Tampered container" in result["message"]

def test_verify_document_revoked(signature_service, monkeypatch):
    """Test that a revoked signer returns a REJECTED status."""
    def raise_revoked(*args, **kwargs):
        raise KeyLifecycleError("Key is revoked.")
        
    monkeypatch.setattr("src.services.signature_service.verify_container_with_registry", raise_revoked)
    
    fake_container = {"signer_id": "revoked_user"}
    result = signature_service.verify_document(fake_container)
    
    assert result["status"] == "REJECTED"
    assert "Signer Rejected (D6 Policy)" in result["message"]
    assert "Key is revoked." in result["message"]

def test_verify_document_registry_unlock_fail(signature_service, monkeypatch):
    """Test that a wrong registry password returns an ERROR status."""
    # Mock the registry call to fail (wrong password)
    signature_service.vault_service.registry.side_effect = KeyLifecycleError("Registry integrity check failed: wrong password")
    
    fake_container = {"signer_id": "test_signer_123"}
    result = signature_service.verify_document(fake_container)
    
    assert result["status"] == "ERROR"
    assert "Incorrect registry password or file was modified." in result["message"]

def test_verify_document_unexpected_error(signature_service, monkeypatch):
    """Test that an unexpected error returns an ERROR status."""
    def raise_unexpected(*args, **kwargs):
        raise ValueError("Something went terribly wrong")
        
    monkeypatch.setattr("src.services.signature_service.verify_container_with_registry", raise_unexpected)
    
    fake_container = {"signer_id": "test_signer_123"}
    result = signature_service.verify_document(fake_container)
    
    assert result["status"] == "ERROR"
    assert "Unexpected error" in result["message"]


# --- NUEVA PRUEBA DE INTEGRACIÓN (REAL D6 REGISTRY) ---
import json
from pathlib import Path
from src.services.vault_service import VaultService

def test_integration_signature_with_real_registry(tmp_path):
    """
    Integration test using a real VaultService, real D6 registry, 
    real Ed25519 signatures, and real file encryption.
    """
    data_dir = tmp_path / "vault_data"
    registry_pass = "SuperSecretRegistryPass"
    
    # 1. Setup real VaultService and create users
    vault = VaultService(data_dir, registry_password=registry_pass)
    vault.init_user("alice", password="AlicePass", algorithm="both")
    vault.init_user("bob", password="BobPass", algorithm="both")
    
    # 2. Alice encrypts a file for Bob and herself
    source_file = tmp_path / "doc.txt"
    source_file.write_text("Confidential Data V2")
    output_file = tmp_path / "doc.json"
    
    def password_provider(entry):
        if entry["user_id"] == "alice":
            return "AlicePass"
        return "BobPass"
        
    vault.encrypt_file(
        source=source_file, 
        output=output_file, 
        signer_user="alice", 
        recipients=["alice", "bob"], 
        password_provider=password_provider
    )
    
    # 3. Read the real container
    container = json.loads(output_file.read_text())
    
    # 4. Verify with SignatureService (Should be VALID)
    sig_service = SignatureService(vault)
    result = sig_service.verify_document(container)
    assert result["status"] == "VALID"
    
    # 5. Revoke Alice's signing key
    registry = vault.registry()
    alice_signer = next(k for k in registry["keys"].values() if k["user_id"] == "alice" and k["algorithm"] == "Ed25519")
    vault.revoke(alice_signer["key_id"], reason="Testing revocation")
    
    # 6. Verify again (Should be REJECTED because signer is revoked)
    result_revoked = sig_service.verify_document(container)
    assert result_revoked["status"] == "REJECTED"
    assert "Signer Rejected" in result_revoked["message"]

    from src.crypto.aad_builder import ContainerFormatError

def test_verify_document_malformed_container(signature_service, monkeypatch):
    """Test that a malformed container returns a REJECTED status, not a generic ERROR."""
    def raise_malformed(*args, **kwargs):
        raise ContainerFormatError("Missing signature field")
        
    monkeypatch.setattr("src.services.signature_service.verify_container_with_registry", raise_malformed)
    
    fake_container = {"bad": "data"}
    result = signature_service.verify_document(fake_container)
    
    assert result["status"] == "REJECTED"
    assert "Invalid document format" in result["message"]
    assert "Missing signature field" in result["message"]
def test_sign_container_success(signature_service, monkeypatch):
    """Test that the service can successfully sign a container using the registry."""
    # Mock the underlying cryptographic signing function
    expected_result = {"signer_id": "mock_signer", "signature": "mock_sig"}
    monkeypatch.setattr("src.services.signature_service.sign_container_with_registry", 
                        lambda *args, **kwargs: expected_result)
    
    # Dummy payload to sign
    metadata = {"version": 1}
    recipients = []
    nonce = b"nonce"
    ciphertext = b"cipher"
    tag = b"tag"
    priv_key = "dummy_private_key_hex"
    
    result = signature_service.sign_container(metadata, recipients, nonce, ciphertext, tag, priv_key)
    
    assert result == expected_result
    signature_service.vault_service.registry.assert_called_once()

def test_sign_container_revoked_signer(signature_service, monkeypatch):
    """Test that signing fails if the D6 registry rejects the signer (e.g., revoked key)."""
    def raise_revoked(*args, **kwargs):
        raise KeyLifecycleError("Key is revoked.")
        
    monkeypatch.setattr("src.services.signature_service.sign_container_with_registry", raise_revoked)
    
    with pytest.raises(KeyLifecycleError, match="Signing rejected by D6 policy: Key is revoked."):
        signature_service.sign_container({}, [], b"", b"", b"", "dummy_key")