import pytest
from unittest.mock import MagicMock

# We import the service we want to test
from src.services.signature_service import SignatureService
from src.crypto.key_lifecycle import KeyLifecycleError
from src.crypto.signature_manager import SignatureVerificationError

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