from src.crypto.signature_manager import (
    verify_container_with_registry,
    sign_container_with_registry,
    SignatureVerificationError
)
from src.crypto.key_lifecycle import KeyLifecycleError
from src.crypto.aad_builder import ContainerFormatError


class SignatureService:
    """
    Service layer to decouple cryptographic signature operations
    from the PySide6 user interface.
    """

    def __init__(self, vault_service):
        # We receive the vault_service to access the D6 registry
        self.vault_service = vault_service

    def verify_document(self, container: dict) -> dict:
        """Verify legacy v1 and X25519 v2 signatures against the D6 registry.

        The common signature_manager entry point applies version-aware Ed25519
        verification and trusted signer status (active/retired, not revoked).
        No secp256k1 signing key is required for either format.
        """
        if not isinstance(container, dict) or not container:
            return {
                "status": "REJECTED",
                "signer_id": "Unknown",
                "message": "Invalid document format: expected a non-empty JSON object.",
            }
        try:
            # Get the D6 registry (this requires the Vault to be unlocked)
            registry = self.vault_service.registry()
            
            # Verify signature and key status
            verify_container_with_registry(registry, container)
            
            signer_id = container.get("signer_id", "Unknown")
            
            return {
                "status": "VALID",
                "signer_id": signer_id,
                "message": "The signature is authentic and the signer is authorized in the D6 registry."
            }
            
        except ContainerFormatError as e:
            # Treat malformed containers as invalid documents, not generic errors
            return {
                "status": "REJECTED",
                "signer_id": "Unknown",
                "message": f"Invalid document format: {str(e)}"
            }
            
        except KeyLifecycleError as e:
            msg = str(e)
            # Differentiate between a wrong vault password and a D6 policy rejection
            if "integrity check failed" in msg.lower() or "wrong password" in msg.lower():
                return {
                    "status": "ERROR",
                    "signer_id": "Unknown",
                    "message": "Incorrect registry password or file was modified."
                }
            return {
                "status": "REJECTED",
                "signer_id": container.get("signer_id", "Unknown"),
                "message": f"Signer Rejected (D6 Policy): {msg}"
            }
            
        except SignatureVerificationError as e:
            return {
                "status": "REJECTED",
                "signer_id": "Unknown",
                "message": f"Invalid Signature: {str(e)}. The document has been tampered with or forged."
            }
            
        except Exception as e:
            return {
                "status": "ERROR",
                "signer_id": "Unknown",
                "message": f"Unexpected error: {str(e)}"
            }

    def sign_container(self, metadata, recipients, nonce, ciphertext, tag, private_key_hex, now=None) -> dict:
        """
        Sign a document container using the D6 registry policy.
        This ensures only authorized signers can sign documents.
        """
        try:
            registry = self.vault_service.registry()
            
            # Call the cryptographic function that enforces D6 policies
            return sign_container_with_registry(
                registry, metadata, recipients, nonce, ciphertext, tag, private_key_hex, now=now
            )
            
        except KeyLifecycleError as e:
            # Propagate D6 policy errors (e.g., revoked signer, expired key)
            raise KeyLifecycleError(f"Signing rejected by D6 policy: {str(e)}") from e
            
        except Exception as e:
            raise ValueError(f"Failed to sign container: {str(e)}") from e