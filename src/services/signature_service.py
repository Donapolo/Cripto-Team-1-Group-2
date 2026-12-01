from src.crypto.signature_manager import verify_container_with_registry
from src.crypto.key_lifecycle import KeyLifecycleError
from src.crypto.signature_manager import SignatureVerificationError

class SignatureService:
    def __init__(self, vault_service):
        # We receive the vault_service to access the D6 registry
        self.vault_service = vault_service

    def verify_document(self, container: dict) -> dict:
        """
        Verifies the signature and the D6 status of the signer automatically.
        Returns a dictionary with the result for the UI to display.
        """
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
            
        except KeyLifecycleError as e:
            msg = str(e)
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