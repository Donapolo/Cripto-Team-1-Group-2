from src.crypto.signature_manager import (
    verify_container_with_registry, 
    sign_container_with_registry,
    SignatureVerificationError
)
from src.crypto.key_lifecycle import KeyLifecycleError
# ASEGÚRATE DE TENER ESTE IMPORT:
from src.crypto.aad_builder import ContainerFormatError

class SignatureService:
    def __init__(self, vault_service):
        self.vault_service = vault_service

    def verify_document(self, container: dict) -> dict:
        try:
            registry = self.vault_service.registry()
            verify_container_with_registry(registry, container)
            
            signer_id = container.get("signer_id", "Unknown")
            return {
                "status": "VALID",
                "signer_id": signer_id,
                "message": "The signature is authentic and the signer is authorized in the D6 registry."
            }
            
        # ESTE ES EL BLOQUE QUE DEBE ATRAPAR EL ERROR PRIMERO:
        except ContainerFormatError as e:
            return {
                "status": "REJECTED",
                "signer_id": "Unknown",
                "message": f"Invalid document format: {str(e)}"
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