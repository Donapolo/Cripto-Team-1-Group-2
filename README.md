# Secure Document Vault (Cripto-Team-1-Group-2)

**Course:** Cryptography (Term 2027-1) — Facultad de Ingeniería, UNAM  
**Team Members:**
- Jonathan Uriel González Fernández (`jonathanGF`)
- Jesús Eduardo Paz Rosas (`JeedPR`)
- Armando Vázquez Apolonio (`Donapolo`)
- Yukioayax Canek Gabriel Hernández (`YukiGab`)

### Quick Start — Windows Desktop

Run these commands from the repository root after installing **Python 3.10+** (Python 3.11 was used for the final Windows tests). They use the Python installation available in PowerShell, as in the verified Windows demonstration:

```powershell
python -m pip install -r requirements-desktop.txt
python -m pip check
python -m desktop
```

The application opens the **Secure Document Vault** desktop interface. For first-time setup, Alice/Bob file-sharing examples and troubleshooting, see [Section 7 — Setup & Execution Instructions](#7-setup--execution-instructions). For the class demonstration, run the desktop application directly from Python.

---

## 1. System Architecture & Trust Boundaries

The system implements a client-side Secure Document Vault with a zero-trust approach to transit and storage. File encryption, signing, and private-key operations run on the local endpoint before a protected container is shared. The endpoint itself is a trusted assumption, not a defense against a compromised host.

**Current integrated application (post-D6):** The project now provides a **Python/PySide6 desktop application** with guided **Protect a File**, **Open a Protected File**, and **Security & Recovery** workflows. New containers use **AES-256-GCM + X25519/HKDF-SHA256 + Ed25519**. Each new user profile has **two independent key pairs** (X25519 for file access and Ed25519 for signatures); existing secp256k1 keys remain available only for recovery of historical v1 documents. Sections D2–D6 below preserve the original development history while noting the current implementation where necessary.

![System Architecture & Trust Boundaries](Documentacion/arquitecture.png)

### Trust Boundaries
- **Trusted Boundary (Client Endpoints):** Host CPU, process memory (RAM), OS CSPRNG (`os.urandom`), locally decrypted private keys, plaintext buffers, and locally supplied passwords. **Plaintext private keys must remain inside this boundary**; encrypted keystores and backups can be stored separately.
- **Untrusted Boundary (Transit & Cloud Storage):** Network transmission channels, cloud hosting providers, external disk persistence, and active adversaries (Man-in-the-Middle).

### Core Components
- **`HybridVault` (`src/crypto/hybrid_vault.py`):** Implements the current v2 hybrid encryption flow and retains v1 decryption support.
- **`ECIESKeyManager`:** Historical v1/D3 component for secp256k1/ECIES; retained for existing encrypted documents rather than new v2 profiles.
- **`x25519_envelope.py`:** Wraps the per-file DEK independently for each v2 recipient using ephemeral X25519, HKDF-SHA256, and AES-256-GCM.
- **`VaultService` / `KeyService` (`src/services/`):** Provide policy-aware Protect/Open operations and authenticated profile, key, and backup management.
- **`desktop/`:** PySide6 application with guided Protect/Open pages, password dialogs, and a worker thread for cryptographic operations.
- **`aad_builder.py`:** Constructs canonical metadata, domain-separated Additional Authenticated Data (AAD), and the canonical signing payload.
- **`signature_manager.py`:** Manages Ed25519 key generation, digital signing, and signature verification.
- **`Canonical JSON Container`:** Standardized hex-encoded container with metadata, recipients, nonce, ciphertext, authentication tag, `signature`, and `signer_id`.
- **`secure_keystore.py`:** Password-based private-key protection and authenticated JSON storage (D6).
- **`key_backup.py`:** Encrypted keystore backup, verification, and restoration (D6).
- **`key_lifecycle.py`:** Authenticated key registry, rotation, revocation, expiry, and policy-aware encryption/decryption (D6).

---

## 2. Phase 1: Symmetric Engine (Deliverable D2)

### Cryptographic Primitives
- **Algorithm:** **AES-256-GCM** (Galois/Counter Mode).
- **Line-Rate AEAD:** Hardware-accelerated authenticated encryption leveraging Intel AES-NI and ARM Cryptography extensions.
- **Key Generation:** 256-bit symmetric keys generated via CSPRNG (`AESGCM.generate_key(bit_length=256)`).
- **Nonce Strategy:** Unique 96-bit (12-byte) CSPRNG nonce per file operation (`os.urandom(12)`), preventing IV reuse.

### Metadata Binding & AAD
- **Bound Metadata:** Schema version, UTC timestamp, and original filename.
- **Integrity Enforcement:** Serialized metadata is passed directly as Additional Authenticated Data (AAD) into AES-GCM. Any modification to header fields triggers immediate GHASH verification failure.

---

## 3. Phase 2: Multi-Recipient Hybrid Vault (Deliverable D3)

### Hybrid Encryption Mechanics

> **Historical D3/v1 design:** This section describes the original secp256k1/ECIES mechanism and its original container schema. It remains in the README to document the project evolution and legacy compatibility. **New files are protected with the v2 X25519 design described below.**

- **Bulk Payload Encryption:** A fresh, single-use 256-bit Data Encryption Key (DEK) encrypts the bulk file once via AES-256-GCM, avoiding $O(N)$ storage overhead.
- **Key Encapsulation (ECIES):** The DEK is independently encapsulated for each authorized recipient using ephemeral-static Diffie-Hellman over the **secp256k1** elliptic curve.
- **Deterministic Lookup:** Fast $O(1)$ recipient identification via alphanumeric `id` (max 64 chars) and a canonical SHA-256 fingerprint (`key_id`) computed over the 33-byte compressed public key.

### Canonical Container Schema (D3)
The container adheres to a deterministic, hex-encoded JSON schema:

```json
{
  "metadata": {
    "version": 1,
    "filename": "document.pdf",
    "aead_algorithm": "AES-256-GCM",
    "key_wrap_algorithm": "ECIES-secp256k1",
    "creation_timestamp": "2026-10-25T20:00:00+00:00"
  },
  "recipients": [
    {
      "id": "alice",
      "key_id": "8a3f... (SHA-256 fingerprint)",
      "encrypted_key": "04a1... (hex-encoded ECIES wrapped DEK)"
    },
    {
      "id": "bob",
      "key_id": "3c9b... (SHA-256 fingerprint)",
      "encrypted_key": "04b2... (hex-encoded ECIES wrapped DEK)"
    }
  ],
  "nonce": "12-byte hex string (24 characters)",
  "ciphertext": "variable-length hex string",
  "tag": "16-byte hex string (32 characters)"
}
```

### Fail-Closed Security Policy
- The entire recipient array and metadata are bound into the AES-GCM AAD.
- Any attempt to tamper with ciphertext, modify recipient IDs, alter wrapped keys, reorder entries, or inject unauthorized recipients causes GHASH tag mismatch.
- Decryption aborts immediately, raising an `IntegrityError` without releasing plaintext.

### Current Hybrid Encryption (v2 — X25519)

For new files, `VaultService.protect_file()` generates a fresh 256-bit **DEK** and encrypts the document once with **AES-256-GCM**. For each recipient (for example, Alice and Bob), a new ephemeral **X25519** key agreement derives a wrapping key through **HKDF-SHA256**; the DEK is then wrapped separately for that recipient. The application requires **at least two distinct recipients**; the guided workflow also includes the owner among them.

The v2 JSON container has top-level `version: 2`, `kem: "X25519-HKDF-SHA256"`, `cipher: "AES-256-GCM"`, `metadata`, `recipients`, `nonce`, `ciphertext`, `tag`, `signer_id`, and `signature`. Each recipient entry identifies their `id` and `key_id`, plus the `ephemeral_public_key`, `wrap_nonce`, and `wrapped_dek` needed to recover the DEK. Metadata and recipient entries are bound to authenticated encryption (AAD), and the security-relevant container data is signed with **Ed25519**.

**Opening a file:** `VaultService.open_file()` validates the container, checks the authenticated key registry, and **verifies the Ed25519 signature before requesting the recipient key password**. It then checks that the recipient is authorized, unlocks the corresponding private key, unwraps the DEK, and decrypts the document. Invalid signatures, revoked identities, unauthorized recipients, or tampering are rejected without writing a recovered file. v1 remains supported for signed historical containers when the corresponding legacy keys are available.

*Implementation note:* The current v2 format uses its **top-level** `version`, `kem`, and `cipher` fields to select the active algorithms; some nested metadata labels are inherited from the original D3 format. Do not use those legacy metadata labels to identify the new cryptographic implementation.

---

## 4. Phase 3: Midterm Verification & Quality Assurance (Deliverable D4)

### Automated Test Suite
At the D4 milestone, the automated suite reported **84 passing tests**. The original D4 coverage included:

- `test_aad_builder.py` (27 tests): Canonical serialization, domain separation, and schema validation.
- `test_hybrid_tampering.py` (9 tests): Tamper resistance across ciphertext bytes, metadata, and recipient tables.
- `test_hybrid_access.py` (5 tests): Unauthorized recipient isolation and access boundary verification.
- `test_hybrid_encryption.py` (4 tests): Multi-recipient key wrapping and duplicate ID rejection.
- `test_decrypt.py` & `test_roundtrip.py` (39 tests): Full end-to-end symmetric and hybrid roundtrip cycles.

### Live Demonstration Matrix (D4 milestone)
The original demonstration covered the 4 mandatory evaluation scenarios below. The historical `tests/demo_d4.py` script is not included in the current repository snapshot; the integrated test suite covers the security behaviors:
1. **Scenario 1 (Valid Encryption & Decryption):** Alice encrypts a confidential PDF; Alice verifies and restores the plaintext with bit-level fidelity.
2. **Scenario 2 (Multi-Recipient Sharing):** Bob decrypts the exact same container using his independent private key without payload re-encryption.
3. **Scenario 3 (Non-Recipient Rejection):** Carol (unauthorized user with a valid keypair) attempts decryption; access is immediately denied.
4. **Scenario 4 (Tampering & Fail-Closed Enforcement):** Tampering with ciphertext bits and altering recipient headers triggers GHASH mismatch and raises `IntegrityError`.

For the final desktop and v2 integration tests, see [Section 10.7 — Verification Evidence](#107-verification-evidence--desktop-and-integration). The original 84-test result above is a **historical D4 milestone**, not the final suite count.

---

## 5. Phase 4: Digital Signatures & Authentication (Deliverable D5)

### Digital Signatures

D5 adds digital signatures to the existing hybrid encryption system to verify the sender's identity and detect modifications to encrypted documents.

- **Algorithm:** Ed25519.
- **Signature Module:** `signature_manager.py`.
- **Container Structure:** Updated to include `signature` and `signer_id`.
- **Signed Data:** Metadata, recipients, nonce, ciphertext, authentication tag, and signer ID.
- **Signer Identification:** SHA-256 fingerprint of the Ed25519 public key.
- **Signing Process:** The canonical payload is hashed with SHA-256 and the digest is signed using Ed25519, which also uses SHA-512 internally. 
(Note: This describes the historical v1 behavior. The current v2 implementation signs the canonical payload directly with Ed25519 without a pre-hash, as detailed in Section 10.3).

### Encryption & Verification Workflow

The `hybrid_vault.py` module now integrates digital signatures into the encryption and decryption processes.

**Encryption:**

Encrypt → Add Metadata → Sign → Store

**Decryption:**

Read Container → Validate → Verify Signature → Decrypt

The system follows a **Fail-Closed** approach. If the signature is invalid, missing, or belongs to an untrusted signer, the document is rejected before decryption.

Trusted public keys are provided through the `trusted_signers` registry, independently of the encrypted container.

### Testing

The team added unit tests and integration tests to verify the D5 requirements.

The five required scenarios were tested:

- **A:** Valid signature accepted.
- **B:** Modified ciphertext rejected.
- **C:** Modified metadata rejected.
- **D:** Incorrect public key rejected.
- **E:** Missing signature rejected.

Additional tests cover JSON serialization, invalid signatures, and Fail-Closed behavior.

**Historical D5 test result:** `python -m pytest -q` → **135 passed, 0 failed** at that milestone. The current integrated project result is recorded in the D6 testing section below.

### D5 Scope at the Time

At the D5 milestone, trusted signer keys had to be supplied externally, and persistent key management and revocation were not yet included. D6 adds a password-protected keystore and an authenticated lifecycle registry. **Replay protection and authenticated rollback prevention are still outside the current implementation**.

---


## 6. Phase 5: Secure Key Management (Deliverable D6)

D6 protects private keys at rest, enables encrypted backup and recovery, and introduces explicit lifecycle rules for encryption and signing keys. It builds on D3 hybrid encryption and D5 sender authentication rather than replacing them.

### 6.1 Password-Protected Private Keys

**Module:** [`src/crypto/secure_keystore.py`](src/crypto/secure_keystore.py)

- **Key-encryption key (KEK):** Derived from a user password with **Scrypt** and a fresh **16-byte random salt**.
- **Default Scrypt parameters:** `N=65536` (`2^16`), `r=8`, `p=1`, `dklen=32` bytes. Parameters are stored alongside the encrypted key so the KEK can be re-derived on recovery.
- **Encryption:** **AES-256-GCM**, using a fresh **12-byte nonce**. The stored `encrypted_private_key` value contains the encrypted 32-byte private key **and the 16-byte GCM authentication tag**, encoded in hexadecimal.
- **Authenticated metadata:** Keystore version, `key_id`, algorithm, usage, creation timestamp, KDF parameters, and salt are bound as AES-GCM Additional Authenticated Data (AAD).
- **Supported algorithms and purposes:** `X25519` for current decryption, `Ed25519` for signing, and `secp256k1` for legacy v1 decryption. A mismatched key purpose or `key_id` is rejected.
- **Identity:** The `key_id` is a SHA-256 fingerprint derived from the corresponding public key; the key recovered from a keystore is checked against this identity.
- **KDF safety limits:** Scrypt parameters are validated before derivation (including a **256 MiB estimated memory ceiling**) to reject resource-exhaustion settings in manipulated keystores.
- **Password policy:** Passwords are not written to the keystore. Private keys are decrypted only when necessary and are not cached indefinitely by these modules. Python cannot guarantee complete erasure of secret material from RAM.

#### Keystore JSON format

The following is an **illustrative schema**, not a usable key or real credential:

```json
{
  "metadata": {
    "version": "1.0",
    "key_id": "<64-character lowercase SHA-256 fingerprint>",
    "algorithm": "X25519",
    "usage": "decryption",
    "created_at": "<UTC timestamp>",
    "user_id": "alice"
  },
  "kdf_parameters": {
    "algorithm": "scrypt",
    "n": 65536,
    "r": 8,
    "p": 1,
    "dklen": 32
  },
  "salt": "<16 random bytes, hex-encoded>",
  "nonce": "<12 random bytes, hex-encoded>",
  "encrypted_private_key": "<ciphertext plus GCM tag, hex-encoded>"
}
```

`user_id` is optional; the other fields shown are required. For Ed25519 keys, use `"algorithm": "Ed25519"` and `"usage": "signing"`. Existing secp256k1 keystores use `"algorithm": "secp256k1"` and `"usage": "decryption"` and are retained for legacy v1 recovery.

The public API includes `create_keystore`, `save_keystore`, `load_keystore`, and `decrypt_private_key`. The integration in [`src/crypto/key_manager.py`](src/crypto/key_manager.py) and `decrypt_hybrid_with_keystore` in [`src/crypto/hybrid_vault.py`](src/crypto/hybrid_vault.py) uses this protected storage. During decryption, the container's **sender signature is verified before a password prompt**, then the recipient's `key_id` is compared with the keystore, and only then is the private key unlocked.

### 6.2 Encrypted Backup and Recovery

**Module:** [`src/crypto/key_backup.py`](src/crypto/key_backup.py)

- `create_backup(keystore_path, backup_path)` copies an **already encrypted** keystore into a versioned JSON backup envelope.
- `verify_backup(backup_path)` checks structure, key identity, and the SHA-256 checksum.
- `restore_backup(backup_path, target_path)` restores the same encrypted keystore; its password and `key_id` remain unchanged.
- Backup and restore operations do **not** decrypt the private key. The checksum is for accidental corruption detection, **not cryptographic authenticity**: anyone able to rewrite the backup can also recompute the checksum. AES-GCM authentication is verified when the restored private key is unlocked.
- Backup and restoration refuse to overwrite existing files unless explicitly requested; temporary writes and restrictive permissions are attempted where supported.

A backup should be stored separately from its primary keystore, with access controls and a strong password. Test restoration periodically. Backups remain sensitive because they permit offline password guessing.

### 6.3 Key Lifecycle and Policy-Aware Access

**Module:** [`src/crypto/key_lifecycle.py`](src/crypto/key_lifecycle.py)

The lifecycle registry tracks each public key and its `key_id`, user, algorithm, status, creation date, expiration date, and keystore filename. **It does not store plaintext private keys.** Supported key statuses are `active`, `retired`, and `revoked`; expiration is computed from `expires_at`.

| Key status | New encryption / signing | Decryption / verification of old material |
|---|---|---|
| **Active, not expired** | Allowed for the matching purpose | Allowed |
| **Retired** | Denied | Allowed |
| **Expired** | Denied | Allowed |
| **Revoked** | Denied | Denied; owner decryption is possible only through explicit `recovery=True` |

The lifecycle API supports:

- **Generation:** `generate_key` creates a new keypair, stores its private key in an encrypted keystore, and records its public identity (default validity: 365 days).
- **Rotation:** `rotate_key` retires the previous active key and creates a replacement. Existing documents can still be opened with the old retired key.
- **Revocation:** `revoke_key` marks a key as compromised or invalid; `handle_compromise` can create a replacement and returns manual follow-up actions, including re-encrypting affected documents and notifying other users.
- **Access policies:** `check_key_usable` enforces valid algorithm/purpose combinations and status restrictions; `build_trusted_signers` excludes revoked Ed25519 signers.

#### Registry integrity

The registry file is authenticated using **HMAC-SHA256**, with an HMAC key derived from a **separate `registry_password`** using Scrypt. `load_registry` rejects a modified registry or incorrect password before its data can be trusted. Keep the registry password separate from ordinary keystore files and never commit it.

**Important integration rule:** Use `encrypt_with_registry` and `decrypt_with_registry` as the policy-aware entry points. Calling the lower-level functions in `hybrid_vault.py` directly **does not automatically enforce registry status policies**. Reload the authenticated registry before security-sensitive operations to avoid relying on outdated revocation state.

**Recovery policy:** `recovery=True` deliberately permits the owner to decrypt an old document with a revoked decryption key in order to migrate its contents to a replacement. It is **not** permission to use the revoked key for new encryption; it requires access to the valid private key and its password.

### 6.4 D1 Threat Model Alignment and Security Boundaries

| Threat / scenario | Implemented protection | Remaining limitation |
|---|---|---|
| **Attacker steals the keystore or encrypted backup** | Private key is encrypted with a password-derived AES-256-GCM key; a stolen file alone does not unlock the key. | Offline password guessing remains possible; weak passwords may be broken. |
| **Attacker modifies a keystore** | AES-GCM tag authenticates encrypted key and bound metadata; invalid modifications fail on unlock. | Compromise of the password or endpoint still threatens the key. |
| **Attacker modifies the lifecycle registry** | HMAC verification detects unauthorized edits, such as changing a key from `revoked` to `active`. | A valid older registry can be replayed (rollback), and possession of `registry_password` permits authenticated changes. |
| **Attacker compromises the endpoint** | Data at rest remains encrypted when keys are locked. | Malware that observes passwords, memory, or decrypted keys during legitimate use is outside this protection. |
| **A key is compromised** | Registry revocation stops policy-aware new use and can trigger rotation and recovery procedures. | Revocation cannot erase a stolen private key or prevent offline decryption of already copied containers; affected data may need re-encryption. |

Security assumptions: the endpoint, OS random number generator, required libraries, and out-of-band trusted public-key distribution must be trustworthy during operations. This prototype does not provide a hardware-backed keystore, centralized identity administration, guaranteed memory erasure, or robust anti-rollback/replay protection.

### 6.5 D6 Required Scenarios and Integration Demo

**Acceptance tests:** [`tests/test_d6_integration.py`](tests/test_d6_integration.py)  
**Live demonstration (historical D6 milestone):** `tests/demo_d6.py` was used for earlier validation but is not included in the current repository snapshot.

The automated D6 acceptance scenarios cover:

1. **Correct password:** encrypted private key can be recovered by the authorized user.
2. **Incorrect password:** key access is denied.
3. **Modified keystore:** authentication or schema validation fails.
4. **Backup and restore:** the original key identity and ability to decrypt are preserved.
5. **Stolen keystore alone:** the serialized encrypted file does not reveal the plaintext key or password, and an incorrect password is rejected. This demonstrates the implemented controls, not a proof against brute-force attacks on weak passwords.

The integration tests and demo additionally exercise **D3 multi-recipient hybrid encryption, D5 signatures, D6 restored-key decryption, tamper rejection before password entry, revoked-key denial, explicit recovery mode, and HMAC-protected registry integrity**.

**Historical D6 test results (Windows, integrated `Iterartion1`, November 15, 2026):**

```text
python -m pytest -v
182 passed in 10.69s

python tests/demo_d6.py
RESULT: 5/5 mandatory D6 scenarios PASS
RESULT: Real D3 + D5 + D6 integration PASS
```

These results document the earlier D6 milestone. **Final desktop integration (Windows, December 4, 2026):** `python -m pytest -q` → **320 passed, 1 skipped, 0 failed**. The one skipped case requires Windows permissions for symlink creation. Manual testing also confirmed a real Alice-to-Bob PDF roundtrip with matching SHA-256 hashes, rejection of tampered containers, wrong-password handling, cancellation, and vault lock/unlock behavior. The full hybrid demo reports `NOT VERIFIED` instead of `PASS` when its `eciespy`/`coincurve` dependencies are missing.

For implementation details, see [`Documentacion/D6_Backup_Lifecycle.md`](Documentacion/D6_Backup_Lifecycle.md), alongside the [D5 design notes](Documentacion/READMED5.md) and the earlier documents under `Documentacion/`.

---

## 7. Setup & Execution Instructions

### Prerequisites

- **Python 3.10 or newer**, including `pip`. The final Windows integration test was run with **Python 3.11**.
- **Git** to clone the source repository (or download and extract the repository ZIP).
- **Windows + PowerShell** for the verified walkthrough below. The PySide6 interface also has Python source code usable on other platforms, but their OS-specific setup was not covered by the final Windows validation.
- Internet access during installation to download Python packages. No external database, cloud account, or server is needed to run the local demonstration.

The desktop dependencies are declared in [`requirements-desktop.txt`](requirements-desktop.txt): it installs the core [`requirements.txt`](requirements.txt) packages and **PySide6** for the user interface. Other development and testing dependencies are installed automatically by the same requirements file; no separate manual package installation is needed.

### Installation — Windows (PowerShell)

**1. Download the final project from `main`.** If you already have the repository, open PowerShell in its root directory and skip the clone step.

```powershell
git clone https://github.com/Donapolo/Cripto-Team-1-Group-2.git
cd Cripto-Team-1-Group-2
git switch main
```

> If you downloaded the project as a ZIP instead of cloning it, open PowerShell in the extracted repository root. Git commands are not required for a ZIP download.

**2. Verify Python is available.**

```powershell
python --version
```

**3. Install and check the desktop and cryptographic dependencies.**

```powershell
python -m pip install -r requirements-desktop.txt
python -m pip check
```

A successful dependency check prints `No broken requirements found.` No PowerShell script activation or execution-policy change is required for these commands.

### Run Secure Document Vault (Desktop Application)

Once the dependencies are installed, **run the application from the repository root**:

```powershell
python -m desktop
```

This opens the **PySide6 desktop application directly from Python**. It does not use or require a packaged `SecureDocumentVault.exe` file. Run the command from the **repository root**, not from `desktop/` or `src/`. The same Python installation must be used for installing dependencies and running the app.

### Running the Desktop Application — Guided Example

1. **Choose the local vault location.** On first run, the application guides you through setup. Use **Settings** to select a vault folder if you do not want the default location (`~/.secure-document-vault`). This is where local registry and encrypted key files will live.
2. **Create or unlock the vault.** Open **Security & Recovery**. For a new vault, choose **Create profile** and set the **registry password** when prompted. For an existing vault, use **Unlock vault** and enter the registry password.
3. **Create test profiles.** Create **alice** and **bob**. Each new profile automatically receives two key pairs: **Ed25519** for signatures and **X25519** for opening shared documents. Each profile also has a password protecting its encrypted private-key files; this is distinct from the registry password.
4. **Protect a document.** From **Home**, select **Protect a File**. Browse to a test file, select **alice** as the owner, choose **bob** under **Share with**, select a new JSON output destination, and click **Protect File**. The application encrypts the file, wraps its DEK for the allowed identities, and signs the resulting container.
5. **Recover the document.** Select **Open a Protected File**, browse to the JSON container, choose **bob**, and select a new output filename. Click **Verify and Open File**. The application checks the signature and authorization before releasing the decrypted output; enter the appropriate key password when asked.
6. **Lock the vault when finished.** Return to **Security & Recovery** and use **Lock** to clear the active authenticated session and guided profile choices.

**Important:** Output files are not silently overwritten. Choose a fresh filename for the protected JSON file and for the recovered document. Use non-sensitive sample files and test-only passwords during class demonstrations.

**Optional integrity check (Windows PowerShell):** compare the original and recovered file hashes after a successful roundtrip, substituting the real paths:

```powershell
Get-FileHash -Algorithm SHA256 -Path "C:\path\to\original.pdf"
Get-FileHash -Algorithm SHA256 -Path "C:\path\to\recovered.pdf"
```

Matching SHA-256 digests demonstrate byte-for-byte recovery for the tested files; they do not constitute a security proof of the system.

### Troubleshooting — Desktop Setup

| Symptom | What to check |
|---|---|
| `No module named PySide6` or missing `cryptography` | Run `python -m pip install -r requirements-desktop.txt` and `python -m desktop` from the repository root so both commands use the same Python installation. |
| PowerShell blocks `Activate.ps1` | No activation script is required for the commands shown here. Use the `python -m ...` commands above. |
| No profiles are available in Protect/Open | Confirm the vault folder in **Settings**, unlock it in **Security & Recovery**, and create the profiles first. |
| Wrong-password or authentication error | Distinguish the registry password from a profile's private-key password; confirm the correct key is selected. |
| File already exists at the chosen destination | Use **Save As...** and select a different filename; the application refuses silent overwrites. |

### Command-Line Interface

The CLI remains available with `python -m src.cli --help`. For example, the current default `init-user` mode generates **both X25519 and Ed25519** through `VaultService`:

```powershell
python -m src.cli init-user --user alice
python -m src.cli init-user --user bob
python -m src.cli list-keys
```

Passwords are requested interactively rather than supplied as arguments. **Known CLI limitation:** the `--algorithm` options for `init-user` and `rotate-key` still advertise historical secp256k1 choices and omit X25519, while the current service disallows generating new secp256k1 profiles. Use the default `init-user` mode or the desktop interface for new profiles until CLI argument choices are synchronized.

### Running the Tests

From the repository root, run the entire test suite with the same Python installation used for desktop execution:

```powershell
python -m pytest -q
```

To run focused historical and desktop tests, the following commands are also available:

```bash
# Run every test from D2 through D6
python -m pytest -v

# Run D6 acceptance and integration tests
python -m pytest -v tests/test_d6_integration.py

# Run private-key protection and access tests
python -m pytest -v tests/test_secure_keystore.py tests/test_d6_access.py

# Run backup and lifecycle tests
python -m pytest -v tests/test_key_backup.py tests/test_key_lifecycle.py
```

### Reproducible Security Demonstrations

The earlier D4/D6 milestone scripts (`tests/demo_d4.py` and `tests/demo_d6.py`) are described in the historical sections but **are not present in the current checkout**. For repeatable security demonstrations, run the existing integration and regression tests instead:

```bash
python -m pytest -v tests/test_d6_integration.py
python -m pytest -v tests/test_pr41_regressions.py tests/test_guided_v2_desktop.py
```

These tests exercise private-key access, authenticated sharing, v1 compatibility, v2 document roundtrips, and rejection cases. For an interactive demonstration, run `python -m desktop` and use two test profiles in the guided Protect/Open flow.

---

## 8. Project Structure

The desktop application is a **user-interface layer** over the service and cryptographic modules; secrets are not stored in the shared `DesktopContext`. Relevant source paths in the integrated repository:

```text
Cripto-Team-1-Group-2/
├── README.md
├── requirements.txt
├── requirements-desktop.txt
├── pytest.ini
├── desktop/
│   ├── __main__.py                 # Entry point: python -m desktop
│   ├── app.py                      # QApplication and main window initialization
│   ├── context.py                  # Shared, non-secret desktop state and vault folder
│   ├── guided_operations.py        # Guided Protect/Open validation
│   ├── ui/
│   │   ├── main_window.py          # Navigation and page integration
│   │   └── views/
│   │       ├── onboarding_view.py  # First-run guidance
│   │       ├── home_view.py        # Three guided actions
│   │       ├── protect_view.py     # Protect a File wizard
│   │       ├── open_view.py        # Open a Protected File wizard
│   │       ├── keys_view.py        # Security & Recovery
│   │       └── settings_view.py    # Local vault folder configuration
│   └── workers/
│       └── crypto_worker.py        # Background cryptographic operations
├── src/
│   ├── cli.py                      # Optional command-line interface
│   ├── services/                  # KeyService, VaultService and SignatureService
│   └── crypto/
│       ├── aad_builder.py          # Canonical metadata and v1 AAD
│       ├── vault_encryption.py     # D2 symmetric AES-GCM encryption
│       ├── x25519_envelope.py      # Current v2 recipient DEK wrapping
│       ├── key_manager.py          # Legacy ECIES and keystore integration
│       ├── hybrid_vault.py         # Signed hybrid v1/v2 containers
│       ├── signature_manager.py    # Ed25519 signature support
│       ├── secure_keystore.py      # Encrypted private-key storage
│       ├── key_backup.py           # Backup and recovery
│       └── key_lifecycle.py        # Registry, rotation and revocation
├── tests/
│   ├── test_d6_integration.py
│   ├── test_guided_v2_desktop.py
│   ├── test_desktop_ux_flow.py
│   ├── test_guided_completion_feedback.py
│   └── ...                         # Cryptographic and regression tests
└── Documentacion/
    ├── arquitecture.png           # Original architecture diagram (unchanged)
    ├── README.md
    ├── READMED5.md
    ├── D6_Backup_Lifecycle.md
    └── ...                         # Deliverable documentation
```

## 9. Team Contributions

| Team member | D6 contribution |
|---|---|
| **Jonathan Uriel González Fernández** (`jonathanGF`) | Scrypt/AES-GCM private-key keystore and validation tests. |
| **Jesús Eduardo Paz Rosas** (`JeedPR`) | Integration of keystore access with the ECIES key manager and signed hybrid vault; access-control tests. |
| **Yukioayax Canek Gabriel Hernández** (`YukiGab`) | Encrypted backup/restore, key lifecycle and registry integrity, and related tests. |
| **Armando Vázquez Apolonio** (`Donapolo`) | D6 acceptance/integration tests and live desktop demonstration. |

**Post-D6 desktop / 25519 integration:** Jonathan contributed the v2 X25519 service and legacy recovery checks; Yuki updated the two-pair profile policy and key-management UI; Jesús strengthened Ed25519 verification and D6 policy tests; Armando integrated guided Protect/Open UX and its regression tests.

**Documentation is a shared responsibility of the entire team.** Each member contributes to the design and security discussion for their implementation.

**Desktop integration and verification (Armando):** Implemented the guided Home/Protect/Open interface, input and recipient validation, integration with the backend `VaultService` via the desktop crypto worker, completion and overwrite feedback, and desktop regression coverage. The original cryptographic algorithms, key services, and security-policy contributions of other team members remain documented above.

---

## 10. Final Security Documentation

### 10.1 Application scope and trust boundary

Secure Document Vault is a **local-first educational desktop application**. The PySide6 interface orchestrates profile creation and the guided Protect/Open actions through backend services; the services apply the current signing, encryption, key-access and registry policies. The application writes encrypted JSON containers and encrypted keystores to local storage. A container may be copied to a recipient or stored in an untrusted location **after** protection.

**Within the assumed trusted boundary:** The user's computer while an operation is performed, the local Python process, the operating system random-number generator, the cryptographic libraries, trusted user-to-public-key associations and passwords supplied by authorized users. **Outside this boundary:** The disk location or transmission channel carrying a protected container, and anyone able to read or modify its serialized bytes. An actively compromised host can observe passwords or plaintext and is not defeated by file-at-rest encryption.

The guided UI reduces common misuse (missing inputs, duplicate/self recipient selection, invalid container selection and accidental output overwrites), but it is **not** a substitute for signature verification, AEAD checks, registry policy or safe output handling performed by the backend. The documented classroom execution method is the source application (`python -m desktop`).

**Evidence:** `desktop/app.py`, `desktop/context.py`, `desktop/ui/views/protect_view.py`, `desktop/ui/views/open_view.py`, `desktop/workers/crypto_worker.py`, `src/services/vault_service.py`.

### 10.2 Threat model summary (D1)

| Asset | Plausible adversary/action | Security objective and implemented boundary |
|---|---|---|
| Document contents | Attacker copies or intercepts an encrypted JSON container | Confidentiality by AES-256-GCM; only a recipient with the corresponding private key can recover the DEK |
| File and security metadata | Attacker edits ciphertext, nonce, algorithms, signer ID or recipients | v2 Ed25519 signature covers the defined container body, and AES-GCM authenticates the specified AAD |
| Sender authenticity | Attacker substitutes a signed file or impersonates a sender | Verify Ed25519 using a public key identified through the authenticated local registry before unlocking or decrypting |
| Private keys | Attacker copies a keystore or encrypted backup | Private-key material is encrypted with Scrypt-derived AES-256-GCM keys; copying the file alone does not reveal plaintext |
| Key state and recipient policy | Attacker changes a key from revoked to active | Registry HMAC-SHA256 detects unauthorized changes when registry integrity is checked |
| Saved/recovered output | Attacker supplies an unsafe destination or an existing file | Application service creates output with exclusive creation (`xb`) rather than overwriting an existing file |

**Assumptions:** The OS random generator works as intended; signing and recipient public keys are genuinely bound to the expected user; users keep passwords secret; the local endpoint is not actively monitored by malware during unlocking; required crypto libraries behave as specified. The storage medium and transferred containers need not be trusted.

**Outside the implemented guarantee:** A compromised OS/session, weak passwords, destructive deletion of storage, long-term key secrecy after exfiltration, independent public-key certification, global replay prevention and strong anti-rollback protection.

### 10.3 Cryptographic design decisions (D2, D3 and D5)

| Control | Design | Why it is used |
|---|---|---|
| Symmetric encryption | AES-256-GCM, fresh 32-byte DEK per document; random 12-byte content nonce | Encrypt large documents efficiently with authenticated encryption |
| Access for multiple recipients | Ephemeral X25519 key agreement, HKDF-SHA256 and AES-GCM wrapping of the DEK | Encrypt document contents only once while restricting DEK recovery by recipient |
| Signatures | Ed25519, signing the canonical v2 container body | Bind sender identity to ciphertext, metadata and recipient configuration |
| Sender identity | `signer_id = SHA-256(raw Ed25519 public key)` | Deterministic signer fingerprint, resolved against trusted registry entries |
| Recipient identity | `key_id = SHA-256(raw X25519 public key)` | Match a recipient's selected private key to a recipient entry |
| Key-at-rest protection | Scrypt-derived key + AES-256-GCM and authenticated metadata | Discourage offline password guessing and detect keystore tampering |
| Registry integrity | Password-derived HMAC-SHA256 over canonical registry data | Detect unauthorized edits to key status and trusted public-key records |
| Legacy recovery | Read/verify v1 containers using ECIES/secp256k1 and Ed25519 | Preserve access to older protected documents without generating new legacy profiles |

**Protect (v2):** select the sender's active Ed25519 key and authorized X25519 recipients → retrieve password-protected signing key → create DEK and recipient envelopes → encrypt content with AEAD → attach metadata and signed container body → write a new output file.

**Open (v2):** parse container → check signer against local registry and verify Ed25519 signature → enforce lifecycle policies and find recipient entry → request that recipient's private-key password → recover DEK via X25519/HKDF/AES-GCM → authenticate and decrypt content → write only to a previously unused output path.

**Why authenticate before decrypting?** The app rejects modified or untrusted containers without using an authorized recipient's private key to decrypt them. AES-GCM then authenticates the encrypted content and associated data independently. The metadata and recipient IDs are visible in the JSON; authentication is not the same as metadata confidentiality.

**Important v1/v2 difference:** The legacy D5 signature code hashes the canonical v1 payload with SHA-256 and signs that digest with Ed25519. The **current v2** code signs the domain-separated canonical payload **directly** with Ed25519, without an extra explicit SHA-256 pre-hash. These conventions must not be mixed when reproducing signatures.

**Evidence:** `src/crypto/hybrid_vault.py`, `src/crypto/x25519_envelope.py`, `src/crypto/signature_manager.py`, `src/services/vault_service.py`.

### 10.4 Canonicalization strategy

Canonicalization is the procedure for making the same structured security information correspond to the **same byte sequence** before it is authenticated or signed. Without it, innocuous JSON differences (whitespace, object key order) could produce inconsistent integrity checks; conversely, undefined fields might be interpreted differently by separate components.

#### 10.4.1 Current v2 document container

In `src/crypto/hybrid_vault.py`, `_canonical_json_bytes` uses:

```python
json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
```

Object keys are sorted lexicographically; insignificant spaces are omitted; Python's default `ensure_ascii=True` escapes non-ASCII characters. Recipient entries are **sorted by recipient user ID when a container is created**, but the recipient array's sequence is *preserved* in the AAD and signature. Verification should never reorder a received array: changing recipient order changes the authenticated bytes.

**v2 AAD** is `b"vault-v2-aad\x00" + canonical_json(...)`, where the JSON contains exactly the configured `version`, `kem`, `cipher`, `metadata` and `recipients`. This binds recipient envelopes and descriptive metadata to AES-GCM decryption.

**v2 signing payload** is `b"vault-v2-signature\x00" + canonical_json(...)` and covers `version`, `kem`, `cipher`, `metadata`, `recipients`, `nonce`, `ciphertext`, `tag` and `signer_id`. The signature does **not** sign its own `signature` field. The different domain prefixes prevent cross-protocol confusion between AES-GCM AAD and digital-signature payloads.

The container is stored as JSON with binary data represented by hexadecimal strings. The application computes the signature over the **canonical selected fields**, not over the literal indentation or textual byte sequence of the entire saved JSON file.

#### 10.4.2 Historical v1 convention

`src/crypto/aad_builder.py` uses `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)` with `vault-d3-aad/v1\x00` for AAD and `vault-d5-signature/v1\x00` for signing. Its validator requires lowercase canonical hexadecimal for several v1 fields and exact structural keys. This is not identical to the v2 schema or domain prefixes.

#### 10.4.3 Keystore and lifecycle registry

- **Keystore:** `secure_keystore.py` canonicalizes the metadata, Scrypt parameters and salt using sorted, compact JSON, then prefixes the AAD with `vault-d6-keystore/v1\x00`. These fields are authenticated with AES-GCM when the private key is unlocked.
- **Registry:** `key_lifecycle.py` canonicalizes the unsealed registry data and authenticates it with an HMAC-SHA256 key derived from the registry password. The MAC is separate from the serialized object and is validated on load.
- **Backup:** `key_backup.py` computes a SHA-256 checksum over canonical keystore JSON to detect accidental changes, but that checksum is **not a keyed authenticator**; it does not replace AES-GCM validation when a key is unlocked.

**Canonicalization caveat:** Current v2 `validate_v2_container` checks required field presence and algorithm values, but does **not** reject every unexpected top-level field or enforce all nested canonical-hex/type constraints. Those extra fields are not included in the defined signing payload. Code consuming new fields must not treat them as authenticated without extending the signed schema. See finding **F-02**.

### 10.5 Key management strategy (D6)

1. **Generation:** `VaultService.init_user` creates a new X25519 and Ed25519 key pair per profile. New secp256k1 generation is disabled at the service level; legacy keys remain readable for v1 recovery.
2. **Storage:** Each 32-byte private key is password-encrypted inside a structured keystore. The default Scrypt settings in `secure_keystore.py` are `N=65536` (2^16), `r=8`, `p=1`, derived key length 32 bytes, with a 16-byte random salt. AES-256-GCM uses a fresh 12-byte nonce. Parameters and identity metadata are protected as AAD.
3. **Access:** A profile password is requested when a private key is needed. A separate `registry_password` authenticates the registry; unlocking the registry does not itself disclose the plaintext private keys.
4. **Key lifecycle:** Registry records identify key type, owner, status and dates. The policy supports active, retired, expired and revoked key states; rotation replaces active keys while retaining historical access when permitted. Revocation blocks policy-aware use, with narrowly scoped recovery controls where implemented.
5. **Backup and restore:** Backups contain encrypted keystore objects, not plaintext keys. Restoring must preserve key identity and be authenticated when the key is unlocked. Full-vault backup/restore also protects registry continuity; restore is not a substitute for a strong password.
6. **Compromise response:** Revoke an exposed key, generate a replacement, redistribute trusted public-key information, and re-encrypt previously exposed documents where necessary. Revocation cannot invalidate an offline copy of a key that an attacker already possesses.

**Boundaries:** The registry uses HMAC but a valid older authenticated registry may still be rolled back without an external trusted anchor. A stolen keystore with a weak password can be subjected to offline guessing. Python cannot guarantee immediate zeroization of all secrets in process memory.

**Evidence:** `src/crypto/secure_keystore.py`, `src/crypto/key_lifecycle.py`, `src/crypto/key_backup.py`, `src/services/key_service.py`, `src/services/vault_service.py`, `Documentacion/D6_Backup_Lifecycle.md`.

### 10.6 Security audit findings — internal review

The following observations are based on a **source-code review of the supplied snapshot plus test and manual-demo evidence**. They should not be described as third-party audit results. “Confirmed” here refers to a code path or a recorded test, not a formal security proof.

| ID | Observation | Assessment | Evidence / recommended action |
|---|---|---|---|
| F-01 | v2 verifies the Ed25519 signature and registry trust/policy before private-key unlock; AES-GCM authenticates the recovered document | **Implemented control** | `src/services/vault_service.py::open_file`, `src/crypto/hybrid_vault.py::verify_v2_container`; keep regression tests for tampered ciphertext, metadata and signers |
| F-02 | v2 top-level validator requires known fields but does not reject all extras or fully validate every nested encoding before cryptographic verification | **Hardening opportunity** | `src/crypto/hybrid_vault.py::validate_v2_container`; add strict schema and canonical encoding checks, with negative tests for extra fields and malformed nested values |
| F-03 | v2 uses top-level `version=2` and X25519, but its `metadata` is built by a helper with inherited v1 version and ECIES wrap labels | **Format consistency issue** | `src/crypto/hybrid_vault.py::encrypt_hybrid` + `src/crypto/aad_builder.py::build_metadata`; adopt explicit v2 metadata in a coordinated format migration with backwards-compatible readers |
| F-04 | Some CLI `--algorithm` help choices still present legacy secp256k1 options inconsistent with the v2 service restriction | **Usability/documentation issue** | `src/cli.py` vs. `src/services/vault_service.py::init_user`; align the CLI parser and add tests for supported options |
| F-05 | Registry HMAC protects integrity but not rollback to a previous *valid* registry copy | **Residual threat** | `src/crypto/key_lifecycle.py`; consider trusted monotonic storage or an authenticated external state anchor |
| F-06 | Password-protected keystores resist direct file disclosure but remain susceptible to offline attacks on weak passwords | **Residual threat** | `src/crypto/secure_keystore.py`; require strong passphrases, restrict backups, and consider user-facing password-strength guidance |
| F-07 | Local endpoint compromise and already exfiltrated private keys are outside the protection provided by local file encryption and logical revocation | **Residual threat** | D1 boundary and key lifecycle design; document operational compromise response and limits |
| F-08 | Verified output paths are created exclusively without silently replacing existing files | **Implemented control** | `src/services/vault_service.py::_write_new_file` and `tests/test_guided_completion_feedback.py` |

**Scope and status:** These are documented findings and recommendations, **not assertions that every hardening item has been fixed**. This snapshot has not been independently penetration-tested or certified. Findings F-02 through F-07 should be tracked as technical limitations, follow-up improvements or accepted risks rather than silently marked “passed.”

### 10.7 Verification evidence — desktop and integration

The final Windows verification performed from the repository root reported:

```text
python -m pip install -r requirements-desktop.txt
# Dependencies installed successfully

python -m pip check
No broken requirements found.

python -m pytest -q
320 passed, 1 skipped in 142.47s (0:02:22)
```

This is a **recorded test result**, not a claim that the suite was rerun during documentation editing. The skipped test concerns a Windows symlink permission condition; it is not counted as a passing test. The desktop entry point was also exercised with `python -m desktop`.

| Evidence / test | What it demonstrates | Source |
|---|---|---|
| Guided Protect → Verify and Open (v2) | The integrated UI can produce and recover a signed v2 container with authorized profiles. | `tests/test_guided_v2_desktop.py` |
| Modified protected container | Signature tampering is rejected before a private-key password is requested or an output file is created. | `tests/test_guided_v2_desktop.py` |
| Password cancellation and vault lock | Cancelling the credential prompt does not create output; locking removes the guided authenticated choices. | `tests/test_guided_v2_desktop.py` |
| Guided workflow input validation | Missing files, invalid JSON, unavailable profiles and unsafe vault-path selection are rejected by the UI. | `tests/test_desktop_ux_flow.py` |
| Completed-operation feedback | A successful output does not display its own contradictory overwrite warning, while existing output paths still remain protected. | `tests/test_guided_completion_feedback.py` |
| Manual PDF demonstration | Alice protected a PDF for Bob; Bob recovered it and the original/recovered SHA-256 digests matched. Tampered signatures and wrong passwords were also rejected. | Recorded Windows team demonstration |

**Interpretation:** A passing automated suite plus an identical recovered-file hash supports the demonstrated correctness and regression behavior. It is **not** equivalent to an independent penetration test, a cryptographic proof, or a guarantee of endpoint security. See the internal findings in Section 10.6 and residual limitations in Section 10.8.

### 10.8 Known limitations and future audit work

Before a real-world production release, prioritize strict v2 parsing/extension rules, coordinated version metadata, CLI argument alignment, stronger password and key-provenance policies, rollback resistance, dependency review, and independent testing of hostile inputs and OS-specific behavior. Avoid claiming that no security issues remain simply because the existing test suite passes.
## 11. Use of AI (Rule 13)

Following rule 13 of the course, the team declares that all members used AI assistants during the project (such as ChatGPT, Claude, Gemini and DeepSeek), in a similar way:

- **As a guide** to understand cryptographic concepts and to write and understand code.
- **To review** code and documentation, find errors, and get a second opinion.
- **To study** for the presentations and to prepare the English used in them.

The design decisions were made by the team. All code was tested with the project test suite before each pull request, and pull requests were reviewed by other team members before being merged.