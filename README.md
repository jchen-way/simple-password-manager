# Secure Password Vault

A lightweight, CLI-based password manager developed in Python. This tool provides a secure environment to store, generate, and manage credentials using industry-standard authenticated encryption.

---

### ## Features

- **Authenticated Encryption:** Utilizes **AES-256-GCM** to ensure both data confidentiality and tamper-proof integrity.
- **Hardened Key Derivation:** Implements **scrypt** ($N=16384, r=8, p=1$) to derive encryption keys, providing high resistance against brute-force and hardware-accelerated attacks.
- **Automated Generation:** Securely generates random 16-character alphanumeric passwords to replace weak or reused credentials.
- **Hashed Identity:** Uses **SHA-256** to hash vault usernames, obfuscating the association between the local file and the user.
- **Full CRUD Interface:** Support for adding, looking up, updating, and deleting entries categorized by domain.

---

### ## Technical Stack

- **Language:** Python 3
- **Cryptographic Library:** `pycryptodome`
- **Algorithms:** AES-GCM, scrypt, SHA-256
- **Data Format:** Base64-encoded JSON

---

### ## Installation

1. **Install Dependencies:**
   The project requires the `pycryptodome` library for all cryptographic operations.
   ```bash
   pip install pycryptodome
   Run the Application:
   ```

Bash
python password_vault.py

## Usage Guide

Authentication: Enter a vault username and password. If a matching hashed filename is found, the system attempts to decrypt it; otherwise, a new vault is initialized.

Managing Entries:

Add/Create: Manually input credentials or let the system generate a secure password for a specific domain.

Lookup: Retrieve a specific username and password by searching for the domain.

Update/Delete: Modify existing passwords or remove domain records entirely from the vault.

Persistence: Select Option 7 to encrypt the current state of the vault and save it to the local directory before exiting.

## Security Architecture

Master Key: Your password is never stored. It is passed through scrypt with a unique salt to generate the 16-byte AES key.

Verification: A "magic string" is embedded within the encrypted payload. Successful decryption and verification of this string confirm the validity of the master password.

Integrity: Every encryption includes a nonce and a tag. During decryption, the system verifies the tag to ensure the file has not been corrupted or maliciously altered.

[!CAUTION]
There is no "Password Reset" feature. If the master password is forgotten, the encrypted data cannot be recovered.
