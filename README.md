# Local Encrypted Vault

## Description

Local Encrypted Vault is an automated security tool for protecting files on a local system. It uses AES-256 through Fernet encryption and derives encryption keys from a user-provided password with PBKDF2. The project is designed to monitor an inbound folder, encrypt new files automatically, and provide a command-line interface for managing encryption workflows and decrypting exported files when needed.

## Features

- Automatic folder monitoring for newly added files
- Zero-knowledge style encryption workflow based on a user-supplied password
- Command-line manager for starting the service, decrypting files, and stopping the service securely

## Project Structure

- `security_core.py` - Core encryption and decryption utilities using Fernet and PBKDF2
- `vault_service.py` - Background file watcher that monitors the `Inbound` directory
- `vault_manager.py` - CLI manager for starting the service, unlocking files, and secure exit
- `requirements.txt` - Python dependencies for the project

At runtime, the scripts create and use the following folders in the same directory as the scripts:

- `Inbound`
- `Encrypted_Vault`
- `Decrypted_Exports`

## Setup Instructions

1. Clone or download the project files into a single folder.
2. Open a terminal in that project folder.
3. Install the required dependencies:

```bash
pip install -r requirements.txt
```

4. Start the vault manager:

```bash
python3 vault_manager.py start-service
```

5. To decrypt a stored file later, run:

```bash
python3 vault_manager.py unlock-file
```

6. To stop the background service securely, run:

```bash
python3 vault_manager.py secure-exit
```

## Security Note

The encryption salt is stored locally in the project directory as `vault.salt` so the same password can derive the correct key for future encryption and decryption operations. The password itself is never saved to disk by the project. It is requested at runtime and used only in memory for the active operation or service session.
