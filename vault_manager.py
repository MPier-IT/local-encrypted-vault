from __future__ import annotations

import argparse
import getpass
import os
import signal
import subprocess
import sys
import time

from security_core import decrypt_file
from vault_service import ENCRYPTED_DIR, PROJECT_ROOT

INBOUND_DIR = os.path.join(PROJECT_ROOT, "Inbound")
DECRYPTED_DIR = os.path.join(PROJECT_ROOT, "Decrypted_Exports")
PID_FILE = os.path.join(PROJECT_ROOT, "vault_service.pid")
LOG_FILE = os.path.join(PROJECT_ROOT, "vault_service.log")
SERVICE_SCRIPT = os.path.join(PROJECT_ROOT, "vault_service.py")


def ensure_project_folders() -> None:
    for folder in (INBOUND_DIR, ENCRYPTED_DIR, DECRYPTED_DIR):
        os.makedirs(folder, exist_ok=True)


def _clear_secret(secret: str | None) -> None:
    if secret is None:
        return

    scrub = bytearray(secret.encode("utf-8"))
    for index in range(len(scrub)):
        scrub[index] = 0


def _read_service_pid() -> int | None:
    if not os.path.exists(PID_FILE):
        return None

    try:
        with open(PID_FILE, "r", encoding="utf-8") as pid_file:
            return int(pid_file.read().strip())
    except ValueError:
        return None


def _service_is_running(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def start_service() -> None:
    existing_pid = _read_service_pid()
    if existing_pid and _service_is_running(existing_pid):
        print(f"Vault service is already running with PID {existing_pid}.")
        return

    ensure_project_folders()

    password = getpass.getpass("Vault password: ")
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as log_handle:
            process = subprocess.Popen(
                [sys.executable, SERVICE_SCRIPT, "--password-stdin"],
                cwd=PROJECT_ROOT,
                stdin=subprocess.PIPE,
                stdout=log_handle,
                stderr=subprocess.STDOUT,
                text=True,
                start_new_session=True,
            )
            process.stdin.write(password + "\n")
            process.stdin.flush()
            process.stdin.close()
        with open(PID_FILE, "w", encoding="utf-8") as pid_file:
            pid_file.write(str(process.pid))
        print(f"Vault service started with PID {process.pid}.")
        print(f"Watching inbound folder via {SERVICE_SCRIPT}.")
    finally:
        _clear_secret(password)
        password = None


def unlock_file() -> None:
    ensure_project_folders()
    encrypted_files = sorted(
        os.path.join(ENCRYPTED_DIR, name)
        for name in os.listdir(ENCRYPTED_DIR)
        if os.path.isfile(os.path.join(ENCRYPTED_DIR, name))
    )
    if not encrypted_files:
        print(f"No files found in {ENCRYPTED_DIR}.")
        return

    print("Encrypted files:")
    for index, file_path in enumerate(encrypted_files, start=1):
        print(f"{index}. {os.path.basename(file_path)}")

    selection = input("Choose a file number to decrypt: ").strip()
    try:
        selected_index = int(selection) - 1
        selected_file = encrypted_files[selected_index]
    except (ValueError, IndexError):
        print("Invalid selection.")
        return

    password = getpass.getpass("Vault password: ")
    try:
        output_name = selected_file[:-4] if selected_file.endswith(".enc") else f"{selected_file}.dec"
        output_name = os.path.basename(output_name)
        destination = os.path.join(DECRYPTED_DIR, output_name)
        decrypt_file(selected_file, password, destination)
        print(f"Decrypted export created at {destination}.")
    except Exception as exc:
        print(f"Unable to decrypt {os.path.basename(selected_file)}: {exc}")
    finally:
        _clear_secret(password)
        password = None


def secure_exit() -> None:
    pid = _read_service_pid()
    if pid and _service_is_running(pid):
        os.kill(pid, signal.SIGTERM)
        for _ in range(50):
            if not _service_is_running(pid):
                break
            time.sleep(0.1)
        print(f"Stopped vault service with PID {pid}.")
    else:
        print("Vault service is not currently running.")

    if os.path.exists(PID_FILE):
        os.unlink(PID_FILE)

    password = None
    selection = None
    _clear_secret(password)
    _clear_secret(selection)
    print("Temporary manager state cleared.")


def main() -> None:
    ensure_project_folders()

    parser = argparse.ArgumentParser(description="CLI manager for the VaultProject service.")
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("start-service", help="Start the inbound watcher service.")
    subparsers.add_parser("unlock-file", help="Decrypt a file from the encrypted vault.")
    subparsers.add_parser("secure-exit", help="Stop the watcher service and clear temporary state.")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        print("\nCommands:")
        print("  start-service  Start watching the Inbound folder and encrypt new files.")
        print("  unlock-file    List files in Encrypted_Vault and decrypt one to Decrypted_Exports.")
        print("  secure-exit    Stop the watcher service and clear temporary manager state.")
        return

    if args.command == "start-service":
        start_service()
    elif args.command == "unlock-file":
        unlock_file()
    elif args.command == "secure-exit":
        secure_exit()


if __name__ == "__main__":
    main()
