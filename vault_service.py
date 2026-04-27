from __future__ import annotations

import argparse
import os
import signal
import shutil
import time

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from security_core import encrypt_file

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
INBOUND_DIR = os.path.join(PROJECT_ROOT, "Inbound")
ENCRYPTED_DIR = os.path.join(PROJECT_ROOT, "Encrypted_Vault")


def wait_for_file_ready(file_path: str, timeout: float = 30.0, interval: float = 0.5) -> None:
    deadline = time.time() + timeout
    last_size = -1
    stable_count = 0

    while time.time() < deadline:
        if not os.path.exists(file_path):
            time.sleep(interval)
            continue

        current_size = os.path.getsize(file_path)
        if current_size == last_size:
            stable_count += 1
            if stable_count >= 2:
                return
        else:
            stable_count = 0
            last_size = current_size

        time.sleep(interval)

    raise TimeoutError(f"Timed out waiting for file to finish writing: {file_path}")


class VaultInboundHandler(FileSystemEventHandler):
    def __init__(self, password: str) -> None:
        self.password = password

    def on_created(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return

        source_path = event.src_path
        self._process_file(source_path)

    def _process_file(self, source_path: str) -> None:
        try:
            wait_for_file_ready(source_path)
            encrypted_path = encrypt_file(source_path, self.password)
            os.makedirs(ENCRYPTED_DIR, exist_ok=True)
            destination = os.path.join(ENCRYPTED_DIR, os.path.basename(encrypted_path))
            shutil.move(str(encrypted_path), destination)
            os.unlink(source_path)
            print(f"Encrypted and moved: {os.path.basename(source_path)} -> {destination}")
        except Exception as exc:
            print(f"Failed to process {source_path}: {exc}")


def run_service(password: str) -> None:
    os.makedirs(INBOUND_DIR, exist_ok=True)
    os.makedirs(ENCRYPTED_DIR, exist_ok=True)

    handler = VaultInboundHandler(password)
    observer = Observer()
    observer.schedule(handler, INBOUND_DIR, recursive=False)
    observer.start()
    stop_requested = False

    def handle_shutdown(signum: int, frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True
        print(f"Received signal {signum}, stopping watcher...")

    signal.signal(signal.SIGTERM, handle_shutdown)

    print(f"Watching {INBOUND_DIR}")
    try:
        while not stop_requested:
            time.sleep(1)
    except KeyboardInterrupt:
        print("Stopping watcher...")
    finally:
        observer.stop()
        observer.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Monitor the inbound vault folder and encrypt new files.")
    parser.add_argument("password", nargs="?", help="Password used to derive the encryption key.")
    parser.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read the password from standard input instead of the command line.",
    )
    args = parser.parse_args()

    if args.password_stdin:
        import sys

        password = sys.stdin.readline().rstrip("\n")
    elif args.password is not None:
        password = args.password
    else:
        parser.error("Provide a password argument or use --password-stdin.")

    run_service(password)
