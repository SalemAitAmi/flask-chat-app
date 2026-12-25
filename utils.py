import logging
import os
from datetime import datetime, timezone

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def setup_logging():
    logging.basicConfig(level=logging.DEBUG, filename='app.log', filemode='w',
                        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
    logging.info("Logging configured.")


def get_utc_timestamp() -> int:
    """Current UTC timestamp in seconds since epoch."""
    return int(datetime.now(timezone.utc).timestamp())


def load_or_create_secret_key(path: str) -> str:
    """Persisted Flask SECRET_KEY so sessions survive restarts (see ARCHITECTURE.md §6.3)."""
    if os.path.exists(path):
        with open(path, 'rb') as f:
            key = f.read().strip()
            if key:
                return key.decode()
    key = Fernet.generate_key()
    with open(path, 'wb') as f:
        f.write(key)
    return key.decode()


def verify_ed25519(public_key_hex: str, message: bytes, signature_hex: str) -> bool:
    """
    Verify an Ed25519 signature. The server only ever verifies with *public*
    keys it already stores; it never holds signing keys (ARCHITECTURE.md §2).
    """
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex)).verify(
            bytes.fromhex(signature_hex), message)
        return True
    except Exception:
        return False