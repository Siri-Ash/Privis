"""Client-Side Encryption Utilities (AES-256-GCM).

Allows the Local Collector to encrypt logs locally before sending them to the cloud.
Zero-Knowledge Privacy: Only the customer possessing the decryption key can read the logs.
The Central SaaS Platform stores only ciphertext.
"""

import base64
import os
import json
from typing import Dict, Any, Tuple
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generate_master_key() -> str:
    """Generates a 256-bit (32 bytes) random encryption key encoded as Base64."""
    key = AESGCM.generate_key(bit_length=256)
    return base64.b64encode(key).decode("utf-8")


def encrypt_log_bundle(logs: Any, b64_master_key: str, key_id: str = "customer-key-01") -> Dict[str, Any]:
    """Encrypts logs using AES-256-GCM.

    Returns:
        {
            "mode": "client_encrypted",
            "algorithm": "AES-256-GCM",
            "key_id": key_id,
            "nonce_iv": "<base64>",
            "ciphertext": "<base64>"
        }
    """
    key_bytes = base64.b64decode(b64_master_key.encode("utf-8"))
    aesgcm = AESGCM(key_bytes)

    # 12-byte cryptographic random nonce/IV for GCM
    nonce = os.urandom(12)

    # Convert logs data to json bytes
    if isinstance(logs, (dict, list)):
        plaintext = json.dumps(logs).encode("utf-8")
    else:
        plaintext = str(logs).encode("utf-8")

    # Encrypt (ciphertext includes GCM 16-byte auth tag at the end)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    return {
        "mode": "client_encrypted",
        "algorithm": "AES-256-GCM",
        "key_id": key_id,
        "nonce_iv": base64.b64encode(nonce).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
    }


def decrypt_log_bundle(encrypted_bundle: Dict[str, Any], b64_master_key: str) -> Any:
    """Decrypts an AES-256-GCM encrypted log bundle client-side."""
    key_bytes = base64.b64decode(b64_master_key.encode("utf-8"))
    aesgcm = AESGCM(key_bytes)

    nonce = base64.b64decode(encrypted_bundle["nonce_iv"])
    ciphertext = base64.b64decode(encrypted_bundle["ciphertext"])

    decrypted_bytes = aesgcm.decrypt(nonce, ciphertext, None)
    try:
        return json.loads(decrypted_bytes.decode("utf-8"))
    except Exception:
        return decrypted_bytes.decode("utf-8")
