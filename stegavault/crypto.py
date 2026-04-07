"""
crypto.py — AES-256-GCM encryption layer for StegaVault.

Key derivation: PBKDF2-HMAC-SHA256 (600,000 iterations, OWASP 2023).
Cipher:         AES-256-GCM (authenticated encryption, detects tampering).

Wire format of ciphertext blob:
  [SALT  : 16 bytes]
  [NONCE :  12 bytes]
  [CIPHERTEXT + GCM_TAG : len(plaintext) + 16 bytes]
"""

import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag

# ──────────────────────────────────────────────
SALT_SIZE   = 16   # 128-bit random salt
NONCE_SIZE  = 12   # 96-bit nonce (GCM recommendation)
ITERATIONS  = 600_000  # PBKDF2 rounds
MIN_CIPHER_LEN = SALT_SIZE + NONCE_SIZE + 16   # 16 = GCM auth tag
# ──────────────────────────────────────────────


def _derive_key(password: str, salt: bytes) -> bytes:
    """Return a 256-bit key derived from *password* and *salt*."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_data(data: bytes, password: str) -> bytes:
    """Encrypt *data* with AES-256-GCM using a password-derived key.

    Returns the full ciphertext blob (salt + nonce + ciphertext+tag).
    """
    salt  = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key   = _derive_key(password, salt)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, data, associated_data=None)
    return salt + nonce + ciphertext


def decrypt_data(data: bytes, password: str) -> bytes:
    """Decrypt a ciphertext blob produced by :func:`encrypt_data`.

    Raises :class:`ValueError` on wrong password or corrupted data.
    """
    if len(data) < MIN_CIPHER_LEN:
        raise ValueError(
            f"Blob too short ({len(data)} B) — not valid AES-256-GCM ciphertext."
        )
    salt       = data[:SALT_SIZE]
    nonce      = data[SALT_SIZE : SALT_SIZE + NONCE_SIZE]
    ciphertext = data[SALT_SIZE + NONCE_SIZE :]
    key        = _derive_key(password, salt)
    aesgcm     = AESGCM(key)
    try:
        return aesgcm.decrypt(nonce, ciphertext, associated_data=None)
    except InvalidTag:
        raise ValueError(
            "Decryption failed — wrong password or data has been tampered with."
        )
