"""Tests for AES-256-GCM encryption layer."""

import pytest
from stegavault.crypto import encrypt_data, decrypt_data, MIN_CIPHER_LEN


class TestEncryptDecrypt:
    def test_roundtrip_short(self):
        data = b"hello world"
        ct = encrypt_data(data, "password123")
        assert decrypt_data(ct, "password123") == data

    def test_roundtrip_empty(self):
        data = b""
        ct = encrypt_data(data, "pw")
        assert decrypt_data(ct, "pw") == data

    def test_roundtrip_binary(self):
        data = bytes(range(256)) * 10
        ct = encrypt_data(data, "binary_pw")
        assert decrypt_data(ct, "binary_pw") == data

    def test_wrong_password_raises(self):
        ct = encrypt_data(b"secret", "correct_pw")
        with pytest.raises(ValueError, match="Decryption failed"):
            decrypt_data(ct, "wrong_pw")

    def test_tampered_ciphertext_raises(self):
        ct = bytearray(encrypt_data(b"secret", "pw"))
        ct[-1] ^= 0xFF   # flip a bit in the GCM tag
        with pytest.raises(ValueError):
            decrypt_data(bytes(ct), "pw")

    def test_ciphertext_is_different_each_call(self):
        data = b"same data"
        ct1 = encrypt_data(data, "pw")
        ct2 = encrypt_data(data, "pw")
        assert ct1 != ct2   # random salt + nonce each time

    def test_blob_too_short_raises(self):
        with pytest.raises(ValueError, match="too short"):
            decrypt_data(b"\x00" * (MIN_CIPHER_LEN - 1), "pw")

    def test_unicode_password(self):
        data = b"unicode test"
        ct = encrypt_data(data, "pässwörd\u00e9")
        assert decrypt_data(ct, "pässwörd\u00e9") == data
