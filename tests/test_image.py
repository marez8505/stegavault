"""Tests for image steganography (PNG only for reliability)."""

import os
import tempfile
import numpy as np
import pytest
from PIL import Image

from stegavault.image_steg import ImageSteganography


def _make_png(width: int = 200, height: int = 200, path: str | None = None) -> str:
    """Create a solid-colour PNG and return its path."""
    arr = np.random.randint(0, 256, (height, width, 3), dtype=np.uint8)
    img = Image.fromarray(arr, "RGB")
    if path is None:
        fd, path = tempfile.mkstemp(suffix=".png")
        os.close(fd)
    img.save(path)
    return path


class TestImageCapacity:
    def test_capacity_positive(self):
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as f:
            carrier = _make_png(100, 100, f.name)
        try:
            cap = ImageSteganography.get_capacity(carrier, lsb_bits=1)
            assert cap > 0
        finally:
            os.unlink(carrier)

    def test_capacity_scales_with_lsb_bits(self):
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as f:
            carrier = _make_png(100, 100, f.name)
        try:
            cap1 = ImageSteganography.get_capacity(carrier, lsb_bits=1)
            cap2 = ImageSteganography.get_capacity(carrier, lsb_bits=2)
            assert cap2 > cap1
        finally:
            os.unlink(carrier)


class TestImageEncodeDecode:
    def _roundtrip(self, message: bytes, lsb_bits: int = 1, password=None):
        with tempfile.TemporaryDirectory() as tmp:
            carrier = _make_png(300, 300, os.path.join(tmp, "carrier.png"))
            stego   = os.path.join(tmp, "stego.png")
            ImageSteganography.encode(carrier, message, stego,
                                      lsb_bits=lsb_bits, password=password)
            assert os.path.isfile(stego)
            recovered = ImageSteganography.decode(stego, lsb_bits=lsb_bits,
                                                  password=password)
            assert recovered == message

    def test_plaintext_short(self):
        self._roundtrip(b"Hello, forensics!")

    def test_plaintext_binary(self):
        self._roundtrip(bytes(range(256)))

    def test_plaintext_large(self):
        self._roundtrip(os.urandom(1024))

    def test_encrypted_roundtrip(self):
        self._roundtrip(b"AES encrypted payload", password="s3cr3t")

    def test_encrypted_wrong_password(self):
        with tempfile.TemporaryDirectory() as tmp:
            carrier = _make_png(300, 300, os.path.join(tmp, "carrier.png"))
            stego   = os.path.join(tmp, "stego.png")
            ImageSteganography.encode(carrier, b"secret", stego, password="correct")
            with pytest.raises(ValueError):
                ImageSteganography.decode(stego, password="wrong")

    def test_lsb_bits_2(self):
        self._roundtrip(b"Two LSB bits", lsb_bits=2)

    def test_lsb_bits_4(self):
        self._roundtrip(b"Four LSB bits!", lsb_bits=4)

    def test_payload_too_large_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            carrier = _make_png(10, 10, os.path.join(tmp, "tiny.png"))
            # 10x10 PNG can hold ~3 bytes at lsb_bits=1 (minus header = negative)
            with pytest.raises(ValueError, match="exceeds"):
                ImageSteganography.encode(carrier, b"X" * 1000,
                                          os.path.join(tmp, "out.png"))

    def test_decode_no_magic_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Decoding a plain (un-modified) image should raise on bad magic
            carrier = _make_png(100, 100, os.path.join(tmp, "plain.png"))
            with pytest.raises(ValueError, match="magic"):
                ImageSteganography.decode(carrier)

    def test_carrier_unchanged_pixel_count(self):
        """Stego image must have the same dimensions as the carrier."""
        with tempfile.TemporaryDirectory() as tmp:
            carrier = _make_png(150, 100, os.path.join(tmp, "carrier.png"))
            stego   = os.path.join(tmp, "stego.png")
            ImageSteganography.encode(carrier, b"size check", stego)
            with Image.open(carrier) as c_img, Image.open(stego) as s_img:
                assert c_img.size == s_img.size
