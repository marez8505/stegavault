"""Tests for WAV audio steganography."""

import os
import struct
import tempfile
import wave
import numpy as np
import pytest

from stegavault.audio_steg import AudioSteganography


def _make_wav(
    n_samples: int = 44100,
    n_channels: int = 2,
    sampwidth: int = 2,
    framerate: int = 44100,
    path: str | None = None,
) -> str:
    """Create a synthetic WAV file and return its path."""
    if path is None:
        fd, path = tempfile.mkstemp(suffix=".wav")
        os.close(fd)

    dtype = {1: np.uint8, 2: np.int16, 4: np.int32}[sampwidth]
    max_val = (2 ** (sampwidth * 8 - 1)) - 1 if sampwidth > 1 else 255

    # Sine-wave-like content so the WAV looks like real audio
    t = np.linspace(0, 1, n_samples * n_channels, endpoint=False)
    samples = (np.sin(2 * np.pi * 440 * t) * max_val * 0.5).astype(dtype)

    with wave.open(path, "wb") as wf:
        wf.setnchannels(n_channels)
        wf.setsampwidth(sampwidth)
        wf.setframerate(framerate)
        wf.writeframes(samples.tobytes())

    return path


class TestAudioCapacity:
    def test_capacity_positive(self):
        with tempfile.NamedTemporaryFile(suffix=".wav", delete=False) as f:
            carrier = _make_wav(path=f.name)
        try:
            cap = AudioSteganography.get_capacity(carrier, lsb_bits=1)
            assert cap > 0
        finally:
            os.unlink(carrier)

    def test_capacity_scales_with_lsb_bits(self):
        with tempfile.NamedTemporaryFile(suffix=".wav", delete=False) as f:
            carrier = _make_wav(path=f.name)
        try:
            cap1 = AudioSteganography.get_capacity(carrier, lsb_bits=1)
            cap2 = AudioSteganography.get_capacity(carrier, lsb_bits=2)
            assert cap2 > cap1
        finally:
            os.unlink(carrier)


class TestAudioEncodeDecode:
    def _roundtrip(self, message: bytes, lsb_bits: int = 1,
                   password=None, n_samples: int = 44100):
        with tempfile.TemporaryDirectory() as tmp:
            carrier = _make_wav(n_samples=n_samples,
                                path=os.path.join(tmp, "carrier.wav"))
            stego   = os.path.join(tmp, "stego.wav")
            AudioSteganography.encode(carrier, message, stego,
                                      lsb_bits=lsb_bits, password=password)
            assert os.path.isfile(stego)
            recovered = AudioSteganography.decode(stego, lsb_bits=lsb_bits,
                                                  password=password)
            assert recovered == message

    def test_plaintext_short(self):
        self._roundtrip(b"Audio steg test!")

    def test_plaintext_binary(self):
        self._roundtrip(bytes(range(256)))

    def test_plaintext_large(self):
        self._roundtrip(os.urandom(512))

    def test_encrypted_roundtrip(self):
        self._roundtrip(b"Encrypted audio payload", password="aud10_p4ss")

    def test_encrypted_wrong_password(self):
        with tempfile.TemporaryDirectory() as tmp:
            carrier = _make_wav(path=os.path.join(tmp, "carrier.wav"))
            stego   = os.path.join(tmp, "stego.wav")
            AudioSteganography.encode(carrier, b"secret", stego, password="correct")
            with pytest.raises(ValueError):
                AudioSteganography.decode(stego, password="wrong")

    def test_lsb_bits_2(self):
        self._roundtrip(b"Two bits audio", lsb_bits=2)

    def test_8bit_wav(self):
        with tempfile.TemporaryDirectory() as tmp:
            carrier = _make_wav(sampwidth=1, path=os.path.join(tmp, "8bit.wav"))
            stego   = os.path.join(tmp, "stego.wav")
            msg = b"8-bit PCM works"
            AudioSteganography.encode(carrier, msg, stego)
            assert AudioSteganography.decode(stego) == msg

    def test_payload_too_large_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            carrier = _make_wav(n_samples=100, path=os.path.join(tmp, "tiny.wav"))
            with pytest.raises(ValueError, match="exceeds"):
                AudioSteganography.encode(carrier, b"X" * 10000,
                                          os.path.join(tmp, "out.wav"))

    def test_wav_params_preserved(self):
        """Output WAV must have the same sample rate, channels, and bit depth."""
        with tempfile.TemporaryDirectory() as tmp:
            carrier = _make_wav(n_samples=22050, n_channels=1, framerate=22050,
                                path=os.path.join(tmp, "mono.wav"))
            stego   = os.path.join(tmp, "stego.wav")
            AudioSteganography.encode(carrier, b"params test", stego)

            with wave.open(carrier, "rb") as wc, wave.open(stego, "rb") as ws:
                assert wc.getparams() == ws.getparams()
