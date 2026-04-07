"""
audio_steg.py — LSB steganography for WAV audio files.

Supported carriers:  WAV (8-bit unsigned, 16-bit signed, 32-bit signed)
                     Any number of channels.

Algorithm:
  Audio samples are interpreted as unsigned integers for bit-manipulation
  (uint8, uint16, or uint32 depending on bit depth).  The hidden payload
  is embedded in the *lsb_bits* LSBs of consecutive samples, exactly like
  image steganography but across PCM audio samples rather than pixels.

Capacity (bytes) = floor(total_samples × lsb_bits / 8) − HEADER_SIZE

Note:  MP3, AAC, OGG and other lossy codecs will destroy LSB content.
       Always encode into WAV and keep the stego file as WAV.
"""

import logging
import struct
import wave
import numpy as np

from .utils import (
    HEADER_SIZE, build_header, parse_header,
    embed_lsb, extract_lsb, format_bytes, samples_needed,
)

logger = logging.getLogger(__name__)


# ── dtype helpers ─────────────────────────────────────────────────────────────

def _wav_dtype(sampwidth: int) -> np.dtype:
    """Map WAV sample width (bytes) to an *unsigned* NumPy dtype."""
    return {1: np.uint8, 2: np.uint16, 4: np.uint32}.get(sampwidth)


def _read_wav(path: str):
    """Return (params, samples_as_unsigned_ndarray)."""
    with wave.open(path, "rb") as wf:
        params    = wf.getparams()
        raw_bytes = wf.readframes(params.nframes)

    dtype = _wav_dtype(params.sampwidth)
    if dtype is None:
        raise ValueError(
            f"Unsupported WAV sample width {params.sampwidth} bytes. "
            "Only 8-bit, 16-bit, and 32-bit WAV files are supported."
        )
    # reinterpret as unsigned (bit patterns preserved, sign doesn't matter for LSB)
    return params, np.frombuffer(raw_bytes, dtype=dtype).copy()


def _write_wav(path: str, params, samples: np.ndarray) -> None:
    with wave.open(path, "wb") as wf:
        wf.setparams(params)
        wf.writeframes(samples.tobytes())


class AudioSteganography:
    """Hide and recover arbitrary byte payloads inside WAV audio files."""

    # ── public API ────────────────────────────────────────────────────────────

    @staticmethod
    def get_capacity(carrier_path: str, lsb_bits: int = 1) -> int:
        """Return the maximum payload size (bytes) for *carrier_path*."""
        params, samples = _read_wav(carrier_path)
        return (len(samples) * lsb_bits) // 8 - HEADER_SIZE

    @staticmethod
    def encode(
        carrier_path: str,
        message: bytes,
        output_path: str,
        lsb_bits: int = 1,
        password: str | None = None,
    ) -> None:
        """Hide *message* in *carrier_path* and write to *output_path* (WAV).

        Parameters
        ----------
        carrier_path : source WAV file
        message      : raw bytes to hide
        output_path  : destination WAV file (must remain WAV!)
        lsb_bits     : 1–2 bits per sample (1 = least audible distortion)
        password     : if given, payload is AES-256-GCM encrypted first
        """
        from .crypto import encrypt_data

        params, samples = _read_wav(carrier_path)

        capacity = (len(samples) * lsb_bits) // 8 - HEADER_SIZE
        logger.debug(
            "Carrier %s  |  %d samples  |  %d-bit  |  capacity %s",
            carrier_path, len(samples),
            params.sampwidth * 8, format_bytes(capacity),
        )

        encrypted = password is not None
        payload_data = encrypt_data(message, password) if encrypted else message

        if len(payload_data) > capacity:
            raise ValueError(
                f"Payload ({format_bytes(len(payload_data))}) exceeds carrier "
                f"capacity ({format_bytes(capacity)}).  "
                "Use a longer audio file or fewer lsb_bits."
            )

        header  = build_header(len(payload_data), encrypted)
        payload = header + payload_data

        samples = embed_lsb(samples, payload, lsb_bits)
        _write_wav(output_path, params, samples)

        logger.info(
            "Encoded %s into '%s'  (lsb_bits=%d, encrypted=%s)",
            format_bytes(len(message)), output_path, lsb_bits, encrypted,
        )

    @staticmethod
    def decode(
        stego_path: str,
        lsb_bits: int = 1,
        password: str | None = None,
    ) -> bytes:
        """Extract and return the hidden payload from *stego_path*.

        Parameters
        ----------
        stego_path : stego WAV produced by :meth:`encode`
        lsb_bits   : must match the value used during encoding
        password   : required if the payload was encrypted
        """
        from .crypto import decrypt_data

        params, samples = _read_wav(stego_path)

        header_bytes, next_idx = extract_lsb(samples, HEADER_SIZE, lsb_bits, start=0)
        data_len, is_encrypted = parse_header(header_bytes)

        needed = samples_needed(HEADER_SIZE + data_len, lsb_bits)
        if needed > len(samples):
            raise ValueError(
                f"Encoded length ({data_len} B) requires {needed} samples "
                f"but carrier only has {len(samples)}.  lsb_bits mismatch?"
            )

        raw_data, _ = extract_lsb(samples, data_len, lsb_bits, start=next_idx)

        if is_encrypted:
            if password is None:
                raise ValueError(
                    "This payload is encrypted — supply --password to decrypt."
                )
            raw_data = decrypt_data(raw_data, password)
        elif password is not None:
            logger.warning("Password supplied but payload is NOT encrypted; ignoring.")

        logger.info(
            "Decoded %s from '%s'  (lsb_bits=%d, encrypted=%s)",
            format_bytes(len(raw_data)), stego_path, lsb_bits, is_encrypted,
        )
        return raw_data
