"""
image_steg.py — LSB steganography for still images.

Supported carriers:
  Lossless (recommended): PNG, BMP, TIFF, WEBP (lossless)
  Lossy (limited):        JPEG  — works but JPEG re-compression will
                                   destroy hidden data; tool warns the user.

Algorithm:
  The RGB channels of every pixel are flattened into a 1-D sample array.
  The 10-byte StegaVault header followed by the (optionally encrypted)
  payload is embedded by replacing the *lsb_bits* least-significant bits
  of consecutive samples.  Bit order is MSB-first within every byte and
  within every lsb_bits-wide chunk.

Capacity (bytes) = floor(W × H × 3 × lsb_bits / 8) − HEADER_SIZE
"""

import logging
import numpy as np
from PIL import Image

from .utils import (
    HEADER_SIZE, build_header, parse_header,
    embed_lsb, extract_lsb, format_bytes, samples_needed,
)

logger = logging.getLogger(__name__)

_LOSSLESS_EXTS = {".png", ".bmp", ".tiff", ".tif", ".webp"}
_LOSSY_EXTS    = {".jpg", ".jpeg"}


class ImageSteganography:
    """Hide and recover arbitrary byte payloads inside images."""

    # ── public API ────────────────────────────────────────────────────────────

    @staticmethod
    def get_capacity(carrier_path: str, lsb_bits: int = 1) -> int:
        """Return the maximum payload size (bytes) for *carrier_path*."""
        img = Image.open(carrier_path).convert("RGB")
        return (img.width * img.height * 3 * lsb_bits) // 8 - HEADER_SIZE

    @staticmethod
    def encode(
        carrier_path: str,
        message: bytes,
        output_path: str,
        lsb_bits: int = 1,
        password: str | None = None,
    ) -> None:
        """Embed *message* into *carrier_path* and write the result to *output_path*.

        Parameters
        ----------
        carrier_path : source image (any format Pillow can open)
        message      : raw bytes to hide
        output_path  : destination image — use a lossless format (PNG/BMP/TIFF)
        lsb_bits     : 1–4 bits per channel to use (1 = most invisible)
        password     : if given, payload is AES-256-GCM encrypted before embedding
        """
        from .crypto import encrypt_data

        # Warn about lossy output
        _check_output_format(output_path)

        img = Image.open(carrier_path).convert("RGB")
        arr = np.array(img, dtype=np.uint8)

        capacity = ImageSteganography.get_capacity(carrier_path, lsb_bits)
        logger.debug(
            "Carrier %s  |  %dx%d  |  capacity %s",
            carrier_path, img.width, img.height, format_bytes(capacity),
        )

        # Encrypt if password provided
        encrypted = password is not None
        payload_data = encrypt_data(message, password) if encrypted else message

        if len(payload_data) > capacity:
            raise ValueError(
                f"Payload ({format_bytes(len(payload_data))}) exceeds carrier "
                f"capacity ({format_bytes(capacity)}).  "
                "Try a larger image, fewer lsb_bits, or a smaller message."
            )

        header  = build_header(len(payload_data), encrypted)
        payload = header + payload_data

        flat    = arr.flatten()
        flat    = embed_lsb(flat, payload, lsb_bits)

        result_img = Image.fromarray(flat.reshape(arr.shape), "RGB")
        ext = output_path.rsplit(".", 1)[-1].lower()
        if ext in ("jpg", "jpeg"):
            result_img.save(output_path, quality=100, subsampling=0)
        else:
            result_img.save(output_path)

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
        stego_path : stego image produced by :meth:`encode`
        lsb_bits   : must match the value used during encoding
        password   : required if the payload was encrypted
        """
        from .crypto import decrypt_data

        img = Image.open(stego_path).convert("RGB")
        arr = np.array(img, dtype=np.uint8)
        flat = arr.flatten()

        # Extract header
        header_bytes, next_idx = extract_lsb(flat, HEADER_SIZE, lsb_bits, start=0)
        data_len, is_encrypted = parse_header(header_bytes)

        # Sanity check
        max_samples = len(flat)
        needed = samples_needed(HEADER_SIZE + data_len, lsb_bits)
        if needed > max_samples:
            raise ValueError(
                f"Encoded length ({data_len} B) would require {needed} samples "
                f"but carrier only has {max_samples}. Possible lsb_bits mismatch."
            )

        # Extract payload data
        raw_data, _ = extract_lsb(flat, data_len, lsb_bits, start=next_idx)

        # Decrypt if flagged
        if is_encrypted:
            if password is None:
                raise ValueError(
                    "This payload is encrypted — supply --password to decrypt."
                )
            raw_data = decrypt_data(raw_data, password)
        elif password is not None:
            logger.warning("Password supplied but payload is NOT encrypted; ignoring password.")

        logger.info(
            "Decoded %s from '%s'  (lsb_bits=%d, encrypted=%s)",
            format_bytes(len(raw_data)), stego_path, lsb_bits, is_encrypted,
        )
        return raw_data


# ── helpers ───────────────────────────────────────────────────────────────────

def _check_output_format(path: str) -> None:
    ext = "." + path.rsplit(".", 1)[-1].lower()
    if ext in _LOSSY_EXTS:
        logger.warning(
            "Output '%s' uses JPEG (lossy) compression — hidden data may "
            "survive at quality=100 but is NOT guaranteed to survive "
            "re-opening and re-saving.  Use PNG for reliable steganography.",
            path,
        )
