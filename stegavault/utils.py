"""
utils.py — Shared constants, header helpers, and bit-manipulation primitives.

Payload header (10 bytes, stored inside every carrier):
  [MAGIC   : 4 bytes  = b"STGV"]
  [VERSION : 1 byte   = 0x01  ]
  [FLAGS   : 1 byte          ]   bit-0 → 1 if encrypted
  [DATA_LEN: 4 bytes, uint32 big-endian]

All bit-manipulation functions are NumPy-vectorised for performance on
large files.  The bit ordering is MSB-first within every byte and within
every lsb_bits-wide sample chunk.
"""

import struct
import numpy as np

# ── Header constants ──────────────────────────────────────────────────────────
MAGIC        = b"STGV"
VERSION      = 0x01
HEADER_SIZE  = 10          # 4 + 1 + 1 + 4
FLAG_ENCRYPTED = 0x01
# ─────────────────────────────────────────────────────────────────────────────


def build_header(data_len: int, encrypted: bool) -> bytes:
    """Return a 10-byte header for a payload of *data_len* bytes."""
    flags = FLAG_ENCRYPTED if encrypted else 0x00
    return MAGIC + bytes([VERSION, flags]) + struct.pack(">I", data_len)


def parse_header(raw: bytes) -> tuple[int, bool]:
    """Parse a 10-byte header; return (data_length, is_encrypted).

    Raises :class:`ValueError` on bad magic or unsupported version.
    """
    if len(raw) < HEADER_SIZE:
        raise ValueError(f"Header too short: {len(raw)} bytes (expected {HEADER_SIZE}).")
    if raw[:4] != MAGIC:
        raise ValueError(
            f"Invalid magic bytes — expected STGV, got {raw[:4]!r}. "
            "Wrong file or no hidden data present."
        )
    version = raw[4]
    if version != VERSION:
        raise ValueError(f"Unsupported StegaVault version: 0x{version:02X}.")
    flags    = raw[5]
    data_len = struct.unpack(">I", raw[6:10])[0]
    return data_len, bool(flags & FLAG_ENCRYPTED)


# ── Bit manipulation helpers ──────────────────────────────────────────────────

def bytes_to_bits(data: bytes) -> np.ndarray:
    """Convert *data* to a flat NumPy array of bits (0/1), MSB-first per byte."""
    arr = np.frombuffer(data, dtype=np.uint8)
    # Unpack 8 bits per byte, MSB first
    return np.unpackbits(arr)


def bits_to_bytes(bits: np.ndarray) -> bytes:
    """Convert a flat MSB-first bit array back to bytes (pads to multiple of 8)."""
    pad = (-len(bits)) % 8
    if pad:
        bits = np.concatenate([bits, np.zeros(pad, dtype=np.uint8)])
    return np.packbits(bits).tobytes()


def embed_lsb(flat: np.ndarray, payload: bytes, lsb_bits: int) -> np.ndarray:
    """Return a copy of *flat* with *payload* hidden in its LSBs.

    *flat* must be a 1-D NumPy array of an unsigned integer dtype (uint8,
    uint16, etc.).  Bits are packed MSB-first, *lsb_bits* per sample.
    """
    payload_bits = bytes_to_bits(payload)        # shape: (len(payload)*8,)
    total_bits   = len(payload_bits)
    # Pad so we fill whole chunks of lsb_bits
    pad = (-total_bits) % lsb_bits
    if pad:
        payload_bits = np.concatenate([payload_bits, np.zeros(pad, dtype=np.uint8)])

    n_chunks = len(payload_bits) // lsb_bits
    if n_chunks > len(flat):
        raise ValueError(
            f"Payload too large: needs {n_chunks} samples but carrier has {len(flat)}."
        )

    # Build chunk values: each row of lsb_bits bits → integer (MSB-first)
    chunks   = payload_bits.reshape(n_chunks, lsb_bits)
    powers   = (2 ** np.arange(lsb_bits - 1, -1, -1, dtype=np.int64))
    chunk_vals = (chunks.astype(np.int64) * powers).sum(axis=1)  # shape: (n_chunks,)

    result = flat.copy().astype(np.int64)
    lsb_mask_clear = ~((1 << lsb_bits) - 1)
    result[:n_chunks] = (result[:n_chunks] & lsb_mask_clear) | chunk_vals
    return result.astype(flat.dtype)


def extract_lsb(flat: np.ndarray, n_bytes: int, lsb_bits: int,
                start: int = 0) -> tuple[bytes, int]:
    """Extract *n_bytes* from LSBs of *flat* starting at sample index *start*.

    Returns *(extracted_bytes, next_sample_index)*.
    """
    bits_needed = n_bytes * 8
    n_chunks    = (bits_needed + lsb_bits - 1) // lsb_bits  # ceil division
    end         = start + n_chunks

    if end > len(flat):
        raise ValueError(
            f"Extraction overrun: need samples [{start}:{end}] but carrier "
            f"has only {len(flat)} samples."
        )

    lsb_mask  = (1 << lsb_bits) - 1
    chunk_vals = flat[start:end].astype(np.int64) & lsb_mask  # shape: (n_chunks,)

    # Expand each chunk into lsb_bits individual bits (MSB-first)
    shifts = np.arange(lsb_bits - 1, -1, -1, dtype=np.int64)   # [lsb_bits-1, .., 0]
    bits   = ((chunk_vals[:, np.newaxis] >> shifts) & 1).flatten().astype(np.uint8)
    bits   = bits[:bits_needed]        # trim padding bits

    return bits_to_bytes(bits), end


def read_file(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def write_file(path: str, data: bytes) -> None:
    import os
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)


def format_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def samples_needed(n_bytes: int, lsb_bits: int) -> int:
    """Number of samples required to hide *n_bytes* using *lsb_bits* per sample."""
    return (n_bytes * 8 + lsb_bits - 1) // lsb_bits
