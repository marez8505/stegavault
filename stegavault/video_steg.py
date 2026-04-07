"""
video_steg.py — Frame-based LSB steganography for video files.

Supported input:   Any format readable by FFmpeg (MP4, AVI, MKV, MOV, …)
Output codec:      FFV1 in MKV  (lossless — the ONLY way LSBs survive
                   re-compression).  FFmpeg must be installed on the system.

Algorithm:
  1.  FFmpeg decodes every frame to a sequence of lossless PNG images.
  2.  Frames are flattened into one giant sample stream (RGB uint8).
  3.  The StegaVault header + payload are embedded LSB-first across that
      stream, touching as few frames as necessary.
  4.  Modified frames are re-encoded by FFmpeg with the FFV1 lossless codec.
  5.  The original audio stream (if any) is copied without re-encoding.

Capacity (bytes) = floor(W × H × 3 × total_frames × lsb_bits / 8) − HEADER_SIZE

Note:  The output container is always MKV with FFV1 video.  Decoding works
       on any file whose *video* was encoded by this tool (the audio is
       ignored during extraction).
"""

import glob
import logging
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import numpy as np
from PIL import Image

from .utils import (
    HEADER_SIZE, build_header, parse_header,
    embed_lsb, extract_lsb, format_bytes, samples_needed,
)

logger = logging.getLogger(__name__)


# ── FFmpeg helpers ────────────────────────────────────────────────────────────

def _ffmpeg(*args, desc: str = "") -> None:
    """Run an FFmpeg command; raise RuntimeError on failure."""
    cmd = ["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", *args]
    logger.debug("ffmpeg: %s", " ".join(cmd))
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(
            f"FFmpeg failed ({desc}):\n{result.stderr.strip()}"
        )


def _check_ffmpeg() -> None:
    if shutil.which("ffmpeg") is None:
        raise RuntimeError(
            "FFmpeg is not installed or not in PATH.  "
            "Install it with: sudo apt install ffmpeg  (or brew install ffmpeg)"
        )


def _get_fps(video_path: str) -> str:
    """Return the frame-rate string of *video_path* (e.g. '30000/1001')."""
    result = subprocess.run(
        ["ffprobe", "-v", "error", "-select_streams", "v:0",
         "-show_entries", "stream=r_frame_rate",
         "-of", "default=noprint_wrappers=1:nokey=1", video_path],
        capture_output=True, text=True,
    )
    fps = result.stdout.strip()
    return fps if fps else "25"


def _has_audio(video_path: str) -> bool:
    result = subprocess.run(
        ["ffprobe", "-v", "error", "-select_streams", "a",
         "-show_entries", "stream=codec_type",
         "-of", "default=noprint_wrappers=1:nokey=1", video_path],
        capture_output=True, text=True,
    )
    return bool(result.stdout.strip())


# ── Frame I/O ────────────────────────────────────────────────────────────────

def _extract_frames(video_path: str, frames_dir: str) -> list[str]:
    """Dump all video frames as PNG into *frames_dir*; return sorted paths."""
    _ffmpeg("-i", video_path,
            os.path.join(frames_dir, "%08d.png"),
            desc="extract frames")
    paths = sorted(glob.glob(os.path.join(frames_dir, "*.png")))
    if not paths:
        raise RuntimeError(f"No frames extracted from '{video_path}'.")
    return paths


def _assemble_video(frames_dir: str, source_video: str,
                    output_path: str, fps: str) -> None:
    """Re-encode modified PNG frames into a lossless FFV1/MKV file."""
    frame_pattern = os.path.join(frames_dir, "%08d.png")
    if _has_audio(source_video):
        _ffmpeg(
            "-framerate", fps, "-i", frame_pattern,
            "-i", source_video,
            "-map", "0:v", "-map", "1:a",
            "-c:v", "ffv1", "-level", "3",
            "-c:a", "copy",
            output_path,
            desc="assemble video with audio",
        )
    else:
        _ffmpeg(
            "-framerate", fps, "-i", frame_pattern,
            "-c:v", "ffv1", "-level", "3",
            output_path,
            desc="assemble video",
        )


# ── Public class ──────────────────────────────────────────────────────────────

class VideoSteganography:
    """Hide and recover arbitrary byte payloads inside video files."""

    @staticmethod
    def get_capacity(carrier_path: str, lsb_bits: int = 1) -> int:
        """Return the maximum payload size (bytes) for *carrier_path*.

        Note: this does a full frame-count probe via ffprobe and opens the
        first frame to determine resolution.
        """
        _check_ffmpeg()
        result = subprocess.run(
            ["ffprobe", "-v", "error", "-select_streams", "v:0",
             "-count_packets", "-show_entries", "stream=nb_read_packets,width,height",
             "-of", "csv=p=0", carrier_path],
            capture_output=True, text=True,
        )
        parts = result.stdout.strip().split(",")
        if len(parts) < 3:
            raise RuntimeError(f"Cannot probe video metadata from '{carrier_path}'.")
        width, height, n_frames = int(parts[0]), int(parts[1]), int(parts[2])
        return (width * height * 3 * n_frames * lsb_bits) // 8 - HEADER_SIZE

    @staticmethod
    def encode(
        carrier_path: str,
        message: bytes,
        output_path: str,
        lsb_bits: int = 1,
        password: str | None = None,
    ) -> None:
        """Hide *message* in *carrier_path* and write a lossless MKV to *output_path*.

        Parameters
        ----------
        carrier_path : source video (any format FFmpeg can read)
        message      : raw bytes to hide
        output_path  : destination file — should end in .mkv for clarity
        lsb_bits     : 1–2 bits per channel per pixel (1 = most invisible)
        password     : if given, payload is AES-256-GCM encrypted first
        """
        from .crypto import encrypt_data

        _check_ffmpeg()
        fps = _get_fps(carrier_path)

        encrypted    = password is not None
        payload_data = encrypt_data(message, password) if encrypted else message
        header       = build_header(len(payload_data), encrypted)
        payload      = header + payload_data

        with tempfile.TemporaryDirectory(prefix="stegavault_") as tmp:
            logger.debug("Working directory: %s", tmp)

            frame_paths = _extract_frames(carrier_path, tmp)
            n_frames    = len(frame_paths)

            # Probe dimensions from first frame
            first = Image.open(frame_paths[0]).convert("RGB")
            W, H  = first.width, first.height
            first.close()

            capacity = (W * H * 3 * n_frames * lsb_bits) // 8 - HEADER_SIZE
            logger.debug(
                "Video %s  |  %dx%d  |  %d frames  |  capacity %s",
                carrier_path, W, H, n_frames, format_bytes(capacity),
            )

            if len(payload_data) > capacity:
                raise ValueError(
                    f"Payload ({format_bytes(len(payload_data))}) exceeds video "
                    f"capacity ({format_bytes(capacity)}).  "
                    "Use a longer/higher-resolution video or reduce lsb_bits."
                )

            # Convert payload to a flat bit-level view so we can stream
            # across frames without any frame knowing the total size.
            payload_bits = np.unpackbits(np.frombuffer(payload, dtype=np.uint8))
            total_bits   = len(payload_bits)
            bits_done    = 0

            for fp in frame_paths:
                if bits_done >= total_bits:
                    break   # remaining frames are untouched

                img  = Image.open(fp).convert("RGB")
                arr  = np.array(img, dtype=np.uint8)
                flat = arr.flatten()

                # How many bits can this frame carry?
                frame_bits = len(flat) * lsb_bits
                chunk_bits = min(frame_bits, total_bits - bits_done)

                # Pad chunk to a multiple of lsb_bits
                pad        = (-chunk_bits) % lsb_bits
                chunk      = payload_bits[bits_done : bits_done + chunk_bits]
                if pad:
                    chunk = np.concatenate([chunk, np.zeros(pad, dtype=np.uint8)])

                n_chunks   = len(chunk) // lsb_bits
                chunks_arr = chunk.reshape(n_chunks, lsb_bits)
                powers     = 2 ** np.arange(lsb_bits - 1, -1, -1, dtype=np.int64)
                chunk_vals = (chunks_arr.astype(np.int64) * powers).sum(axis=1)

                lsb_mask_clear = ~((1 << lsb_bits) - 1)
                flat_i64 = flat[:n_chunks].astype(np.int64)
                flat_i64 = (flat_i64 & lsb_mask_clear) | chunk_vals
                flat[:n_chunks] = flat_i64.astype(np.uint8)

                result_img = Image.fromarray(flat.reshape(arr.shape), "RGB")
                result_img.save(fp)   # overwrite frame in-place
                bits_done += chunk_bits

            _assemble_video(tmp, carrier_path, output_path, fps)

        logger.info(
            "Encoded %s into '%s'  (lsb_bits=%d, encrypted=%s, frames=%d)",
            format_bytes(len(message)), output_path, lsb_bits, encrypted, n_frames,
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
        stego_path : stego video produced by :meth:`encode` (FFV1/MKV)
        lsb_bits   : must match the value used during encoding
        password   : required if the payload was encrypted
        """
        from .crypto import decrypt_data

        _check_ffmpeg()

        with tempfile.TemporaryDirectory(prefix="stegavault_") as tmp:
            frame_paths = _extract_frames(stego_path, tmp)

            def frame_sample_stream():
                """Yield flat uint8 sample arrays frame by frame."""
                for fp in frame_paths:
                    img = Image.open(fp).convert("RGB")
                    yield np.array(img, dtype=np.uint8).flatten()

            lsb_mask  = (1 << lsb_bits) - 1
            shifts    = np.arange(lsb_bits - 1, -1, -1, dtype=np.int64)

            def pull_bytes(n_bytes: int, bit_buffer: list) -> bytes:
                """Pull n_bytes from *bit_buffer*, refilling from frames as needed."""
                bits_needed = n_bytes * 8
                gen         = frame_sample_stream()
                frame_flat  = None

                while len(bit_buffer) < bits_needed:
                    if frame_flat is None or frame_idx[0] >= len(frame_flat):
                        try:
                            frame_flat        = next(gen)
                            frame_idx[0]      = 0
                        except StopIteration:
                            raise ValueError("Ran out of frames before extracting payload.")

                    chunk_vals = (frame_flat[frame_idx[0]:].astype(np.int64) & lsb_mask)
                    bits_chunk = ((chunk_vals[:, np.newaxis] >> shifts) & 1).flatten()
                    bit_buffer.extend(bits_chunk.tolist())
                    frame_idx[0] += len(chunk_vals)

                taken = bit_buffer[:bits_needed]
                del bit_buffer[:bits_needed]
                arr = np.array(taken, dtype=np.uint8).reshape(-1, 8)
                pw  = 2 ** np.arange(7, -1, -1, dtype=np.int64)
                return bytes((arr.astype(np.int64) * pw).sum(axis=1).astype(np.uint8))

            # ---- streaming decode ----
            frame_idx  = [0]
            bit_buffer: list = []

            # We need to iterate through ALL frames in one pass, so build a
            # single concatenated flat array (feasible for typical stego files).
            all_samples = np.concatenate([
                np.array(Image.open(fp).convert("RGB"), dtype=np.uint8).flatten()
                for fp in frame_paths
            ])

        # Now extract from the concatenated array
        header_bytes, next_idx = extract_lsb(all_samples, HEADER_SIZE, lsb_bits, start=0)
        data_len, is_encrypted = parse_header(header_bytes)

        needed = samples_needed(HEADER_SIZE + data_len, lsb_bits)
        if needed > len(all_samples):
            raise ValueError(
                f"Encoded data_len={data_len} would need {needed} samples "
                f"but only {len(all_samples)} available.  lsb_bits mismatch?"
            )

        raw_data, _ = extract_lsb(all_samples, data_len, lsb_bits, start=next_idx)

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
