#!/usr/bin/env python3
"""
StegaVault — Full-Featured Steganography CLI
=============================================

Hides arbitrary data inside images, audio, and video using LSB substitution
with optional AES-256-GCM encryption.

Quick reference
---------------
  # Image
  python main.py image encode -c photo.png   -m secret.txt -o stego.png   -p mypass
  python main.py image decode -c stego.png   -o out.txt                   -p mypass

  # Audio
  python main.py audio encode -c music.wav   -m secret.txt -o stego.wav   -p mypass
  python main.py audio decode -c stego.wav   -o out.txt                   -p mypass

  # Video
  python main.py video encode -c clip.mp4    -m secret.txt -o stego.mkv   -p mypass
  python main.py video decode -c stego.mkv   -o out.txt                   -p mypass

  # Capacity check
  python main.py capacity -c photo.png --lsb-bits 2
"""

import argparse
import getpass
import logging
import os
import sys

from stegavault.utils import format_bytes, HEADER_SIZE
from stegavault.image_steg import ImageSteganography
from stegavault.audio_steg import AudioSteganography
from stegavault.video_steg import VideoSteganography

# ─────────────────────────────────────────────────────────────────────────────
BANNER = r"""
 ____  _                 __     __            _ _
/ ___|| |_ ___  __ _  /\ \ \  / /__ _ _   _| | |_
\___ \| __/ _ \/ _` |/ /\ \ \/ / _` | | | | | __|
 ___) | ||  __/ (_| / /__\ \  / (_| | |_| | | |_
|____/ \__\___|\__, \____/ \/ \__,_|\__,_|_|\__|
               |___/
        Full-Featured Steganography Toolkit v1.0.0
"""

# ─────────────────────────────────────────────────────────────────────────────


def _setup_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s  %(levelname)-7s  %(message)s",
        datefmt="%H:%M:%S",
    )


def _confirm_password(prompt: str = "Password: ") -> str:
    """Prompt for password twice (for encode) and verify they match."""
    pw1 = getpass.getpass(prompt)
    pw2 = getpass.getpass("Confirm password: ")
    if pw1 != pw2:
        sys.exit("[!] Passwords do not match.")
    if not pw1:
        sys.exit("[!] Password cannot be empty.")
    return pw1


def _get_password(args, encoding: bool) -> str | None:
    """Resolve password: from args, interactive prompt, or None."""
    if hasattr(args, "no_encrypt") and args.no_encrypt:
        return None
    if args.password == "-":          # interactive input requested
        if encoding:
            return _confirm_password()
        return getpass.getpass("Password: ")
    return args.password              # may be None (no encryption)


# ── encode/decode dispatch ────────────────────────────────────────────────────

def _handle_encode(cls, args) -> None:
    carrier = args.carrier
    output  = args.output
    lsb     = args.lsb_bits

    if not os.path.isfile(carrier):
        sys.exit(f"[!] Carrier file not found: {carrier}")
    if not os.path.isfile(args.message):
        sys.exit(f"[!] Message file not found: {args.message}")

    with open(args.message, "rb") as fh:
        message = fh.read()

    password = _get_password(args, encoding=True)

    print(f"[*] Carrier : {carrier}  ({format_bytes(os.path.getsize(carrier))})")
    print(f"[*] Message : {args.message}  ({format_bytes(len(message))})")
    print(f"[*] LSB bits: {lsb}")
    print(f"[*] Encrypt : {'yes (AES-256-GCM)' if password else 'no'}")

    try:
        cls.encode(carrier, message, output, lsb_bits=lsb, password=password)
        out_size = os.path.getsize(output)
        print(f"[+] Stego file written → {output}  ({format_bytes(out_size)})")
    except Exception as exc:
        sys.exit(f"[!] Encode failed: {exc}")


def _handle_decode(cls, args) -> None:
    stego  = args.carrier
    output = args.output
    lsb    = args.lsb_bits

    if not os.path.isfile(stego):
        sys.exit(f"[!] Stego file not found: {stego}")

    password = _get_password(args, encoding=False)

    print(f"[*] Stego   : {stego}  ({format_bytes(os.path.getsize(stego))})")
    print(f"[*] LSB bits: {lsb}")

    try:
        data = cls.decode(stego, lsb_bits=lsb, password=password)
    except Exception as exc:
        sys.exit(f"[!] Decode failed: {exc}")

    with open(output, "wb") as fh:
        fh.write(data)
    print(f"[+] Extracted {format_bytes(len(data))} → {output}")


# ── capacity ──────────────────────────────────────────────────────────────────

def _handle_capacity(args) -> None:
    path = args.carrier
    if not os.path.isfile(path):
        sys.exit(f"[!] File not found: {path}")

    ext = path.rsplit(".", 1)[-1].lower()
    lsb = args.lsb_bits

    try:
        if ext in ("png", "bmp", "jpg", "jpeg", "tiff", "tif", "webp"):
            cap = ImageSteganography.get_capacity(path, lsb)
            kind = "image"
        elif ext == "wav":
            cap = AudioSteganography.get_capacity(path, lsb)
            kind = "audio"
        elif ext in ("mp4", "avi", "mkv", "mov", "flv", "wmv", "webm"):
            cap = VideoSteganography.get_capacity(path, lsb)
            kind = "video"
        else:
            sys.exit(f"[!] Unrecognised file extension: .{ext}")
    except Exception as exc:
        sys.exit(f"[!] Capacity check failed: {exc}")

    # Overhead summary
    print(f"\n  File    : {path}")
    print(f"  Type    : {kind}")
    print(f"  LSB bits: {lsb}")
    print(f"  ┌─────────────────────────────────────────┐")
    print(f"  │  Usable capacity : {format_bytes(cap):>18}         │")
    print(f"  │  Header overhead : {format_bytes(HEADER_SIZE):>18}         │")
    print(f"  └─────────────────────────────────────────┘\n")


# ── argument parser ───────────────────────────────────────────────────────────

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="stegavault",
        description="StegaVault — Hide data in images, audio, and video.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Enable debug logging")

    subs = parser.add_subparsers(dest="media_type", metavar="<media>")

    # ── shared encode/decode arguments ────────────────────────────────────────
    def add_common(sub, is_encode: bool):
        sub.add_argument("-c", "--carrier", required=True,
                         metavar="FILE",
                         help="Carrier (encode) or stego (decode) file")
        sub.add_argument("-o", "--output", required=True,
                         metavar="FILE",
                         help="Output file path")
        sub.add_argument("-p", "--password", default=None,
                         metavar="PASS",
                         help="Encryption password (use '-' for interactive prompt)")
        sub.add_argument("--lsb-bits", type=int, default=1,
                         choices=[1, 2, 3, 4],
                         metavar="N",
                         help="Bits per channel to use (1–4, default 1)")
        if is_encode:
            sub.add_argument("-m", "--message", required=True,
                             metavar="FILE",
                             help="File to hide inside the carrier")
            sub.add_argument("--no-encrypt", action="store_true",
                             help="Disable encryption even if --password is given")

    # ── image ─────────────────────────────────────────────────────────────────
    img_p = subs.add_parser("image", help="Image steganography (PNG, BMP, JPEG, TIFF)")
    img_s = img_p.add_subparsers(dest="action", metavar="<action>")

    img_enc = img_s.add_parser("encode", help="Hide data in an image")
    add_common(img_enc, is_encode=True)

    img_dec = img_s.add_parser("decode", help="Extract data from a stego image")
    add_common(img_dec, is_encode=False)

    # ── audio ─────────────────────────────────────────────────────────────────
    aud_p = subs.add_parser("audio", help="Audio steganography (WAV)")
    aud_s = aud_p.add_subparsers(dest="action", metavar="<action>")

    aud_enc = aud_s.add_parser("encode", help="Hide data in a WAV file")
    add_common(aud_enc, is_encode=True)

    aud_dec = aud_s.add_parser("decode", help="Extract data from a stego WAV file")
    add_common(aud_dec, is_encode=False)

    # ── video ─────────────────────────────────────────────────────────────────
    vid_p = subs.add_parser("video", help="Video steganography (MP4/AVI → MKV FFV1)")
    vid_s = vid_p.add_subparsers(dest="action", metavar="<action>")

    vid_enc = vid_s.add_parser("encode", help="Hide data in a video")
    add_common(vid_enc, is_encode=True)

    vid_dec = vid_s.add_parser("decode", help="Extract data from a stego video")
    add_common(vid_dec, is_encode=False)

    # ── capacity ──────────────────────────────────────────────────────────────
    cap_p = subs.add_parser("capacity", help="Show how much data a carrier can hold")
    cap_p.add_argument("-c", "--carrier", required=True,
                       metavar="FILE", help="Carrier file to analyse")
    cap_p.add_argument("--lsb-bits", type=int, default=1,
                       choices=[1, 2, 3, 4], metavar="N",
                       help="LSB bits setting to simulate (default 1)")

    return parser


# ── main ──────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = _build_parser()
    args   = parser.parse_args()
    _setup_logging(getattr(args, "verbose", False))

    print(BANNER)

    if args.media_type is None:
        parser.print_help()
        sys.exit(0)

    if args.media_type == "capacity":
        _handle_capacity(args)
        return

    if not hasattr(args, "action") or args.action is None:
        parser.parse_args([args.media_type, "--help"])
        return

    cls_map = {
        "image": ImageSteganography,
        "audio": AudioSteganography,
        "video": VideoSteganography,
    }
    cls = cls_map[args.media_type]

    if args.action == "encode":
        _handle_encode(cls, args)
    elif args.action == "decode":
        _handle_decode(cls, args)
    else:
        parser.parse_args([args.media_type, "--help"])


if __name__ == "__main__":
    main()
