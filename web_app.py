#!/usr/bin/env python3
"""
web_app.py — StegaVault Secure Flask Web Interface

Security posture:
  ✔ All file processing uses TemporaryDirectory() — auto-wiped after every request
  ✔ Results are read into BytesIO before temp dir deletion (nothing lingers on disk)
  ✔ Passwords are never logged, never stored, never appear in responses
  ✔ Strict security headers on every response (CSP, HSTS-ready, no-store cache)
  ✔ File type validation by extension + magic-byte probe
  ✔ Configurable file-size limits prevent memory exhaustion
  ✔ Werkzeug access logs sanitised — file contents and names suppressed
  ✔ Server header removed from responses
  ✔ No sessions, no cookies, no persistent state

Usage:
  python web_app.py                       # localhost:5000
  python web_app.py --host 0.0.0.0 --port 8080
  python web_app.py --debug               # dev only
"""

import argparse
import io
import logging
import os
import re
import tempfile
from pathlib import Path

from flask import Flask, jsonify, render_template, request, send_file

from stegavault.image_steg import ImageSteganography
from stegavault.audio_steg import AudioSteganography
from stegavault.video_steg import VideoSteganography
from stegavault.utils import format_bytes

# ── App bootstrap ─────────────────────────────────────────────────────────────
app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.urandom(32),          # ephemeral — regenerated on restart
    MAX_CONTENT_LENGTH=600 * 1024 * 1024,  # 600 MB hard cap (largest video)
    JSON_SORT_KEYS=False,
    PROPAGATE_EXCEPTIONS=False,
)

# ── Logging (no user data ever touches the log) ────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-7s  %(name)s — %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("stegavault.web")
logging.getLogger("werkzeug").setLevel(logging.WARNING)   # hide access log

# ── File size limits ──────────────────────────────────────────────────────────
LIMITS = {
    "image":   50  * 1024 * 1024,   #  50 MB
    "audio":   200 * 1024 * 1024,   # 200 MB
    "video":   500 * 1024 * 1024,   # 500 MB
    "message": 20  * 1024 * 1024,   #  20 MB (hidden payload)
}

# ── Allowed extensions ────────────────────────────────────────────────────────
EXTS = {
    "image": {".png", ".bmp", ".tiff", ".tif", ".jpg", ".jpeg", ".webp"},
    "audio": {".wav"},
    "video": {".mp4", ".avi", ".mkv", ".mov", ".flv", ".wmv", ".webm"},
}

# ── Magic-byte signatures for basic MIME sniffing ─────────────────────────────
MAGIC = {
    ".png":  [(0, b"\x89PNG")],
    ".bmp":  [(0, b"BM")],
    ".jpg":  [(0, b"\xff\xd8\xff")],
    ".jpeg": [(0, b"\xff\xd8\xff")],
    ".wav":  [(0, b"RIFF"), (8, b"WAVE")],
    ".gif":  [(0, b"GIF8")],
}


# ── Security headers ──────────────────────────────────────────────────────────
@app.after_request
def harden(response):
    h = response.headers
    h["X-Content-Type-Options"]     = "nosniff"
    h["X-Frame-Options"]            = "DENY"
    h["X-XSS-Protection"]           = "1; mode=block"
    h["Referrer-Policy"]            = "no-referrer"
    h["Content-Security-Policy"]    = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self';"
    )
    h["Permissions-Policy"]         = "camera=(), microphone=(), geolocation=()"
    h["Cache-Control"]              = "no-store, no-cache, must-revalidate, max-age=0"
    h["Pragma"]                     = "no-cache"
    h.pop("Server", None)           # remove Flask/Werkzeug server disclosure
    return response


# ── Validation helpers ─────────────────────────────────────────────────────────
def _get_ext(filename: str) -> str:
    return Path(filename).suffix.lower() if filename else ""


def _validate_upload(file_obj, kind: str, name: str) -> str:
    """Validate extension, magic bytes, and size. Return the extension."""
    if not file_obj or not file_obj.filename:
        raise ValueError(f"{name} is required.")

    ext = _get_ext(file_obj.filename)
    if ext not in EXTS.get(kind, {ext}):
        raise ValueError(
            f"{name}: unsupported format '{ext}'. "
            f"Allowed: {', '.join(sorted(EXTS.get(kind, {ext})))}"
        )

    # Read a small prefix for magic-byte check
    prefix = file_obj.read(16)
    file_obj.seek(0)
    if ext in MAGIC:
        for offset, sig in MAGIC[ext]:
            if prefix[offset : offset + len(sig)] != sig:
                raise ValueError(
                    f"{name}: file content does not match '{ext}' format — "
                    "possible file-extension spoofing."
                )

    # Size check (seek to end without reading full file into memory)
    file_obj.seek(0, 2)
    size = file_obj.tell()
    file_obj.seek(0)

    limit = LIMITS.get(kind, LIMITS["message"])
    if size == 0:
        raise ValueError(f"{name} is empty.")
    if size > limit:
        raise ValueError(
            f"{name} is too large ({format_bytes(size)}). "
            f"Limit: {format_bytes(limit)}."
        )
    return ext


def _safe_lsb(val, max_bits: int = 4) -> int:
    try:
        n = int(val)
    except (TypeError, ValueError):
        return 1
    return max(1, min(n, max_bits))


def _sanitize_name(name: str) -> str:
    """Strip paths and dangerous characters for Content-Disposition."""
    name = Path(name).name
    name = re.sub(r"[^\w\-_. ]", "_", name)
    return name[:80] or "file"


def _read_result(path: str) -> io.BytesIO:
    """Read output file into memory so the temp dir can be safely deleted."""
    buf = io.BytesIO()
    with open(path, "rb") as f:
        buf.write(f.read())
    buf.seek(0)
    return buf


def _file_response(buf: io.BytesIO, download_name: str,
                   mimetype: str = "application/octet-stream"):
    return send_file(
        buf,
        as_attachment=True,
        download_name=download_name,
        mimetype=mimetype,
    )


# ── Main page ──────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html")


# ── Image endpoints ────────────────────────────────────────────────────────────
@app.route("/api/image/encode", methods=["POST"])
def image_encode():
    try:
        cf = request.files.get("carrier")
        mf = request.files.get("message")
        ext      = _validate_upload(cf, "image",   "Carrier image")
        _         = _validate_upload(mf, "message", "Message file")
        lsb_bits  = _safe_lsb(request.form.get("lsb_bits"), 4)
        password  = request.form.get("password") or None
        msg_data  = mf.read()

        with tempfile.TemporaryDirectory(prefix="sv_") as tmp:
            cp = os.path.join(tmp, "carrier" + ext)
            op = os.path.join(tmp, "stego"   + ext)
            cf.save(cp)
            ImageSteganography.encode(cp, msg_data, op,
                                      lsb_bits=lsb_bits, password=password)
            buf = _read_result(op)

        return _file_response(buf, "stego_" + _sanitize_name(cf.filename))

    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception("image/encode failed")
        return jsonify({"error": "Encoding failed — check file format and size."}), 500


@app.route("/api/image/decode", methods=["POST"])
def image_decode():
    try:
        sf = request.files.get("stego")
        ext      = _validate_upload(sf, "image", "Stego image")
        lsb_bits  = _safe_lsb(request.form.get("lsb_bits"), 4)
        password  = request.form.get("password") or None

        with tempfile.TemporaryDirectory(prefix="sv_") as tmp:
            sp = os.path.join(tmp, "stego" + ext)
            sf.save(sp)
            data = ImageSteganography.decode(sp, lsb_bits=lsb_bits, password=password)

        return _file_response(io.BytesIO(data), "extracted.bin")

    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception("image/decode failed")
        return jsonify({"error": "Decoding failed — check LSB bits and password."}), 500


# ── Audio endpoints ────────────────────────────────────────────────────────────
@app.route("/api/audio/encode", methods=["POST"])
def audio_encode():
    try:
        cf = request.files.get("carrier")
        mf = request.files.get("message")
        _         = _validate_upload(cf, "audio",   "Carrier WAV")
        _         = _validate_upload(mf, "message", "Message file")
        lsb_bits  = _safe_lsb(request.form.get("lsb_bits"), 2)
        password  = request.form.get("password") or None
        msg_data  = mf.read()

        with tempfile.TemporaryDirectory(prefix="sv_") as tmp:
            cp = os.path.join(tmp, "carrier.wav")
            op = os.path.join(tmp, "stego.wav")
            cf.save(cp)
            AudioSteganography.encode(cp, msg_data, op,
                                      lsb_bits=lsb_bits, password=password)
            buf = _read_result(op)

        return _file_response(buf, "stego_" + _sanitize_name(cf.filename), "audio/wav")

    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception("audio/encode failed")
        return jsonify({"error": "Encoding failed — ensure the file is a valid WAV."}), 500


@app.route("/api/audio/decode", methods=["POST"])
def audio_decode():
    try:
        sf = request.files.get("stego")
        _         = _validate_upload(sf, "audio", "Stego WAV")
        lsb_bits  = _safe_lsb(request.form.get("lsb_bits"), 2)
        password  = request.form.get("password") or None

        with tempfile.TemporaryDirectory(prefix="sv_") as tmp:
            sp = os.path.join(tmp, "stego.wav")
            sf.save(sp)
            data = AudioSteganography.decode(sp, lsb_bits=lsb_bits, password=password)

        return _file_response(io.BytesIO(data), "extracted.bin")

    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception("audio/decode failed")
        return jsonify({"error": "Decoding failed — check LSB bits and password."}), 500


# ── Video endpoints ────────────────────────────────────────────────────────────
@app.route("/api/video/encode", methods=["POST"])
def video_encode():
    try:
        cf = request.files.get("carrier")
        mf = request.files.get("message")
        ext      = _validate_upload(cf, "video",   "Carrier video")
        _         = _validate_upload(mf, "message", "Message file")
        lsb_bits  = _safe_lsb(request.form.get("lsb_bits"), 2)
        password  = request.form.get("password") or None
        msg_data  = mf.read()

        with tempfile.TemporaryDirectory(prefix="sv_") as tmp:
            cp = os.path.join(tmp, "carrier" + ext)
            op = os.path.join(tmp, "stego.mkv")
            cf.save(cp)
            VideoSteganography.encode(cp, msg_data, op,
                                      lsb_bits=lsb_bits, password=password)
            buf = _read_result(op)

        return _file_response(buf, "stego.mkv", "video/x-matroska")

    except (ValueError, RuntimeError) as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception("video/encode failed")
        return jsonify({"error": "Video encoding failed — ensure FFmpeg is installed."}), 500


@app.route("/api/video/decode", methods=["POST"])
def video_decode():
    try:
        sf = request.files.get("stego")
        ext      = _validate_upload(sf, "video", "Stego video")
        lsb_bits  = _safe_lsb(request.form.get("lsb_bits"), 2)
        password  = request.form.get("password") or None

        with tempfile.TemporaryDirectory(prefix="sv_") as tmp:
            sp = os.path.join(tmp, "stego" + ext)
            sf.save(sp)
            data = VideoSteganography.decode(sp, lsb_bits=lsb_bits, password=password)

        return _file_response(io.BytesIO(data), "extracted.bin")

    except (ValueError, RuntimeError) as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception("video/decode failed")
        return jsonify({"error": "Decoding failed — check LSB bits and password."}), 500


# ── Capacity endpoint ──────────────────────────────────────────────────────────
@app.route("/api/capacity", methods=["POST"])
def capacity():
    try:
        cf = request.files.get("carrier")
        if not cf or not cf.filename:
            return jsonify({"error": "Carrier file is required."}), 400

        ext      = _get_ext(cf.filename)
        lsb_bits = _safe_lsb(request.form.get("lsb_bits"), 4)

        # Determine type from extension
        if ext in EXTS["image"]:
            kind, limit, lsb_max = "Image",  LIMITS["image"],  4
        elif ext in EXTS["audio"]:
            kind, limit, lsb_max = "Audio",  LIMITS["audio"],  2
        elif ext in EXTS["video"]:
            kind, limit, lsb_max = "Video",  LIMITS["video"],  2
        else:
            return jsonify({"error": f"Unsupported file type: '{ext}'"}), 400

        lsb_bits = min(lsb_bits, lsb_max)

        cf.seek(0, 2); size = cf.tell(); cf.seek(0)
        if size == 0 or size > limit:
            return jsonify({"error": f"File size issue: {format_bytes(size)}"}), 400

        with tempfile.TemporaryDirectory(prefix="sv_") as tmp:
            cp = os.path.join(tmp, "carrier" + ext)
            cf.save(cp)
            if kind == "Image":
                cap = ImageSteganography.get_capacity(cp, lsb_bits)
            elif kind == "Audio":
                cap = AudioSteganography.get_capacity(cp, lsb_bits)
            else:
                cap = VideoSteganography.get_capacity(cp, lsb_bits)

        # Build table: capacity at all valid lsb_bits values
        table = []
        for b in range(1, lsb_max + 1):
            with tempfile.TemporaryDirectory(prefix="sv_") as tmp:
                cp2 = os.path.join(tmp, "carrier" + ext)
                cf.seek(0); cf.save(cp2)
                if kind == "Image":
                    c = ImageSteganography.get_capacity(cp2, b)
                elif kind == "Audio":
                    c = AudioSteganography.get_capacity(cp2, b)
                else:
                    c = VideoSteganography.get_capacity(cp2, b)
            table.append({"lsb_bits": b, "bytes": c, "human": format_bytes(c)})

        return jsonify({
            "kind":     kind,
            "filename": _sanitize_name(cf.filename),
            "table":    table,
        })

    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception:
        logger.exception("capacity check failed")
        return jsonify({"error": "Capacity check failed."}), 500


# ── Error handlers ─────────────────────────────────────────────────────────────
@app.errorhandler(413)
def too_large(_):
    return jsonify({"error":
        "File too large. Limits: Images 50 MB · Audio 200 MB · Video 500 MB · Message 20 MB."}), 413


@app.errorhandler(404)
def not_found(_):
    return jsonify({"error": "Not found."}), 404


@app.errorhandler(405)
def method_not_allowed(_):
    return jsonify({"error": "Method not allowed."}), 405


# ── Entry point ────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="StegaVault Web Application")
    parser.add_argument("--host",  default="127.0.0.1",
                        help="Bind address  (default: 127.0.0.1 — localhost only)")
    parser.add_argument("--port",  type=int, default=5000,
                        help="Port          (default: 5000)")
    parser.add_argument("--debug", action="store_true",
                        help="Debug mode    (NEVER use in production)")
    args = parser.parse_args()

    if args.debug:
        logger.warning("DEBUG mode is ON — disable before exposing to a network.")

    print(f"\n  StegaVault Web  →  http://{args.host}:{args.port}\n")
    app.run(host=args.host, port=args.port, debug=args.debug)
