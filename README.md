# StegaVault

**Full-featured steganography toolkit** for hiding data inside images, audio,
and video — with AES-256-GCM encryption built in.  Designed for digital-forensics
study, CTF competitions, and security research.

---

## Features

| Feature | Details |
|---------|---------|
| **Image steganography** | PNG, BMP, TIFF, WEBP (lossless) · JPEG (lossy, limited) |
| **Audio steganography** | WAV (8-bit, 16-bit, 32-bit PCM) |
| **Video steganography** | Any FFmpeg-readable format → lossless MKV/FFV1 output |
| **Encryption** | AES-256-GCM · PBKDF2-HMAC-SHA256 key derivation (600k rounds) |
| **Variable depth** | 1–4 LSB bits per channel (more bits = higher capacity, lower invisibility) |
| **Forensic header** | 10-byte `STGV` magic header for artifact identification |
| **CLI + Python API** | Use from the terminal or import directly into Python scripts |

---

## Requirements

### Python packages
```
pip install -r requirements.txt
```

### System dependency
**FFmpeg** is required for video steganography only:
```bash
# Ubuntu / Debian
sudo apt install ffmpeg

# macOS (Homebrew)
brew install ffmpeg

# Windows
# Download from https://ffmpeg.org/download.html and add to PATH
```

---

## Installation

```bash
git clone https://github.com/<your-username>/stegavault.git
cd stegavault
pip install -r requirements.txt
```

---

## CLI Usage

### Image

```bash
# Hide a file inside a PNG (with encryption)
python main.py image encode \
    -c carrier.png \
    -m secret.txt \
    -o stego.png \
    -p mySecretPass

# Extract hidden data
python main.py image decode \
    -c stego.png \
    -o recovered.txt \
    -p mySecretPass

# Use 2 LSB bits (doubles capacity, slightly more visible)
python main.py image encode -c carrier.png -m secret.txt -o stego.png --lsb-bits 2
```

### Audio

```bash
# Hide a file inside a WAV (with encryption)
python main.py audio encode \
    -c music.wav \
    -m secret.txt \
    -o stego.wav \
    -p mySecretPass

# Extract
python main.py audio decode \
    -c stego.wav \
    -o recovered.txt \
    -p mySecretPass
```

### Video

```bash
# Hide a file inside an MP4 (output is always lossless MKV)
python main.py video encode \
    -c clip.mp4 \
    -m secret.txt \
    -o stego.mkv \
    -p mySecretPass

# Extract
python main.py video decode \
    -c stego.mkv \
    -o recovered.txt \
    -p mySecretPass
```

### Capacity check

```bash
# How much can this image hold at default settings?
python main.py capacity -c photo.png

# At 2 LSB bits?
python main.py capacity -c photo.png --lsb-bits 2

# Works for audio and video too
python main.py capacity -c music.wav
python main.py capacity -c clip.mp4
```

### Interactive password (no password in shell history)

```bash
python main.py image encode -c carrier.png -m secret.txt -o stego.png -p -
```

---

## Python API

```python
from stegavault import ImageSteganography, AudioSteganography, VideoSteganography

# ── Image ──────────────────────────────────────────────────────────────────
cap = ImageSteganography.get_capacity("photo.png", lsb_bits=1)
print(f"Capacity: {cap} bytes")

ImageSteganography.encode(
    carrier_path="photo.png",
    message=b"Top secret intel",
    output_path="stego.png",
    lsb_bits=1,
    password="s3cr3t",
)

data = ImageSteganography.decode("stego.png", lsb_bits=1, password="s3cr3t")
assert data == b"Top secret intel"

# ── Audio ──────────────────────────────────────────────────────────────────
AudioSteganography.encode("music.wav", b"Hidden audio msg", "stego.wav", password="pw")
data = AudioSteganography.decode("stego.wav", password="pw")

# ── Video ──────────────────────────────────────────────────────────────────
VideoSteganography.encode("clip.mp4", b"Secret frame data", "stego.mkv", password="pw")
data = VideoSteganography.decode("stego.mkv", password="pw")
```

---

## Security Notes

| Topic | Notes |
|-------|-------|
| **LSB invisibility** | 1-bit LSB changes are imperceptible to the human eye/ear. Statistical steganalysis tools (e.g. StegExpose, SPA) can detect patterns. |
| **JPEG limitation** | JPEG's lossy DCT compression destroys LSBs after re-saving. Always use lossless formats (PNG, BMP, TIFF) for reliable image steganography. |
| **Video codec** | Output is always FFV1-in-MKV (lossless). H.264/H.265 re-encoding will destroy hidden data. |
| **Encryption** | AES-256-GCM provides confidentiality AND integrity. A wrong password raises an exception rather than silently returning garbage. |
| **Key derivation** | PBKDF2-HMAC-SHA256 with 600,000 iterations (OWASP 2023 recommendation). Resistant to GPU brute-force. |
| **Header detection** | Every stego file contains the 4-byte magic `STGV`. Forensic analysts can detect StegaVault artefacts. |

---

## Payload Wire Format

```
Offset  Size  Field
──────────────────────────────────────────────
0       4     Magic bytes: "STGV" (0x53 54 47 56)
4       1     Version: 0x01
5       1     Flags: bit-0 = encrypted
6       4     Data length (uint32, big-endian)
10      N     Payload (plaintext or AES-256-GCM ciphertext)
```

AES-256-GCM ciphertext layout (when encrypted):
```
Offset  Size  Field
──────────────────────────────────────────────
0       16    PBKDF2 salt
16      12    AES-GCM nonce
28      N+16  Ciphertext + authentication tag
```

---

## Running Tests

```bash
pytest tests/ -v
```

---

## Project Structure

```
stegavault/
├── main.py                  # CLI entry point
├── requirements.txt
├── README.md
├── stegavault/
│   ├── __init__.py
│   ├── crypto.py            # AES-256-GCM encrypt / decrypt
│   ├── utils.py             # Header helpers + vectorised bit ops
│   ├── image_steg.py        # PNG / BMP / JPEG / TIFF steganography
│   ├── audio_steg.py        # WAV steganography
│   └── video_steg.py        # Video frame-based steganography
└── tests/
    ├── test_crypto.py
    ├── test_image.py
    └── test_audio.py
```

---

## License

MIT — free for educational, research, and lawful forensics use.
