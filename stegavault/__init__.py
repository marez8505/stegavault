"""StegaVault — Full-featured steganography toolkit."""

__version__ = "1.0.0"
__author__  = "StegaVault"

from .image_steg import ImageSteganography
from .audio_steg import AudioSteganography
from .video_steg import VideoSteganography
from .crypto     import encrypt_data, decrypt_data

__all__ = [
    "ImageSteganography",
    "AudioSteganography",
    "VideoSteganography",
    "encrypt_data",
    "decrypt_data",
]
