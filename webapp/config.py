"""Application configuration. Everything can be overridden with environment variables."""
import os
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class Config:
    UPLOAD_DIR = ROOT / "uploads"
    OUTPUT_DIR = ROOT / "output"
    MAX_CONTENT_LENGTH = int(os.environ.get("NTA_MAX_UPLOAD_MB", "200")) * 1024 * 1024
    ALLOWED_EXTENSIONS = {".pcap", ".cap"}          # the engine reads classic pcap only
    ACCESS_KEY = os.environ.get("NTA_ACCESS_KEY") or None   # set it to require a login
    SECRET_KEY = os.environ.get("NTA_SECRET_KEY") or secrets.token_hex(32)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    JSON_SORT_KEYS = False
