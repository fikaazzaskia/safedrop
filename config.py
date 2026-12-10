"""Konfigurasi aplikasi SafeDrop dari environment variable.

Hak cipta (c) 2026 Fika Azzaskia
"""

import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


class Config:
    """Konfigurasi utama SafeDrop."""

    # Gunakan SECRET_KEY dari env; jika belum diset saat pengembangan, buat kunci acak sementara
    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

    # Path database SQLite
    _db_env = os.environ.get("DATABASE_PATH", "safedrop.db")
    DATABASE_PATH = str((BASE_DIR / _db_env).resolve()) if not Path(_db_env).is_absolute() else _db_env

    # Batas ukuran request HTTP (8 MB) untuk menolak payload terlalu besar sebelum parsing JSON
    MAX_CONTENT_LENGTH = 8 * 1024 * 1024

    # Batas ukuran data terenkripsi biner (5 MB file + overhead header JSON & tag GCM)
    MAX_CIPHERTEXT_BYTES = 5 * 1024 * 1024 + 65536

    # Pilihan masa kedaluwarsa yang diizinkan (detik): 5 menit, 1 jam, 24 jam, 7 hari
    ALLOWED_TTLS = frozenset({300, 3600, 86400, 604800})

    # Rentang iterasi PBKDF2 yang diterima saat menggunakan password
    MIN_KDF_ITERATIONS = 100_000
    MAX_KDF_ITERATIONS = 1_000_000

    # Interval pembersihan otomatis baris kedaluwarsa (default 5 menit)
    CLEANUP_INTERVAL_SECONDS = int(os.environ.get("CLEANUP_INTERVAL_SECONDS", "300"))

    # Rate limit per IP (sliding window 60 detik)
    RATE_LIMIT_CREATE = 10
    RATE_LIMIT_READ = 30
    RATE_LIMIT_WINDOW_SECONDS = 60

    # Reverse proxy (aktifkan hanya jika di belakang proxy tepercaya)
    TRUST_PROXY = os.environ.get("TRUST_PROXY", "0") == "1"

    HOST = os.environ.get("HOST", "127.0.0.1")
    PORT = int(os.environ.get("PORT", "5000"))
