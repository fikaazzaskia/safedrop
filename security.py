"""Utilitas keamanan: header HTTP, rate limiter in-memory, dan validator input.

Hak cipta (c) 2026 Fika Azzaskia
"""

import base64
import binascii
import re
import threading
import time
from collections import deque

from flask import Response, request

_SECRET_ID_RE = re.compile(r"^[A-Za-z0-9_-]{12,64}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")

CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data: blob:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


class RateLimiter:
    """Rate limiter sliding-window per IP di memori (tidak pernah disimpan ke DB/log)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[tuple[str, str], deque[float]] = {}

    def allow(self, bucket: str, client_ip: str, limit: int, window_seconds: int) -> bool:
        """Mengembalikan True jika permintaan masih dalam batas, False jika melampaui."""
        now = time.monotonic()
        cutoff = now - window_seconds
        key = (bucket, client_ip)

        with self._lock:
            # Bersihkan bucket yang sudah kosong secara berkala agar memori tetap terjaga
            if len(self._buckets) > 2048:
                stale = [k for k, q in self._buckets.items() if not q or q[-1] <= cutoff]
                for k in stale:
                    del self._buckets[k]

            timestamps = self._buckets.setdefault(key, deque())
            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()

            if len(timestamps) >= limit:
                return False

            timestamps.append(now)
            return True


def apply_security_headers(response: Response) -> Response:
    """Menambahkan header keamanan wajib ke setiap respons HTTP."""
    response.headers["Content-Security-Policy"] = CSP_HEADER
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"

    # Pastikan respons API, healthcheck, dan halaman pembuka pesan tidak di-cache
    path = request.path or ""
    if path.startswith("/api/") or path == "/health" or path.startswith("/s/"):
        response.headers["Cache-Control"] = "no-store"

    return response


def get_client_ip() -> str:
    """Mengambil IP klien untuk keperluan rate limiting di memori."""
    return request.remote_addr or "unknown"


def is_valid_secret_id(secret_id: str) -> bool:
    """Memvalidasi format ID rahasia agar hanya karakter URL-safe yang wajar."""
    return isinstance(secret_id, str) and bool(_SECRET_ID_RE.fullmatch(secret_id))


def is_valid_sha256_hex(value: object) -> bool:
    """Memvalidasi string hash SHA-256 berbentuk 64 karakter heksadesimal."""
    return isinstance(value, str) and bool(_SHA256_HEX_RE.fullmatch(value))


def decode_base64_strict(
    value: object,
    *,
    min_bytes: int = 1,
    max_bytes: int | None = None,
    exact_bytes: int | None = None,
) -> bytes | None:
    """Mendekode base64 standar secara ketat dan memvalidasi panjang biner hasilnya."""
    if not isinstance(value, str) or not value:
        return None
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error):
        return None

    # Pastikan representasi base64 kanonik agar tidak ada karakter tersembunyi
    if base64.b64encode(raw).decode("ascii") != value:
        return None

    length = len(raw)
    if exact_bytes is not None and length != exact_bytes:
        return None
    if length < min_bytes:
        return None
    if max_bytes is not None and length > max_bytes:
        return None
    return raw
