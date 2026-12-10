"""Pengujian aspek keamanan SafeDrop: rate limit, batas payload, header, dan PRAGMA DB.

Hak cipta (c) 2026 Fika Azzaskia
"""

import base64
import hashlib
import os
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app


def _sample_payload() -> dict:
    iv = os.urandom(12)
    verifier_iv = os.urandom(12)
    while verifier_iv == iv:
        verifier_iv = os.urandom(12)
    return {
        "ciphertext": base64.b64encode(b"payload-rahasia-minimal-16b").decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "verifier": base64.b64encode(b"verifier-minimal-27-byte!!").decode("ascii"),
        "verifier_iv": base64.b64encode(verifier_iv).decode("ascii"),
        "salt": None,
        "kdf_iterations": None,
        "ttl_seconds": 3600,
        "delete_token_hash": hashlib.sha256(b"token-uji").hexdigest(),
    }


@pytest.fixture()
def app_and_db(tmp_path: Path):
    db_path = str(tmp_path / "sec_safedrop.db")
    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": db_path,
            "START_CLEANUP_THREAD": False,
        }
    )
    return app, db_path


def test_security_headers_present_on_pages_and_api(app_and_db) -> None:
    app, _ = app_and_db
    client = app.test_client()

    for path in ["/", "/about", "/status", "/health"]:
        resp = client.get(path)
        assert resp.status_code == 200
        csp = resp.headers.get("Content-Security-Policy", "")
        assert "default-src 'self'" in csp
        assert "script-src 'self'" in csp
        assert "frame-ancestors 'none'" in csp
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("Referrer-Policy") == "no-referrer"
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert resp.headers.get("Permissions-Policy") == "camera=(), microphone=(), geolocation=()"
        assert resp.headers.get("Cross-Origin-Opener-Policy") == "same-origin"

    assert client.get("/health").headers.get("Cache-Control") == "no-store"


def test_oversized_payload_rejected_with_413(app_and_db) -> None:
    app, _ = app_and_db
    client = app.test_client()

    # Kirim payload > 8 MB (MAX_CONTENT_LENGTH)
    oversized_body = b'{"ciphertext":"' + (b"A" * (8 * 1024 * 1024 + 100)) + b'"}'
    resp = client.post(
        "/api/secrets",
        data=oversized_body,
        content_type="application/json",
    )
    assert resp.status_code == 413
    assert "error" in resp.get_json()


def test_rate_limit_create_triggers_429(app_and_db) -> None:
    app, _ = app_and_db
    client = app.test_client()

    for i in range(10):
        resp = client.post("/api/secrets", json=_sample_payload())
        assert resp.status_code == 201, f"Request ke-{i + 1} seharusnya sukses"

    limited_resp = client.post("/api/secrets", json=_sample_payload())
    assert limited_resp.status_code == 429
    assert "error" in limited_resp.get_json()


def test_rate_limit_read_triggers_429(app_and_db) -> None:
    app, _ = app_and_db
    client = app.test_client()

    created = client.post("/api/secrets", json=_sample_payload()).get_json()
    secret_id = created["id"]

    for i in range(30):
        resp = client.get(f"/api/secrets/{secret_id}/meta")
        assert resp.status_code == 200, f"Meta ke-{i + 1} seharusnya sukses"

    limited_resp = client.get(f"/api/secrets/{secret_id}/meta")
    assert limited_resp.status_code == 429
    assert "error" in limited_resp.get_json()


def test_sqlite_wal_and_secure_delete_enabled(app_and_db) -> None:
    app, db_path = app_and_db
    # Panggil endpoint yang membuka koneksi DB lewat db.open_connection
    client = app.test_client()
    resp = client.post("/api/secrets", json=_sample_payload())
    assert resp.status_code == 201

    conn = sqlite3.connect(db_path)
    journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    conn.close()
    assert str(journal_mode).lower() == "wal"

    from db import open_connection

    app_conn = open_connection(db_path)
    try:
        secure_delete = app_conn.execute("PRAGMA secure_delete;").fetchone()[0]
        assert secure_delete == 1
    finally:
        app_conn.close()


def test_html_routes_and_404(app_and_db) -> None:
    app, _ = app_and_db
    client = app.test_client()

    assert client.get("/").status_code == 200
    assert client.get("/status").status_code == 200
    assert client.get("/about").status_code == 200
    assert client.get("/s/idtidakvalid!").status_code == 404
    assert client.get("/halaman-tidak-ada").status_code == 404
