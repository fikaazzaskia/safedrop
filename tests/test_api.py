"""Pengujian fungsional dan konkurensi API SafeDrop.

Hak cipta (c) 2026 Fika Azzaskia
"""

import base64
import hashlib
import os
import sqlite3
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app


def _make_payload(
    *,
    ciphertext_bytes: bytes = b"ciphertext-acak-minimal-16-byte",
    ttl_seconds: int = 3600,
    with_password: bool = False,
    kdf_iterations: int | None = None,
    delete_token: str = "token-rahasia-pengirim-1234567890",
) -> dict:
    """Membuat payload JSON valid sesuai kontrak API pembuatan rahasia."""
    iv = os.urandom(12)
    verifier_iv = os.urandom(12)
    while verifier_iv == iv:
        verifier_iv = os.urandom(12)

    salt = base64.b64encode(os.urandom(16)).decode("ascii") if with_password else None
    iterations = (kdf_iterations if kdf_iterations is not None else 600_000) if with_password else None
    token_hash = hashlib.sha256(delete_token.encode("utf-8")).hexdigest()

    return {
        "ciphertext": base64.b64encode(ciphertext_bytes).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "verifier": base64.b64encode(b"verifier-acak-minimal-27byte!").decode("ascii"),
        "verifier_iv": base64.b64encode(verifier_iv).decode("ascii"),
        "salt": salt,
        "kdf_iterations": iterations,
        "ttl_seconds": ttl_seconds,
        "delete_token_hash": token_hash,
    }


@pytest.fixture()
def app_and_db(tmp_path: Path):
    """Menyiapkan instance aplikasi Flask dengan database SQLite terisolasi."""
    db_path = str(tmp_path / "test_safedrop.db")
    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": db_path,
            "START_CLEANUP_THREAD": False,
        }
    )
    return app, db_path


def test_health_endpoint(app_and_db) -> None:
    app, _ = app_and_db
    client = app.test_client()
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json() == {"ok": True}


def test_create_meta_consume_and_second_consume_fails(app_and_db) -> None:
    app, db_path = app_and_db
    client = app.test_client()
    payload = _make_payload(with_password=True)

    create_resp = client.post("/api/secrets", json=payload)
    assert create_resp.status_code == 201
    created = create_resp.get_json()
    secret_id = created["id"]
    assert isinstance(secret_id, str) and len(secret_id) >= 16

    # Cek langsung di DB bahwa ciphertext masih tersimpan selama status active
    conn = sqlite3.connect(db_path)
    row = conn.execute("SELECT ciphertext, status FROM secrets WHERE id = ?", (secret_id,)).fetchone()
    conn.close()
    assert row is not None
    assert row[0] == base64.b64decode(payload["ciphertext"])
    assert row[1] == "active"

    # Ambil meta tidak menghapus data
    meta_resp = client.get(f"/api/secrets/{secret_id}/meta")
    assert meta_resp.status_code == 200
    meta = meta_resp.get_json()
    assert meta["verifier"] == payload["verifier"]
    assert meta["verifier_iv"] == payload["verifier_iv"]
    assert meta["salt"] == payload["salt"]
    assert meta["kdf_iterations"] == 600_000
    assert meta["has_password"] is True
    assert meta["type_hint"] is None

    # Consume pertama berhasil
    consume_resp = client.post(f"/api/secrets/{secret_id}/consume")
    assert consume_resp.status_code == 200
    consumed = consume_resp.get_json()
    assert consumed["ciphertext"] == payload["ciphertext"]
    assert consumed["iv"] == payload["iv"]

    # Verifikasi langsung ke SQLite bahwa ciphertext sudah NULL dan status 'opened'
    conn = sqlite3.connect(db_path)
    row_after = conn.execute("SELECT ciphertext, status, opened_at FROM secrets WHERE id = ?", (secret_id,)).fetchone()
    conn.close()
    assert row_after is not None
    assert row_after[0] is None
    assert row_after[1] == "opened"
    assert row_after[2] is not None

    # Consume kedua mendapat 410
    second_consume = client.post(f"/api/secrets/{secret_id}/consume")
    assert second_consume.status_code == 410

    # Meta setelah dibuka juga mendapat 410
    meta_after = client.get(f"/api/secrets/{secret_id}/meta")
    assert meta_after.status_code == 410


def test_concurrent_consume_only_one_succeeds(app_and_db) -> None:
    app, db_path = app_and_db
    client = app.test_client()
    payload = _make_payload()
    create_resp = client.post("/api/secrets", json=payload)
    assert create_resp.status_code == 201
    secret_id = create_resp.get_json()["id"]

    barrier = threading.Barrier(2)

    def _consume_once() -> int:
        local_client = app.test_client()
        barrier.wait(timeout=5)
        resp = local_client.post(f"/api/secrets/{secret_id}/consume")
        return resp.status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(_consume_once), pool.submit(_consume_once)]
        codes = sorted(f.result() for f in futures)

    assert codes == [200, 410]

    conn = sqlite3.connect(db_path)
    row = conn.execute("SELECT ciphertext, status FROM secrets WHERE id = ?", (secret_id,)).fetchone()
    conn.close()
    assert row == (None, "opened")


def test_expiration_returns_404_when_time_passes(app_and_db, monkeypatch: pytest.MonkeyPatch) -> None:
    app, db_path = app_and_db
    base_time = 1_700_000_000
    monkeypatch.setattr(time, "time", lambda: float(base_time))

    client = app.test_client()
    payload = _make_payload(ttl_seconds=300)
    create_resp = client.post("/api/secrets", json=payload)
    assert create_resp.status_code == 201
    secret_id = create_resp.get_json()["id"]

    # Sebelum kedaluwarsa masih bisa diakses
    assert client.get(f"/api/secrets/{secret_id}/meta").status_code == 200

    # Majukan waktu melewati TTL 300 detik
    monkeypatch.setattr(time, "time", lambda: float(base_time + 301))

    meta_expired = client.get(f"/api/secrets/{secret_id}/meta")
    assert meta_expired.status_code == 404

    consume_expired = client.post(f"/api/secrets/{secret_id}/consume")
    assert consume_expired.status_code == 404

    # Pastikan cleanup_expired sudah menghapus baris dari DB
    conn = sqlite3.connect(db_path)
    row = conn.execute("SELECT id FROM secrets WHERE id = ?", (secret_id,)).fetchone()
    conn.close()
    assert row is None


def test_invalid_ttl_and_invalid_base64_rejected(app_and_db) -> None:
    app, _ = app_and_db
    client = app.test_client()

    # TTL tidak diizinkan
    bad_ttl = _make_payload(ttl_seconds=999)
    assert client.post("/api/secrets", json=bad_ttl).status_code == 400

    # TTL boolean ditolak
    bool_ttl = _make_payload()
    bool_ttl["ttl_seconds"] = True
    assert client.post("/api/secrets", json=bool_ttl).status_code == 400

    # Base64 tidak valid
    bad_b64 = _make_payload()
    bad_b64["ciphertext"] = "bukan-base64-valid!!!"
    assert client.post("/api/secrets", json=bad_b64).status_code == 400

    bad_iv = _make_payload()
    bad_iv["iv"] = base64.b64encode(b"kurang").decode("ascii")
    assert client.post("/api/secrets", json=bad_iv).status_code == 400

    # KDF iterations di luar rentang
    bad_iter = _make_payload(with_password=True, kdf_iterations=50_000)
    assert client.post("/api/secrets", json=bad_iter).status_code == 400


def test_status_and_revoke_with_valid_and_invalid_tokens(app_and_db) -> None:
    app, db_path = app_and_db
    client = app.test_client()
    token = "token-asli-yang-sangat-rahasia-xyz"
    payload = _make_payload(delete_token=token)

    create_resp = client.post("/api/secrets", json=payload)
    assert create_resp.status_code == 201
    secret_id = create_resp.get_json()["id"]

    # Cek status dengan token salah -> 403
    wrong_status = client.post(
        f"/api/secrets/{secret_id}/status",
        json={"delete_token": "token-palsu"},
    )
    assert wrong_status.status_code == 403

    # Cek status dengan token benar -> 200 active
    ok_status = client.post(
        f"/api/secrets/{secret_id}/status",
        json={"delete_token": token},
    )
    assert ok_status.status_code == 200
    status_data = ok_status.get_json()
    assert status_data["status"] == "active"
    assert status_data["opened_at"] is None

    # Cabut dengan token salah -> 403
    wrong_delete = client.delete(
        f"/api/secrets/{secret_id}",
        json={"delete_token": "token-palsu"},
    )
    assert wrong_delete.status_code == 403

    # Cabut dengan token benar -> 200
    ok_delete = client.delete(
        f"/api/secrets/{secret_id}",
        json={"delete_token": token},
    )
    assert ok_delete.status_code == 200

    # Pastikan ciphertext NULL dan status 'revoked' di SQLite
    conn = sqlite3.connect(db_path)
    row = conn.execute("SELECT ciphertext, status FROM secrets WHERE id = ?", (secret_id,)).fetchone()
    conn.close()
    assert row == (None, "revoked")

    # Cek status sekarang menunjukkan revoked
    revoked_status = client.post(
        f"/api/secrets/{secret_id}/status",
        json={"delete_token": token},
    )
    assert revoked_status.status_code == 200
    assert revoked_status.get_json()["status"] == "revoked"

    # Meta dan consume pada link yang dicabut mengembalikan 410
    assert client.get(f"/api/secrets/{secret_id}/meta").status_code == 410
    assert client.post(f"/api/secrets/{secret_id}/consume").status_code == 410
