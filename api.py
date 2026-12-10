"""Blueprint API JSON SafeDrop (/api/* dan /health).

Hak cipta (c) 2026 Fika Azzaskia
"""

import base64
import hashlib
import hmac
import secrets
import time
from typing import Any

from flask import Blueprint, Response, current_app, jsonify, request

from db import cleanup_expired, get_db, immediate_transaction
from security import (
    decode_base64_strict,
    get_client_ip,
    is_valid_secret_id,
    is_valid_sha256_hex,
)

api_bp = Blueprint("api", __name__)


def _json_error(message: str, status_code: int) -> tuple[Response, int]:
    """Mengembalikan error JSON yang konsisten tanpa membocorkan detail internal."""
    return jsonify({"error": message}), status_code


def _check_rate_limit(bucket: str, limit: int) -> tuple[Response, int] | None:
    """Mengecek rate limiter per IP dan mengembalikan respons 429 jika terlampaui."""
    limiter = current_app.extensions["rate_limiter"]
    window = current_app.config["RATE_LIMIT_WINDOW_SECONDS"]
    if not limiter.allow(bucket, get_client_ip(), limit, window):
        return _json_error(
            "Terlalu banyak permintaan. Silakan tunggu sebentar sebelum mencoba lagi.",
            429,
        )
    return None


def _parse_json_body() -> tuple[dict[str, Any] | None, tuple[Response, int] | None]:
    """Memvalidasi ukuran payload dan mengurai JSON body dengan aman."""
    max_len = current_app.config["MAX_CONTENT_LENGTH"]
    if request.content_length is not None and request.content_length > max_len:
        return None, _json_error("Ukuran payload melebihi batas maksimum.", 413)

    raw_data = request.get_data(cache=False)
    if len(raw_data) > max_len:
        return None, _json_error("Ukuran payload melebihi batas maksimum.", 413)

    if not request.is_json:
        return None, _json_error("Permintaan harus berformat JSON.", 400)

    try:
        # Gunakan raw_data yang sudah divalidasi panjangnya via request.get_json?
        # Karena cache=False mengonsumsi stream, parse manual dari raw_data dengan json.loads
        import json

        data = json.loads(raw_data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None, _json_error("Body JSON tidak valid.", 400)

    if not isinstance(data, dict):
        return None, _json_error("Body JSON harus berupa objek.", 400)

    return data, None


def _hash_token(token: str) -> str:
    """Menghitung hash SHA-256 dari delete_token (UTF-8) dalam bentuk hex lowercase."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@api_bp.get("/health")
def health() -> tuple[Response, int]:
    """Endpoint pengecekan kesehatan layanan."""
    return jsonify({"ok": True}), 200


@api_bp.post("/api/secrets")
def create_secret() -> tuple[Response, int]:
    """Menyimpan ciphertext dan metadata terenkripsi tanpa kunci dekripsi."""
    limited = _check_rate_limit("create", current_app.config["RATE_LIMIT_CREATE"])
    if limited is not None:
        return limited

    data, err = _parse_json_body()
    if err is not None:
        return err
    assert data is not None

    max_ct_bytes = current_app.config["MAX_CIPHERTEXT_BYTES"]
    ciphertext_bytes = decode_base64_strict(
        data.get("ciphertext"),
        min_bytes=16,
        max_bytes=max_ct_bytes,
    )
    if ciphertext_bytes is None:
        return _json_error("Data terenkripsi (ciphertext) tidak valid atau terlalu besar.", 400)

    iv_bytes = decode_base64_strict(data.get("iv"), exact_bytes=12)
    if iv_bytes is None:
        return _json_error("IV tidak valid.", 400)

    verifier_bytes = decode_base64_strict(data.get("verifier"), min_bytes=16, max_bytes=128)
    if verifier_bytes is None:
        return _json_error("Verifier tidak valid.", 400)

    verifier_iv_bytes = decode_base64_strict(data.get("verifier_iv"), exact_bytes=12)
    if verifier_iv_bytes is None or verifier_iv_bytes == iv_bytes:
        return _json_error("Verifier IV tidak valid.", 400)

    salt = data.get("salt")
    kdf_iterations = data.get("kdf_iterations")
    if salt is not None:
        salt_bytes = decode_base64_strict(salt, exact_bytes=16)
        if salt_bytes is None:
            return _json_error("Salt KDF tidak valid.", 400)
        if (
            isinstance(kdf_iterations, bool)
            or not isinstance(kdf_iterations, int)
            or kdf_iterations < current_app.config["MIN_KDF_ITERATIONS"]
            or kdf_iterations > current_app.config["MAX_KDF_ITERATIONS"]
        ):
            return _json_error("Jumlah iterasi KDF tidak valid.", 400)
    else:
        if kdf_iterations is not None:
            return _json_error("Iterasi KDF hanya boleh diisi jika menggunakan password.", 400)

    ttl_seconds = data.get("ttl_seconds")
    if (
        isinstance(ttl_seconds, bool)
        or not isinstance(ttl_seconds, int)
        or ttl_seconds not in current_app.config["ALLOWED_TTLS"]
    ):
        return _json_error("Masa kedaluwarsa tidak valid.", 400)

    delete_token_hash = data.get("delete_token_hash")
    if not is_valid_sha256_hex(delete_token_hash):
        return _json_error("Hash token penghapus tidak valid.", 400)
    assert isinstance(delete_token_hash, str)
    normalized_hash = delete_token_hash.lower()

    secret_id = secrets.token_urlsafe(16)
    now = int(time.time())
    expires_at = now + ttl_seconds

    conn = get_db()
    with immediate_transaction(conn):
        conn.execute(
            """
            INSERT INTO secrets (
                id, ciphertext, iv, verifier, verifier_iv,
                salt, kdf_iterations, delete_token_hash,
                status, created_at, expires_at, opened_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, NULL)
            """,
            (
                secret_id,
                ciphertext_bytes,
                data["iv"],
                data["verifier"],
                data["verifier_iv"],
                salt,
                kdf_iterations,
                normalized_hash,
                now,
                expires_at,
            ),
        )

    return jsonify({"id": secret_id, "expires_at": expires_at}), 201


@api_bp.get("/api/secrets/<secret_id>/meta")
def get_secret_meta(secret_id: str) -> tuple[Response, int]:
    """Mengambil metadata dan verifier tanpa menghapus ciphertext."""
    limited = _check_rate_limit("read", current_app.config["RATE_LIMIT_READ"])
    if limited is not None:
        return limited

    cleanup_expired()
    if not is_valid_secret_id(secret_id):
        return _json_error("Link tidak ditemukan atau sudah kedaluwarsa.", 404)

    now = int(time.time())
    conn = get_db()
    row = conn.execute(
        """
        SELECT verifier, verifier_iv, salt, kdf_iterations, status, expires_at
        FROM secrets
        WHERE id = ?
        """,
        (secret_id,),
    ).fetchone()

    if row is None or row["expires_at"] <= now:
        return _json_error("Link tidak ditemukan atau sudah kedaluwarsa.", 404)

    if row["status"] in ("opened", "revoked"):
        return _json_error("Link ini sudah dibuka atau telah dicabut.", 410)

    return (
        jsonify(
            {
                "verifier": row["verifier"],
                "verifier_iv": row["verifier_iv"],
                "salt": row["salt"],
                "kdf_iterations": row["kdf_iterations"],
                "has_password": row["salt"] is not None,
                "type_hint": None,
                "expires_at": row["expires_at"],
            }
        ),
        200,
    )


@api_bp.post("/api/secrets/<secret_id>/consume")
def consume_secret(secret_id: str) -> tuple[Response, int]:
    """Mengambil ciphertext sekali pakai lalu langsung menghapusnya secara atomik."""
    limited = _check_rate_limit("read", current_app.config["RATE_LIMIT_READ"])
    if limited is not None:
        return limited

    cleanup_expired()
    if not is_valid_secret_id(secret_id):
        return _json_error("Link tidak ditemukan atau sudah kedaluwarsa.", 404)

    now = int(time.time())
    conn = get_db()

    with immediate_transaction(conn):
        row = conn.execute(
            """
            SELECT ciphertext, iv, status, expires_at
            FROM secrets
            WHERE id = ?
            """,
            (secret_id,),
        ).fetchone()

        if row is None or row["expires_at"] <= now:
            return _json_error("Link tidak ditemukan atau sudah kedaluwarsa.", 404)

        if row["status"] != "active" or row["ciphertext"] is None:
            return _json_error("Link ini sudah dibuka atau telah dicabut.", 410)

        cur = conn.execute(
            """
            UPDATE secrets
            SET ciphertext = NULL, status = 'opened', opened_at = ?
            WHERE id = ? AND status = 'active' AND ciphertext IS NOT NULL
            """,
            (now, secret_id),
        )
        if cur.rowcount != 1:
            return _json_error("Link ini sudah dibuka atau telah dicabut.", 410)

        ciphertext_b64 = base64.b64encode(bytes(row["ciphertext"])).decode("ascii")
        iv_b64 = row["iv"]

    return jsonify({"ciphertext": ciphertext_b64, "iv": iv_b64}), 200


@api_bp.post("/api/secrets/<secret_id>/status")
def secret_status(secret_id: str) -> tuple[Response, int]:
    """Mengecek status link memakai delete_token tanpa membuka isinya."""
    limited = _check_rate_limit("read", current_app.config["RATE_LIMIT_READ"])
    if limited is not None:
        return limited

    if not is_valid_secret_id(secret_id):
        return _json_error("Link tidak ditemukan atau sudah kedaluwarsa.", 404)

    data, err = _parse_json_body()
    if err is not None:
        return err
    assert data is not None

    token = data.get("delete_token")
    if not isinstance(token, str) or not token:
        return _json_error("Token tidak valid.", 403)

    conn = get_db()
    row = conn.execute(
        """
        SELECT delete_token_hash, status, created_at, expires_at, opened_at
        FROM secrets
        WHERE id = ?
        """,
        (secret_id,),
    ).fetchone()

    if row is None:
        return _json_error("Link tidak ditemukan atau sudah kedaluwarsa.", 404)

    candidate_hash = _hash_token(token)
    if not hmac.compare_digest(candidate_hash, row["delete_token_hash"]):
        return _json_error("Token tidak valid.", 403)

    now = int(time.time())
    effective_status = row["status"]
    if effective_status == "active" and row["expires_at"] <= now:
        effective_status = "expired"

    return (
        jsonify(
            {
                "status": effective_status,
                "created_at": row["created_at"],
                "expires_at": row["expires_at"],
                "opened_at": row["opened_at"],
            }
        ),
        200,
    )


@api_bp.delete("/api/secrets/<secret_id>")
def delete_secret(secret_id: str) -> tuple[Response, int]:
    """Mencabut link sebelum dibuka dan mengosongkan ciphertext dari database."""
    limited = _check_rate_limit("read", current_app.config["RATE_LIMIT_READ"])
    if limited is not None:
        return limited

    if not is_valid_secret_id(secret_id):
        return _json_error("Link tidak ditemukan atau sudah kedaluwarsa.", 404)

    data, err = _parse_json_body()
    if err is not None:
        return err
    assert data is not None

    token = data.get("delete_token")
    if not isinstance(token, str) or not token:
        return _json_error("Token tidak valid.", 403)

    now = int(time.time())
    conn = get_db()
    with immediate_transaction(conn):
        row = conn.execute(
            """
            SELECT delete_token_hash, status, expires_at
            FROM secrets
            WHERE id = ?
            """,
            (secret_id,),
        ).fetchone()

        if row is None or row["expires_at"] <= now:
            return _json_error("Link tidak ditemukan atau sudah kedaluwarsa.", 404)

        candidate_hash = _hash_token(token)
        if not hmac.compare_digest(candidate_hash, row["delete_token_hash"]):
            return _json_error("Token tidak valid.", 403)

        if row["status"] == "opened":
            return _json_error("Link sudah dibuka dan tidak dapat dicabut.", 410)

        conn.execute(
            """
            UPDATE secrets
            SET ciphertext = NULL, status = 'revoked'
            WHERE id = ?
            """,
            (secret_id,),
        )

    return jsonify({"ok": True, "status": "revoked"}), 200
