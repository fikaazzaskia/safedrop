"""Helper koneksi SQLite, inisialisasi skema, dan pembersihan kedaluwarsa.

Hak cipta (c) 2026 Fika Azzaskia
"""

import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from flask import current_app, g

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


def open_connection(db_path: str) -> sqlite3.Connection:
    """Membuka koneksi SQLite dengan PRAGMA keamanan dan konkurensi."""
    conn = sqlite3.connect(
        db_path,
        timeout=10.0,
        isolation_level=None,  # Kelola transaksi secara manual (BEGIN IMMEDIATE)
        check_same_thread=False,
    )
    conn.row_factory = sqlite3.Row
    # Pastikan halaman data yang dihapus/di-NULL-kan langsung ditimpa nol
    conn.execute("PRAGMA secure_delete = ON;")
    # Aktifkan mode WAL agar pembacaan dan penulisan konkuren tetap aman
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


def get_db() -> sqlite3.Connection:
    """Mengambil koneksi SQLite per-request dari Flask g."""
    if "db" not in g:
        g.db = open_connection(current_app.config["DATABASE_PATH"])
    return g.db


def close_db(_error: BaseException | None = None) -> None:
    """Menutup koneksi SQLite di akhir request."""
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db(db_path: str) -> None:
    """Membuat tabel dan indeks dari schema.sql jika belum ada."""
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    conn = open_connection(db_path)
    try:
        conn.executescript(schema_sql)
    finally:
        conn.close()


@contextmanager
def immediate_transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Menjalankan blok dalam transaksi atomik BEGIN IMMEDIATE."""
    conn.execute("BEGIN IMMEDIATE;")
    try:
        yield conn
        conn.execute("COMMIT;")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK;")
        raise


def cleanup_expired(db_path: str | None = None) -> int:
    """Menghapus semua baris yang masa berlakunya (expires_at) sudah lewat."""
    now = int(time.time())
    if db_path is None:
        conn = get_db()
        with immediate_transaction(conn):
            cur = conn.execute("DELETE FROM secrets WHERE expires_at <= ?", (now,))
            return cur.rowcount

    conn = open_connection(db_path)
    try:
        with immediate_transaction(conn):
            cur = conn.execute("DELETE FROM secrets WHERE expires_at <= ?", (now,))
            return cur.rowcount
    finally:
        conn.close()
