"""Skrip pembersihan manual data kedaluwarsa (dapat dijalankan lewat cron/Task Scheduler).

Hak cipta (c) 2026 Fika Azzaskia
"""

from config import Config
from db import cleanup_expired, init_db


def main() -> None:
    """Menginisialisasi DB jika perlu dan menghapus seluruh baris yang sudah kedaluwarsa."""
    db_path = Config.DATABASE_PATH
    init_db(db_path)
    deleted = cleanup_expired(db_path)
    print(f"Pembersihan selesai. Baris kedaluwarsa yang dihapus: {deleted}")


if __name__ == "__main__":
    main()
