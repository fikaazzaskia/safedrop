"""Application factory SafeDrop, security headers, dan thread pembersihan otomatis.

Hak cipta (c) 2026 Fika Azzaskia
"""

import logging
import mimetypes
import threading
from typing import Any

from flask import Flask, Response, jsonify, render_template, request
from werkzeug.middleware.proxy_fix import ProxyFix

from api import api_bp
from config import Config
from db import cleanup_expired, close_db, init_db
from security import RateLimiter, apply_security_headers
from views import views_bp

# Pastikan ekstensi .js selalu dikenali sebagai text/javascript di berbagai OS
mimetypes.add_type("text/javascript", ".js")


def _configure_logging() -> None:
    """Menonaktifkan access log Werkzeug agar ID rahasia di URL tidak tercatat."""
    werkzeug_log = logging.getLogger("werkzeug")
    werkzeug_log.setLevel(logging.ERROR)


def _start_cleanup_thread(app: Flask) -> None:
    """Menjalankan thread latar belakang untuk membersihkan data kedaluwarsa tiap interval."""
    interval = max(10, int(app.config["CLEANUP_INTERVAL_SECONDS"]))
    stop_event = threading.Event()
    app.extensions["cleanup_stop_event"] = stop_event
    db_path = app.config["DATABASE_PATH"]

    def _worker() -> None:
        while not stop_event.wait(interval):
            try:
                cleanup_expired(db_path)
            except Exception:
                # Jangan hentikan thread jika terjadi error sesaat
                pass

    thread = threading.Thread(target=_worker, name="safedrop-cleanup", daemon=True)
    thread.start()
    app.extensions["cleanup_thread"] = thread


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Membuat dan mengonfigurasi instance aplikasi Flask SafeDrop."""
    app = Flask(__name__)
    app.config.from_object(Config)

    if test_config:
        app.config.update(test_config)

    if app.config.get("TRUST_PROXY"):
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)  # type: ignore[assignment]

    _configure_logging()

    app.extensions["rate_limiter"] = RateLimiter()

    init_db(app.config["DATABASE_PATH"])
    cleanup_expired(app.config["DATABASE_PATH"])

    app.register_blueprint(api_bp)
    app.register_blueprint(views_bp)

    app.teardown_appcontext(close_db)
    app.after_request(apply_security_headers)

    @app.errorhandler(404)
    def handle_404(_err: Exception) -> tuple[Response | str, int]:
        if request.path.startswith("/api/"):
            return jsonify({"error": "Endpoint tidak ditemukan."}), 404
        return render_template("404.html"), 404

    @app.errorhandler(413)
    def handle_413(_err: Exception) -> tuple[Response | str, int]:
        if request.path.startswith("/api/"):
            return jsonify({"error": "Ukuran payload melebihi batas maksimum 8 MB."}), 413
        return (
            render_template(
                "error.html",
                code=413,
                title="Payload Terlalu Besar",
                message="Ukuran data yang dikirim melebihi batas maksimum 8 MB.",
            ),
            413,
        )

    @app.errorhandler(429)
    def handle_429(_err: Exception) -> tuple[Response | str, int]:
        if request.path.startswith("/api/"):
            return (
                jsonify(
                    {
                        "error": "Terlalu banyak permintaan. Silakan tunggu sebentar sebelum mencoba lagi."
                    }
                ),
                429,
            )
        return (
            render_template(
                "error.html",
                code=429,
                title="Terlalu Banyak Permintaan",
                message="Anda mengirim terlalu banyak permintaan. Silakan tunggu beberapa saat.",
            ),
            429,
        )

    @app.errorhandler(500)
    def handle_500(_err: Exception) -> tuple[Response | str, int]:
        if request.path.startswith("/api/"):
            return jsonify({"error": "Terjadi kesalahan internal pada server."}), 500
        return (
            render_template(
                "error.html",
                code=500,
                title="Kesalahan Server",
                message="Terjadi kesalahan pada server. Silakan coba lagi nanti.",
            ),
            500,
        )

    if not app.config.get("TESTING", False) and app.config.get("START_CLEANUP_THREAD", True):
        _start_cleanup_thread(app)

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host=app.config["HOST"], port=app.config["PORT"], debug=False)
