"""Blueprint halaman HTML SafeDrop.

Hak cipta (c) 2026 Fika Azzaskia
"""

from flask import Blueprint, render_template

from security import is_valid_secret_id

views_bp = Blueprint("views", __name__)


@views_bp.get("/")
def index() -> str:
    """Halaman utama untuk membuat catatan atau mengirim file terenkripsi."""
    return render_template("index.html")


@views_bp.get("/s/<secret_id>")
def view_secret(secret_id: str) -> tuple[str, int] | str:
    """Halaman penerima untuk memverifikasi kunci dan membuka rahasia."""
    if not is_valid_secret_id(secret_id):
        return render_template("404.html"), 404
    return render_template("view.html", secret_id=secret_id)


@views_bp.get("/status")
def status_page() -> str:
    """Halaman cek status dan pencabutan link."""
    return render_template("status.html")


@views_bp.get("/about")
def about_page() -> str:
    """Halaman penjelasan arsitektur zero-knowledge dan model ancaman."""
    return render_template("about.html")
