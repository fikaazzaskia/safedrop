# SafeDrop — Sistem Berbagi Catatan dan File Terenkripsi Sekali Baca

**SafeDrop** adalah aplikasi web *zero-knowledge* dan *sekali baca* (*one-time secret*) untuk membagikan catatan teks atau satu file secara aman. Semua proses kriptografi dilakukan langsung di browser pengguna memakai **Web Crypto API (AES-256-GCM)** sebelum data dikirim ke server.

Hak cipta &copy; 2026 **Fika Azzaskia**. Seluruh kode ditulis dari nol.

---

## Fitur

1. **Buat Link Rahasia**: Mendukung catatan teks (maksimal 20.000 karakter) dan unggah satu file (maksimal 5 MB).
2. **Enkripsi di Browser (Zero-Knowledge)**: AES-256-GCM dengan kunci acak 256-bit yang hanya diletakkan di bagian fragmen URL (`#kunci`), tidak pernah dikirim ke server.
3. **Sekali Baca Atomik**: Data terenkripsi baru diambil dan langsung dihapus permanen dari database saat penerima menekan tombol konfirmasi buka (`POST /api/secrets/<id>/consume`), sehingga pratinjau link otomatis tidak menghanguskan pesan.
4. **Kedaluwarsa Otomatis**: Pilihan 5 menit, 1 jam, 24 jam, dan 7 hari, dilengkapi pembersihan otomatis di latar belakang maupun skrip `cleanup.py`.
5. **Password Tambahan (Opsional)**: Penurunan kunci memakai PBKDF2-SHA256 (600.000 iterasi) dengan salt acak 16 byte; jika aktif, fragmen URL tidak memuat kunci.
6. **Cabut Link**: Pengirim menerima token rahasia sekali tampil untuk membatalkan link sebelum dibuka.
7. **Cek Status Link**: Pengirim dapat memantau status link (*aktif*, *sudah dibuka pada jam berapa*, *kedaluwarsa*, atau *dicabut*) menggunakan token yang sama tanpa membuka isi rahasia.

---

## Arsitektur & Alur Zero-Knowledge

```text
[Browser Pengirim]                                 [Server Flask + SQLite]
   |-- 1. Buat payload biner (header + isi)
   |-- 2. Enkripsi AES-256-GCM (IV baru)
   |-- 3. Enkripsi "SAFEDROP-OK" -> verifier
   |-- 4. Buat delete_token -> kirim SHA-256 hash
   |---- POST /api/secrets (tanpa kunci!) -------->| Simpan ciphertext BLOB & verifier
   |<--- {id, expires_at} -------------------------|
   | Link lengkap: https://host/s/<id>#<kunci>
   | (fragmen #kunci tidak pernah dikirim ke server)

[Browser Penerima]                                 [Server Flask + SQLite]
   |---- GET /api/secrets/<id>/meta -------------->| Balas verifier, salt, iterasi
   |-- 5. Uji kunci/password dengan verifier
   |      (jika salah -> gagal lokal, data aman!)
   |-- 6. Klik "Buka dan Hancurkan Pesan Ini"
   |---- POST /api/secrets/<id>/consume ---------->| BEGIN IMMEDIATE: ambil ciphertext,
   |<--- {ciphertext, iv} -------------------------| langsung set ciphertext=NULL, status='opened'
   |-- 7. Dekripsi lokal & tampilkan / unduh
```

---

## Cara Pemasangan (Instalasi)

Pastikan Python 3.11+ sudah terpasang.

```bash
# 1. Buat dan aktifkan virtual environment
python -m venv venv
# Windows (PowerShell):
.\venv\Scripts\Activate.ps1
# Linux/macOS:
# source venv/bin/activate

# 2. Pasang dependensi
pip install -r requirements.txt

# 3. Salin konfigurasi contoh
copy .env.example .env    # Windows
# cp .env.example .env    # Linux/macOS
```

Edit `.env` lalu ganti `SECRET_KEY` dengan string acak yang kuat sebelum menjalankan di lingkungan produksi.

---

## Cara Menjalankan Aplikasi

```bash
python app.py
```

Buka browser dan kunjungi `http://localhost:5000` (atau `http://127.0.0.1:5000`).

> **Catatan:** Web Crypto API (`crypto.subtle`) hanya aktif di konteks aman (**HTTPS** atau **localhost**).

---

## Cara Menjalankan Test

```bash
pytest -v
```

Untuk menjalankan pembersihan data kedaluwarsa secara manual atau lewat cron/Task Scheduler:

```bash
python cleanup.py
```

---

## Cara Deploy Singkat (Produksi)

1. Jalankan di Linux menggunakan **Gunicorn** di belakang reverse proxy (**Nginx** atau **Caddy**) dengan HTTPS aktif (misalnya Let's Encrypt):
   ```bash
   gunicorn -w 2 -b 127.0.0.1:8000 app:app
   ```
2. Jika memakai reverse proxy yang meneruskan `X-Forwarded-For`, atur `TRUST_PROXY=1` di `.env` agar rate limiter membaca IP asli klien.
3. Jadwalkan `python cleanup.py` via cron setiap beberapa menit bila memakai beberapa worker Gunicorn.

---

## Model Ancaman dan Batasan

- **Kebocoran link lengkap:** Siapa pun yang memperoleh URL lengkap beserta fragmen `#kunci` dan membukanya lebih dulu dapat mendekripsi pesan.
- **Kekuatan password:** Pada mode password, server menyimpan `verifier` agar penerima bisa memverifikasi password tanpa menghanguskan data. Password lemah rentan ditebak.
- **Kepercayaan terhadap server:** Operator server yang jahat secara teknis dapat mengubah file JavaScript yang dikirim ke browser. Oleh karena itu, lakukan *self-host* jika memerlukan tingkat kepercayaan penuh.
- **Log & privasi:** Access log Werkzeug dimatikan agar ID link tidak tercatat; alamat IP hanya disimpan sementara di RAM untuk rate limiting.

---

## Checklist Uji Manual di Browser

- [ ] **Teks tanpa password**: Buat catatan teks, buka link di tab baru/incognito, pastikan teks tampil utuh.
- [ ] **Teks dengan password**: Aktifkan password, pastikan URL tidak memiliki `#...`, masukkan password saat membuka, verifikasi teks tampil.
- [ ] **Password salah tidak menghanguskan**: Masukkan password salah pada link ber-password, pastikan muncul pesan error dan masih bisa dibuka ketika memasukkan password yang benar.
- [ ] **File gambar, PDF, dan file 5 MB**: Unggah gambar, PDF, dan file tepat 5 MB; pastikan nama file terdekripsi benar dan file hasil unduhan identik (tidak rusak).
- [ ] **Link dibuka dua kali**: Muat ulang halaman hasil atau buka kembali link yang sama; pastikan muncul status link sudah dibuka/tidak tersedia.
- [ ] **Pratinjau link tidak menghanguskan**: Kirim link lewat aplikasi chat (atau muat halaman `/s/<id>` tanpa menekan tombol konfirmasi), lalu tutup tab dan buka ulang; pastikan pesan masih bisa dibuka selama tombol belum ditekan.

---

## Screenshot (Placeholder)

- `[Screenshot Halaman Beranda / Buat Link]`
- `[Screenshot Halaman Konfirmasi & Hasil Dekripsi]`
- `[Screenshot Halaman Cek Status]`

---

## Tampilan dan Aset Lokal

SafeDrop menggunakan sistem desain CSS khusus bertema **amplop pengaman dan surat tertutup** (tanpa framework CSS eksternal maupun CDN):

- **Tema adaptif**: Mode terang kertas amplop (`#E8ECF1` / `#FBFBF9` / tinta `#1B2433` / merah cap `#C4321F` / hijau segel `#2E6B4F`) sebagai bawaan, serta mode gelap (*amplop malam*) otomatis melalui `prefers-color-scheme: dark`.
- **Aset grafis lokal** di `static/img/`: `logo.svg`, `pola-amplop.svg`, dan `alur.svg`.
- **Momen interaktif terarah**: Stempel `TERSEGEL` saat link dibuat dan animasi penghancuran pesan (huruf acak → bilah sensor hitam → stempel `TERHANCUR`, maks 1,4 detik, dapat dilewati dengan klik, dan menghormati `prefers-reduced-motion`).
- **Font lokal (*self-hosted*)** di `static/fonts/`:
  - **Archivo Variable** (`@fontsource-variable/archivo`) — SIL Open Font License 1.1 (OFL-1.1).
  - **IBM Plex Mono** (`@fontsource/ibm-plex-mono`) — SIL Open Font License 1.1 (OFL-1.1).

---

## Lisensi

Hak cipta &copy; 2026 **Fika Azzaskia**. Dirilis untuk tujuan edukasi dan penggunaan pribadi/mandiri sesuai hak cipta pembuatnya. Font Archivo dan IBM Plex Mono yang disertakan secara lokal berlisensi **SIL Open Font License 1.1 (OFL-1.1)**.
