# Panduan publikasi ke GitHub

File ini bukan bagian dari program. Isinya bahan siap copy-paste saat membuat
repository di GitHub.

---

## 1. Nama repository

Pilih salah satu (huruf kecil, pakai strip):

- `reconkit-web-security`
- `botscan-telegram`
- `reconkit`

## 2. Deskripsi singkat (kolom **About** di GitHub)

> Toolkit Python (stdlib-only) untuk memeriksa konfigurasi keamanan website secara read-only — 11 modul pemeriksaan, tersedia lewat CLI dan bot Telegram. Untuk belajar dan menguji target yang kamu miliki.

Kalau kolom About dibatasi, versi pendek:

> Read-only web security checker (11 modul) + bot Telegram. Python murni, tanpa dependency.

## 3. Topics / tags

```
python
security
security-tools
web-security
pentest
reconnaissance
telegram-bot
bug-bounty
owasp
standard-library
```

## 4. Deskripsi panjang (untuk README atau release)

**ReconKit** adalah alat bantu belajar keamanan web yang mengecek konfigurasi
sebuah situs dari luar, tanpa mengeksploitasi apa pun. Semua pemeriksaan
bersifat pengamatan: mengirim request biasa, membaca respons, lalu menjelaskan
temuannya dengan bahasa manusia.

Yang diperiksa:

- Header keamanan (HSTS, CSP, X-Content-Type-Options, Referrer-Policy, Permissions-Policy)
- Kebocoran informasi (`Server`, `X-Powered-By`, versi framework)
- Konfigurasi CORS (origin dipantulkan + credentials)
- Atribut cookie (`Secure`, `HttpOnly`, `SameSite`)
- Clickjacking (`X-Frame-Options`, `CSP frame-ancestors`)
- Sertifikat & protokol TLS (kedaluwarsa, TLS 1.0/1.1, cipher lemah)
- Redirect (HTTP→HTTPS, rantai redirect, open redirect)
- Metode HTTP berisiko (TRACE, PUT/DELETE)
- Path sensitif (`.env`, `.git`, backup, phpinfo, actuator)
- Disclosure (robots.txt, sitemap, security.txt)
- Error handling (stack trace, error SQL, directory listing)

Dua cara pakai:

1. **CLI** — `python -m reconkit https://target --auto`
2. **Bot Telegram** — `/scan <url>` dari HP, bot membalas ringkasan dan mengirim file laporan Markdown.

Tanpa `pip install`. Hanya Python 3.9+ dan standard library.

> **Peringatan:** memindai sistem tanpa izin bisa pidana. Tool ini menyediakan
> mode bebas (`RECONKIT_AUTHORIZED=1`) yang berarti kamu menyatakan berhak atas
> target yang kamu pindai. Tanggung jawab hukum ada di pemakai.

## 5. Checklist sebelum push

```powershell
# 1. pastikan tidak ada file rahasia yang ikut
Get-ChildItem -Force

# 2. file yang TIDAK boleh masuk repo (sudah ada di .gitignore)
#    .env, bot_state.json, access.json, reports/, __pycache__/

# 3. inisialisasi repo
git init
git add .
git commit -m "ReconKit: read-only web security checker + Telegram bot"
git branch -M main
git remote add origin https://github.com/USERNAME/reconkit-web-security.git
git push -u origin main
```

## 6. Saran tambahan

- Tambahkan `LICENSE` (MIT paling umum untuk proyek belajar).
- Aktifkan **Secret scanning** di Settings → Code security.
- Jangan pernah commit token bot. Kalau sudah terlanjur, revoke lewat
  @BotFather (`/revoke`) — menghapus commit saja tidak cukup.
- Tambahkan screenshot bot di README supaya orang langsung paham.
