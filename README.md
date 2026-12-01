# ReconKit — toolkit cek keamanan website untuk belajar

Tool kecil (Python murni, **tanpa dependency**) untuk memeriksa konfigurasi
keamanan sebuah website secara **read-only**, lalu menjelaskan temuannya pakai
bahasa manusia.

Dibuat untuk kamu yang ingin belajar, bukan untuk "bobol situs orang".
Tersedia dua cara pakai: **CLI** dan **bot Telegram**.

---

## 0. Baca ini dulu (penting, bukan formalitas)

- Memindai sistem tanpa izin bisa **pidana** — di Indonesia UU ITE Pasal 30,
  di AS CFAA, di UK Computer Misuse Act.
- **"Publik" bukan berarti "boleh diuji".** Punya situs yang bisa diakses
  bukan berarti kamu boleh menyerangnya.
- Tool ini sekarang **tidak lagi memverifikasi per target**. Izin diatur
  sekali lewat satu saklar global: `RECONKIT_AUTHORIZED=1` (atau
  `--authorized`). Setelah itu semua target boleh dipindai, **dan tanggung
  jawab hukum sepenuhnya ada di kamu**.
- Bot Telegram-nya tetap **privat**: hanya user di `TELEGRAM_ALLOWED_USERS`
  (plus yang ditambahkan `/allow`) yang dilayani.
- Untuk latihan, pakai lab yang memang sengaja rentan (lihat bagian 10).

Dengan menyalakan mode bebas, kamu menyatakan bahwa kamu berhak atas setiap
target yang kamu pindai. Tool tidak bisa memverifikasi kepemilikan — jadi
kalau kamu tidak punya izin, berhenti. Itu bedanya "belajar" dan "punya
catatan kriminal".

---

## 1. Apa yang tool ini lakukan

Semua pemeriksaan bersifat **pengamatan** (mengirim request biasa, membaca
respons). Tidak ada eksploitasi, tidak ada brute force, tidak ada perubahan
data di server target.

| Kode | Pemeriksaan | Yang dicari |
| --- | --- | --- |
| `HDR-*` | Header keamanan | HSTS, CSP, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| `INF-*` | Kebocoran info | `Server`, `X-Powered-By`, `X-AspNet-Version`, dll (bocor versi) |
| `CORS-*` | CORS | Origin dipantulkan + credentials = situs lain bisa baca data user |
| `COOKIE-*` | Cookie | atribut `Secure`, `HttpOnly`, `SameSite` |
| `FRM-*` | Clickjacking | `X-Frame-Options` dan `CSP frame-ancestors` |
| `TLS-*` | HTTPS | sertifikat valid, kedaluwarsa, TLS 1.0/1.1 masih aktif, cipher lemah |
| `RED-*` | Redirect | HTTP ke HTTPS, rantai redirect, **open redirect** (`?next=`) |
| `MTH-*` | Metode HTTP | `TRACE` aktif, `PUT/DELETE` diumumkan di header `Allow` |
| `PATH-*` | Path sensitif | `.git`, `.env`, backup, `phpinfo`, actuator, dll |
| `DISC-*` | Disclosure | robots.txt bocor path, sitemap, security.txt |
| `ERR-*` | Error handling | stack trace, pesan SQL, directory listing |
| `FP-01` | Fingerprint | WordPress/Laravel/Django/Cloudflare, dll (konteks, bukan celah) |

11 modul, semuanya read-only. Cek daftar terkini: `python -m reconkit --list-checks`.

**Yang TIDAK dilakukan** (dan kenapa): SQL injection, XSS, IDOR, bypass login,
upload shell. Semua itu butuh eksploitasi aktif dan bisa merusak data. Itu
materi pentest manual, bukan scanner otomatis — lihat bagian 10 untuk cara
belajarnya dengan aman.

---

## 2. Menjalankan (CLI)

Butuh **Python 3.9+** saja. Tidak perlu `pip install` apa pun.

```powershell
cd "C:\Users\ALFI\Documents\Tugas Penting\1"

# target lokal / lab (selalu boleh)
python -m reconkit http://127.0.0.1:8080

# bebaskan semua target sekali saja (berlaku selama terminal ini hidup)
$env:RECONKIT_AUTHORIZED = "1"

# target publik / apa pun
python -m reconkit https://situs-apa-saja.example

# atau tanpa env var, pakai flag per perintah
python -m reconkit https://situs-apa-saja.example --authorized

# simpan laporan
python -m reconkit https://situs-apa-saja.example --authorized --md laporan.md --json laporan.json

# pilih pemeriksaan tertentu saja
python -m reconkit https://situs-apa-saja.example --authorized --checks headers,cors,tls

# mode otomatis: tebak http/https, ikuti host kanonik, simpan laporan ke reports/
python -m reconkit https://situs-apa-saja.example --authorized --auto

# lihat semua opsi
python -m reconkit --help
```

`python run.py ...` juga bisa, isinya sama.

### Opsi yang sering dipakai

| Opsi | Fungsi |
| --- | --- |
| `--authorized` | bebaskan semua target untuk perintah ini (sama dengan `RECONKIT_AUTHORIZED=1`) |
| `--allow-private` | izinkan target IP privat tanpa mode bebas (VM/Docker/lab sendiri) |
| `--auto` | tebak http/https, ikuti host kanonik (www), simpan laporan otomatis |
| `--checks a,b,c` | batasi pemeriksaan |
| `--delay 1.0` | jeda antar request (default 0.4 detik — jangan dikecilkan) |
| `--timeout 20` | timeout per request |
| `--insecure` | lewati verifikasi sertifikat (kalau sertifikat target memang rusak) |
| `--max-paths 20` | batasi jumlah path yang dicek |
| `--md file.md` / `--json file.json` | simpan laporan |
| `--no-color` | matikan warna |
| `--quiet` | sembunyikan banner & progress |

> `RECONKIT_AUTHORIZED=1` adalah **saklar global**. Kalau kamu memakainya,
> siapa pun yang bisa menjalankan tool ini di mesinmu ikut bisa memindai
> target apa pun. Matikan dengan `Remove-Item Env:RECONKIT_AUTHORIZED`
> kalau sudah selesai.

---

## 3. Contoh keluaran

```
 [HIGH] Path sensitif terbuka: /.env  PATH-/.env
   File .env - biasanya berisi password DB & API key
   > HTTP 200, 24 byte, Content-Type: application/octet-stream
   > Preview: DB_PASSWORD=rahasia123
   Fix: Hapus file dari webroot (jangan cuma rename), blokir lewat konfigurasi
   server, dan putar ulang semua kredensial yang mungkin ada di dalamnya.

 [HIGH] Open redirect terdeteksi  RED-05
   Parameter 'next' menerima URL eksternal dan langsung mengalihkan ke sana.
   > GET http://127.0.0.1:8766/?next=https%3A%2F%2Freconkit-open-redirect.example%2F
   > HTTP 302 -> Location: https://reconkit-open-redirect.example/

 [MEDIUM] Atribut cookie 'sessionid' kurang aman  COOKIE-sessionid
   Masalah: tidak punya HttpOnly (bisa dibaca JavaScript saat XSS); tidak punya
   SameSite (rawan CSRF).
```

---

## 4. Mode otomatis (`--auto`)

`--auto` membuat tool "mengurus sendiri" hal-hal teknis:

1. **Tebak skema**: kalau kamu hanya menulis `situs.example` (tanpa `https://`),
   tool coba HTTPS dulu, lalu HTTP kalau HTTPS tidak bisa dihubungi.
2. **Host kanonik**: kalau `situs.example` redirect ke `www.situs.example`,
   pemeriksaan lanjut di host yang benar — **tapi hanya kalau masih satu situs**.
   Redirect ke domain lain tidak diikuti, supaya scan tidak keluar scope.
3. **Sertifikat rusak**: kalau handshake TLS gagal karena sertifikat, scan tetap
   lanjut tanpa verifikasi (read-only) dan mencatatnya di laporan.
   Tanpa `--auto`, tool berhenti dan minta `--insecure` — biar kamu sadar.
4. **Laporan otomatis** ke `reports/<host>-<tanggal>.md` + `.json`.

---

## 5. Bot Telegram

Supaya tidak perlu buka terminal tiap kali mau cek situs.

### 5.1 Membuat bot

1. Chat **@BotFather** di Telegram, kirim `/newbot`, simpan token.
2. Cari ID Telegram kamu: chat **@userinfobot**, atau jalankan bot dengan
   `TELEGRAM_ALLOWED_USERS=1` sementara lalu kirim `/start` — bot membalas ID-mu.
3. Salin konfigurasi contoh, lalu isi:

```powershell
Copy-Item .env.example .env
notepad .env
```

Isi `.env` (contoh):

```ini
TELEGRAM_BOT_TOKEN=123456:ABC-DEF...
TELEGRAM_ALLOWED_USERS=123456789
TELEGRAM_ADMIN_IDS=123456789
RECONKIT_AUTHORIZED=1
```

4. Jalankan:

```powershell
.\start_bot.ps1
```

`start_bot.ps1` membaca `.env`, mengecek token/ID, lalu menjalankan
`python -m reconkit.bot`. Kalau muncul error "running scripts is disabled",
jalankan sekali:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

Alternatif tanpa `.env` (set manual di terminal):

```powershell
$env:TELEGRAM_BOT_TOKEN     = "123456:ABC-DEF..."
$env:TELEGRAM_ALLOWED_USERS = "123456789"
$env:TELEGRAM_ADMIN_IDS     = "123456789"
$env:RECONKIT_AUTHORIZED    = "1"
python -m reconkit.bot
```

> `.env` berisi token rahasia. File itu sudah masuk `.gitignore`, jadi tidak
> akan ikut ter-commit. Kalau token bocor, `/revoke` di @BotFather.

### 5.2 Perintah

Untuk semua user yang punya akses:

| Perintah | Fungsi |
| --- | --- |
| `/scan <url>` | jalankan 11 modul, balas ringkasan + kirim file laporan |
| `/checks` | daftar modul |
| `/mode` (alias `/targets`) | mode target yang aktif (bebas / allowlist) |
| `/status` | uptime, jumlah scan, isi antrean, jumlah user |
| `/id` | lihat ID Telegram + peran kamu (admin/user) |
| `/help` | bantuan |

Khusus admin (`TELEGRAM_ADMIN_IDS`):

| Perintah | Fungsi |
| --- | --- |
| `/access` | ringkasan: admin, user env, user dari chat, mode target |
| `/users` | alias `/access` |
| `/allow <id>` | beri akses ke ID Telegram tertentu |
| `/deny <id>` | cabut akses |

`/allowtarget` dan `/denytarget` **sudah dihapus**. Target sekarang diatur
satu kali lewat environment variable, bukan dari chat.

Semua perubahan user dari chat disimpan ke `access.json` (atomik, jadi tidak
setengah tertulis kalau proses mati). Formatnya:

```json
{
  "users": [123456789]
}
```

Contoh alur:

```
Admin : /allow 987654321
Bot   : ✅ ditambahkan: ID 987654321
Bot   : (ke user tsb) ✅ Admin memberi kamu akses ke ReconKit Bot.
```

### 5.3 Model keamanan bot (ini yang penting)

Bot ini **privat untuk user, bebas untuk target**:

- `TELEGRAM_ALLOWED_USERS` **wajib** diisi. Tanpa ini bot menolak start.
  User lain yang menemukan bot hanya mendapat pesan "bot privat" + ID mereka.
- `TELEGRAM_ADMIN_IDS` menentukan siapa yang boleh mengubah akses dari chat.
  Kalau kosong, admin = isi `TELEGRAM_ALLOWED_USERS` (pemilik tunggal).
  **User yang ditambahkan lewat `/allow` tidak otomatis jadi admin** — ini
  sengaja, supaya satu user nakal tidak bisa menambah aksesnya sendiri.
- **Target**:
  - `RECONKIT_AUTHORIZED=1` → semua domain publik boleh dipindai.
  - `TELEGRAM_ALLOWED_TARGETS` → hanya domain itu (subdomain ikut).
  - keduanya kosong → hanya localhost/127.0.0.1.
- Semua aksi admin tercatat di terminal (`[perintah] <id>: /allow ...`),
  jadi kamu punya jejak audit.
- Rate limit: 1 scan / 60 detik / user, maksimal 5 scan / jam.
  Antrean maksimal 3 scan; sisanya ditolak (biar target tidak dibanjiri request).
- Scan berjalan di thread terpisah, jadi bot tetap bisa membalas `/status`
  saat scan berlangsung.

> Kalau `RECONKIT_AUTHORIZED=1` dan token bot bocor, siapa pun yang bisa
> memakai bot itu ikut memakai izinmu. Revoke token lewat @BotFather dan
> jangan bagikan bot ke orang yang tidak kamu percaya.

### 5.4 Variable opsional

| Variable | Default | Fungsi |
| --- | --- | --- |
| `RECONKIT_AUTHORIZED` | mati | `1` = semua domain publik boleh dipindai |
| `TELEGRAM_ALLOWED_TARGETS` | kosong | daftar domain tertentu (kalau mode bebas mati) |
| `TELEGRAM_ADMIN_IDS` | isi `ALLOWED_USERS` | siapa yang boleh `/allow`, `/deny` |
| `RECONKIT_ACCESS_FILE` | access.json | file daftar user dari chat |
| `RECONKIT_COOLDOWN` | 60 | jeda minimal antar scan per user (detik) |
| `RECONKIT_SCANS_PER_HOUR` | 5 | kuota scan per jam per user |
| `RECONKIT_MAX_PATHS` | 30 | jumlah path yang dicek bot |
| `RECONKIT_DELAY` | 0.5 | jeda antar request |
| `RECONKIT_REPORTS_DIR` | reports | folder laporan |
| `RECONKIT_STATE_FILE` | bot_state.json | menyimpan offset update |
| `TELEGRAM_API_BASE` | api.telegram.org | dipakai untuk testing/mock |

> Kalau bot dijalankan di server, jangan taruh token di source code.
> Pakai environment variable, dan jangan commit `bot_state.json`.

---

## 6. Struktur project

```
reconkit/
  __main__.py        -> supaya bisa `python -m reconkit`
  cli.py             -> parsing argumen & output CLI
  scanner.py         -> mesin scan (dipakai CLI dan bot, termasuk --auto)
  scope.py           -> penjaga izin & validasi target  <-- baca ini dulu
  fetcher.py         -> HTTP client (urllib) + rate limit + batas ukuran body
  models.py          -> Finding & Severity
  report.py          -> output terminal, JSON, Markdown
  checks/
    headers.py       -> header keamanan, kebocoran info, CORS
    cookies.py       -> atribut Set-Cookie
    framing.py       -> X-Frame-Options & CSP frame-ancestors
    tls.py           -> sertifikat & protokol TLS
    redirects.py     -> HTTPS, rantai redirect, open redirect
    methods.py       -> OPTIONS/TRACE
    paths.py         -> path sensitif + baseline anti false-positive
    disclosure.py    -> robots.txt, sitemap, security.txt
    errors.py        -> stack trace, error SQL, directory listing
    fingerprint.py   -> deteksi teknologi
  bot/
    __main__.py      -> `python -m reconkit.bot`
    config.py        -> env var + admin + mode target
    access.py        -> access.json: tambah/cabut user dari chat
    api.py           -> client Telegram Bot API (stdlib, multipart manual)
    handlers.py      -> perintah, antrean, rate limit, format pesan
run.py               -> shortcut CLI
start_bot.ps1        -> menjalankan bot dengan konfigurasi dari .env
.env.example         -> contoh konfigurasi (salin jadi .env)
selftest.py          -> tes logika inti tanpa jaringan
```

Alur satu kali scan (CLI maupun bot):

```
scanner.run_scan
  -> scope.normalize_target      validasi URL
  -> scope.enforce_scope         cek izin + IP privat
  -> Fetcher.get(target)         ambil halaman utama
  -> (auto) deteksi skema/host kanonik
  -> checks.*                    kumpulkan Finding (11 modul)
  -> payload + laporan
```

---

## 7. Konsep di balik tiap pemeriksaan (ini bagian belajarnya)

### Header keamanan
Browser hanya "menyalakan" proteksi tertentu kalau server menyuruh lewat
header. Contoh:

- `Strict-Transport-Security` (HSTS): "jangan pernah akses saya lewat HTTP
  selama 1 tahun". Tanpa ini, serangan SSL-strip tetap bisa jalan.
- `Content-Security-Policy` (CSP): daftar sumber script/gambar yang boleh
  dimuat. Ini jaring pengaman kalau ada XSS.
- `X-Content-Type-Options: nosniff`: cegah browser menebak tipe file
  (file upload `.jpg` yang isinya HTML bisa dieksekusi).
- `Referrer-Policy`: cegah URL lengkap bocor ke situs lain via `Referer`.

### Cookie
`Secure` = hanya lewat HTTPS. `HttpOnly` = tidak bisa dibaca
`document.cookie` (jadi XSS tidak bisa mencuri sesi). `SameSite` = cookie
tidak ikut terkirim saat request dari situs lain (proteksi CSRF).

### CORS
`Access-Control-Allow-Origin` menentukan situs mana yang boleh membaca
respons via JavaScript. Kalau server **memantulkan** origin apa pun **dan**
mengizinkan credentials, situs jahat bisa membaca data user yang sedang
login. Itu sebabnya `CORS-01` severity-nya HIGH.

### Clickjacking
Tanpa `X-Frame-Options` atau `CSP frame-ancestors`, halaman bisa ditanam di
iframe transparan dan dipakai menipu klik user.

### TLS
Tiga hal berbeda yang sering dicampur:
1. **Enkripsi** (TLS jalan?) — dicek dengan handshake.
2. **Identitas** (sertifikat valid?) — dicek dengan verifikasi chain + hostname.
3. **Kebijakan** (protokol/cipher usang masih aktif?) — dicek dengan mencoba
   handshake TLS 1.0/1.1.

### Redirect & open redirect
`?next=https://situs-lain.com` yang langsung dialihkan adalah celah klasik
untuk phishing: domainnya resmi, tujuannya palsu. Bisa juga dipakai mencuri
token OAuth.

### Path sensitif
Banyak kebocoran nyata bukan dari bug kode, tapi dari file yang lupa dihapus:
`.env`, `.git/`, `backup.zip`, `phpinfo.php`, `/actuator/env`. Tool ini
membandingkan respons dengan "baseline 404" supaya tidak salah lapor ketika
server mengembalikan `200` untuk semua path (soft-404).

### Error handling
Stack trace dan pesan SQL memberi penyerang peta kode: nama file, framework,
struktur query. Satu halaman error yang "bocor" sering jadi awal celah besar.

---

## 8. Cara menambah pemeriksaan sendiri

Buat file di `reconkit/checks/`, kembalikan `list[Finding]`:

```python
from ..models import Finding, Severity
from ..fetcher import Fetcher

def check_robots(fetcher: Fetcher, url: str) -> list[Finding]:
    res = fetcher.get(url.rstrip("/") + "/robots.txt")
    if res.ok and res.status == 200 and "Disallow:" in res.text:
        return [Finding(
            id="ROB-01",
            title="robots.txt membocorkan path",
            severity=Severity.INFO,
            detail="robots.txt bukan pengaman; isinya justru memberi petunjuk path admin.",
            evidence=res.text[:200],
            remediation="Jangan andalkan robots.txt untuk menyembunyikan halaman sensitif.",
        )]
    return []
```

Lalu daftarkan di `reconkit/scanner.py` (`ALL_CHECKS` + `CHECK_LABELS` + panggilan
`run(...)`), dan tambahkan ke `reconkit/checks/__init__.py`. Setelah itu
jalankan `python selftest.py` untuk memastikan tidak ada yang rusak.

---

## 9. Batasan tool ini (jujur)

- **Bukan jaminan aman.** Tidak ada temuan otomatis bukan berarti situs aman.
  Scanner hanya menemukan hal-hal yang sudah diketahui polanya.
- Tidak menguji logika bisnis (mis. "bisa bayar Rp0?"), otorisasi per-user
  (IDOR), atau celah di kode aplikasi.
- Deteksi versi bisa salah (server sering menyembunyikan/memalsukan header).
- Detail sertifikat hanya terbaca kalau chain-nya bisa diverifikasi; untuk
  sertifikat rusak, tool tetap melaporkan masalahnya tapi tanpa tanggal.
- Path check bisa false positive/negative tergantung cara server menjawab 404.
  Selalu verifikasi manual sebelum melapor ke siapa pun.

---

## 10. Roadmap belajar (urutan yang gua sarankan)

1. **Pahami HTTP** — method, status, header, cookie. Coba `curl -v`.
2. **Pasang lab lokal**: OWASP Juice Shop atau DVWA pakai Docker:
   `docker run -p 3000:3000 bkimminich/juice-shop`
3. **PortSwigger Web Security Academy** (gratis) — materi XSS, SQLi, CSRF,
   access control, dengan lab yang legal untuk dieksploitasi.
4. **Baca OWASP WSTG** — checklist resmi cara menguji aplikasi web.
5. **Belajar baca kode** — cari pola `execute("... " + input)` (SQLi),
   `innerHTML = ...` (XSS), `if (user.role == "admin")` yang lupa dicek di
   server (IDOR).
6. **Kalau mau bug bounty**: baca scope program dulu, ikuti aturannya,
   laporkan lewat channel resmi. Scope itu hukumnya.

---

## 11. Troubleshooting

| Gejala | Penyebab & solusi |
| --- | --- |
| `[ditolak] target ini publik...` | mode authorized belum aktif: set `RECONKIT_AUTHORIZED=1` atau tambahkan `--authorized` |
| `[ditolak] ... alamat internal/privat` | itu IP di jaringan lokal; pakai `--allow-private` atau aktifkan mode authorized |
| `[gagal] ... CERTIFICATE_VERIFY_FAILED` | sertifikat target rusak/self-signed; itu temuan. Lanjut dengan `--insecure` atau `--auto` |
| `Connection refused` | port salah atau server mati |
| Hasil path banyak false positive | server pakai SPA/soft-404; verifikasi manual, naikkan `--delay` |
| Output berantakan di cmd.exe | pakai `--no-color` atau Windows Terminal |
| Bot tidak membalas | cek `python -m reconkit.bot` masih jalan & tidak ada error di terminal |
| Bot bilang "privat" | ID Telegram kamu belum ada di `TELEGRAM_ALLOWED_USERS`; minta admin `/allow <id>` |
| Bot menolak target | set `RECONKIT_AUTHORIZED=1` (semua domain) atau tambahkan host ke `TELEGRAM_ALLOWED_TARGETS` |
| `/allow` ditolak "hanya admin" | ID kamu belum terdaftar di `TELEGRAM_ADMIN_IDS` |
| Akses hilang setelah restart | pastikan `access.json` ada dan `RECONKIT_ACCESS_FILE` menunjuk ke file itu |
| `/deny` tidak berefek | ID itu masih ada di `TELEGRAM_ALLOWED_USERS` (env) — hapus dari env lalu restart |
| Token bocor | revoke lewat @BotFather (`/revoke`) lalu ganti env var |

---

## 12. Self-test

```powershell
python selftest.py
```

Menguji parsing cookie, validasi target, scope guard, logika clickjacking,
robots.txt, deteksi stack trace, open redirect, pemilihan host kanonik,
konfigurasi bot, penyimpanan akses, dan generator laporan — tanpa koneksi jaringan.
