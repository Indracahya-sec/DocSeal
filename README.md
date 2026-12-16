# DocSeal: Proteksi, Verifikasi Integritas, dan Tata Kelola Arsip Digital

**DocSeal** menjaga arsip PDF kantor tetap asli, rahasia, dan bisa dipertanggungjawabkan. Setiap dokumen dicatat sidik jari SHA-256-nya, dokumen sensitif bisa dikunci dengan AES-256-GCM, dokumen dari Staf baru sah setelah disetujui Operator atau Admin (*maker-checker*), dan setiap tindakan pengguna masuk ke log audit yang tidak bisa diubah. Semuanya berjalan di satu komputer kantor (*on-premise*) tanpa internet, lewat Web UI lokal maupun CLI.

Proyek ini dibuat untuk mata kuliah **Applied Cyber Security** dengan studi kasus **Kantor Kementerian Haji dan Umrah Kabupaten Tabanan**.

> **Catatan etika data:** seluruh pengujian dan simulasi di repositori ini memakai **data dummy (fiktif)**. Isi folder `data/` (database, PDF, file `.seal`, CSV, backup) dikecualikan dari repositori lewat `.gitignore`.

<p align="center">
  <img src="docs/screenshots_role/04_operator_web.png" alt="Dashboard DocSeal untuk role Operator" width="820">
  <br><em>Dashboard Operator: daftarkan dokumen, cek keaslian, kunci/buka dokumen, dan setujui pengajuan Staf.</em>
</p>

## Tim pengembang

* **Indra**
* **Bagas**
* **Yosuanry**

---

## Tampilan aplikasi

Web UI memakai tema gelap "Ruang Kendali" (aksen amber, font Public Sans dan JetBrains Mono). Semua CSS, JS, dan font disimpan di `src/web/static/`, jadi halaman tetap tampil utuh tanpa koneksi internet. Isi dashboard menyesuaikan role yang sedang login.

<table>
  <tr>
    <td width="50%" align="center"><img src="docs/screenshots_role/01_login.png" alt="Halaman login"><br><b>Login</b></td>
    <td width="50%" align="center"><img src="docs/screenshots_role/02_staf_web.png" alt="Dashboard Staf"><br><b>Staf</b>: ajukan dokumen (status Menunggu) dan cek keaslian</td>
  </tr>
  <tr>
    <td align="center"><img src="docs/screenshots_role/06_auditor_web.png" alt="Dashboard Auditor"><br><b>Auditor</b>: cek keaslian dan pindai semua arsip</td>
    <td align="center"><img src="docs/screenshots_role/07_auditor_log.png" alt="Log aktivitas Auditor"><br><b>Log aktivitas</b>: jejak audit yang tidak bisa diubah, bisa diunduh sebagai CSV</td>
  </tr>
  <tr>
    <td colspan="2" align="center"><img src="docs/screenshots_role/09_admin_web.png" alt="Dashboard Admin" width="640"><br><b>Admin</b>: semua fitur, ditambah kelola pengguna dan unduh backup <code>.zip</code></td>
  </tr>
</table>

<details>
<summary><b>Tampilan CLI per role</b> (klik untuk membuka)</summary>

| Role | Tangkapan layar |
| :--- | :--- |
| Staf | ![CLI Staf](docs/screenshots_role/03_staf_cli.png) |
| Operator | ![CLI Operator](docs/screenshots_role/05_operator_cli.png) |
| Auditor | ![CLI Auditor](docs/screenshots_role/08_auditor_cli.png) |
| Admin | ![CLI Admin](docs/screenshots_role/10_admin_cli.png) |

</details>

---

## Cara kerja singkat

```mermaid
flowchart LR
    A[Staf unggah PDF] --> B{Validasi<br>header %PDF- dan maks 10 MB}
    B -- gagal --> X[Ditolak]
    B -- lolos --> C[Hitung SHA-256<br>per blok 4 KB]
    C --> D{Hash sudah ada?}
    D -- ya --> X2[DUPLICATE, tidak disimpan]
    D -- nama sama, isi beda --> E[Versi baru v2, v3, ...]
    D -- baru --> F[Versi v1]
    E --> G[Status PENDING]
    F --> G
    G --> H{Operator / Admin}
    H -- Setujui --> I[APPROVED: arsip resmi]
    H -- Tolak --> J[REJECTED]
    I --> K[Verifikasi salinan + Berita Acara PDF]
    I --> L[Kunci ke .seal AES-256-GCM]
    I --> M[Batch scan: MODIFIED / MISSING]
```

1. **Daftar.** PDF diperiksa *magic header*-nya (`%PDF-`) dan ukurannya (maks 10 MB), lalu sidik jari SHA-256 dihitung per blok 4 KB. File yang isinya identik dengan arsip lama ditolak walaupun namanya diganti. Nama yang sama dengan isi berbeda otomatis menjadi versi berikutnya tanpa menimpa versi lama.
2. **Setujui.** Unggahan Staf berstatus `PENDING` sampai Operator atau Admin menyetujui (`APPROVED`) atau menolaknya (`REJECTED`). Unggahan Operator dan Admin langsung `APPROVED`.
3. **Periksa.** Salinan dokumen dibandingkan dengan hash yang tercatat. Hasilnya bisa dicetak sebagai Berita Acara Verifikasi (PDF berkop instansi). *Batch scan* memeriksa semua arsip `APPROVED` di disk sekaligus dan melaporkan file yang berubah (`MODIFIED`) atau hilang (`MISSING`).
4. **Kunci.** Dokumen `APPROVED` bisa dienkripsi menjadi `.seal` dengan passphrase. Passphrase salah atau file `.seal` yang diutak-atik membuat dekripsi gagal karena *authentication tag* GCM tidak cocok.
5. **Catat.** Setiap tindakan, termasuk percobaan yang ditolak (`ACCESS_DENIED`), tersimpan di tabel `audit_logs`. Trigger SQLite memblokir `UPDATE` dan `DELETE` pada tabel itu.

---

## Fitur keamanan

| Area | Implementasi |
| :--- | :--- |
| Integritas | SHA-256 per blok 4096 byte, deteksi duplikat, *auto-versioning*, batch scan, Berita Acara Verifikasi PDF |
| Kerahasiaan | AES-256-GCM, kunci diturunkan dengan PBKDF2-HMAC-SHA256 (100.000 iterasi, salt 16 byte, nonce 12 byte), ekstensi `.seal` |
| Akses | RBAC 4 role, alur *maker-checker*, password ber-salt PBKDF2-HMAC-SHA256, perbandingan `hmac.compare_digest`, akun dikunci sementara setelah 5 kali gagal login dalam 15 menit |
| Sesi CLI | Sandi diketik tersembunyi, file `.cli_session` ditandatangani HMAC-SHA256, akhiri dengan `logout` / `exit` |
| Web | Token CSRF di setiap form POST, cookie sesi `HttpOnly` dan `SameSite=Lax`, batas unggah 10 MB, halaman error sendiri, aset 100% lokal |
| Input | Validasi header PDF, isolasi path dengan `Path.resolve().is_relative_to()`, query SQL berparameter (`?`) |
| Audit | Log *append-only* dijaga trigger `BEFORE UPDATE` / `BEFORE DELETE`, ekspor CSV, backup sistem `.zip` khusus Admin |

Aksi yang tercatat di log: `LOGIN`, `LOGOUT`, `UPLOAD`, `APPROVE`, `REJECT`, `VERIFY`, `EXPORT_CERTIFICATE`, `BATCH_SCAN`, `ENCRYPT`, `DECRYPT`, `DOWNLOAD_SEAL`, `MANAGE_USERS`, `CHANGE_PASSWORD`, `EXPORT_LOGS`, `SYSTEM_BACKUP`. Waktu ditampilkan dalam zona waktu lokal server (misalnya WITA).

---

## Hak akses per role

`seed.py` membuat 4 akun bawaan berikut. **Ganti password-nya sebelum dipakai di luar demo.**

| Role | Username | Password | Izin (`ROLE_PERMISSIONS`) | Tugas |
| :--- | :--- | :--- | :--- | :--- |
| **Admin** | `admin` | `admin123` | `UPLOAD`, `APPROVE`, `VERIFY`, `ENCRYPT`, `DECRYPT`, `VIEW_LOGS`, `MANAGE_USERS` | Mengelola akun pegawai, menyetujui dokumen, operasi kriptografi, membaca log, membuat backup `.zip` |
| **Operator** | `operator` | `operator123` | `UPLOAD`, `APPROVE`, `VERIFY`, `ENCRYPT`, `DECRYPT` | *Checker*: meninjau unggahan Staf, mengunggah revisi resmi, mengunci dan membuka `.seal` |
| **Staf** | `staf` | `staf123` | `UPLOAD`, `VERIFY` | *Maker*: mengajukan dokumen ke antrean `PENDING`, mengecek keaslian, mencetak Berita Acara |
| **Auditor** | `auditor` | `auditor123` | `VERIFY`, `VIEW_LOGS` | Pengawas: memeriksa keutuhan arsip dan mengekspor log ke CSV tanpa hak mengubah data |

Semua role bisa mengganti password sendiri dan menjalankan batch scan.

---

## Instalasi dan menjalankan

Butuh Python 3.10 atau lebih baru.

### A. Launcher satu klik

* **Linux / macOS:** `./start_docseal.sh`
* **Windows:** klik dua kali `Start_DocSeal.bat`

Launcher menyiapkan database (jika belum ada) lalu membuka server di `http://127.0.0.1:5000`.

### B. Instalasi manual

```bash
git clone https://github.com/Indracahya-sec/DocSeal.git
cd DocSeal
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
pip install -e .                  # memasang perintah `docseal`

python3 -m src.database.seed      # buat tabel, trigger, dan 4 akun bawaan
python3 -m tests.generate_dummy --default   # buat PDF dummy di data/dummy_docs/
python3 main.py                   # Web UI di http://127.0.0.1:5000
```

### Variabel lingkungan

| Variabel | Fungsi |
| :--- | :--- |
| `DOCSEAL_SECRET_KEY` | Kunci sesi Flask. Jika kosong, dibuat acak setiap server dinyalakan (semua sesi login hilang saat restart). |
| `DOCSEAL_DEMO=1` | Mode demo: menampilkan akun simulasi di halaman login dan tombol "Buat PDF Contoh" di dashboard. |

Contoh: `DOCSEAL_DEMO=1 python3 main.py`

---

## Memakai CLI

Semua perintah dijalankan dari **shell interaktif DocSeal**. Masuk sekali dari terminal:

```bash
source venv/bin/activate   # setelah `pip install -e .`
docseal                    # tanpa venv aktif: ./docseal
```

Prompt `[belum-login@docseal]>` muncul. Dari sini perintah diketik langsung tanpa awalan apa pun: `login admin`, `status`, `upload ...`. Ketik `logout` untuk ganti akun, `help` untuk daftar perintah, dan `exit` untuk kembali ke terminal.

Nama file otomatis dicari di `data/dummy_docs/`, jadi cukup tulis `Berkas_Jamaah_01` tanpa path dan tanpa `.pdf`. Sandi, passphrase enkripsi, dan sandi akun baru selalu ditanyakan secara tersembunyi, tidak diketik sebagai argumen.

### Persiapan demo

Reset hanya boleh dilakukan Admin dan menghapus semua PDF, jadi lakukan sebelum membuat PDF dummy:

```text
login admin                      # sandi: admin123
reset -y                         # kosongkan database & arsip (ID mulai dari 1), sesi ikut berakhir
exit
```

Kembali di terminal, buat 3 PDF dummy standar (`Berkas_Jamaah_01`, `_Copy`, `_Revisi`) lalu masuk shell lagi:

```bash
python3 -m tests.generate_dummy --default
docseal
```

### 1. Staf (maker)

```text
login staf                       # sandi: staf123
upload Berkas_Jamaah_01          # masuk antrean PENDING
generate Berkas_Salah_02 --isi "Data jamaah belum lengkap."
upload Berkas_Salah_02
approve 1                        # ditolak: ACCESS_DENIED (tercatat di log)
logout
```

### 2. Operator (checker)

```text
login operator                   # sandi: operator123
pending                          # lihat antrean
approve 1                        # bisa pakai ID atau nama dokumen
reject 2

generate Surat_Rekomendasi_01                      # isi paragraf ditanyakan, Enter kosong untuk selesai
upload Surat_Rekomendasi_01                        # langsung APPROVED
upload Berkas_Jamaah_01_Copy                       # ditolak: DUPLICATE
upload Berkas_Jamaah_01_Revisi Berkas_Jamaah_01    # jadi Berkas_Jamaah_01 v2

verify 1 Berkas_Jamaah_01 --cert # cek keaslian + Berita Acara PDF
encrypt 1                        # passphrase ditanyakan dua kali
decrypt 1
logout
```

### 3. Auditor

```text
login auditor                    # sandi: auditor123
scan                             # batch scan semua arsip APPROVED
logs                             # 20 aktivitas terbaru
export                           # data/DocSeal_Audit_Trail.csv
logout
```

### 4. Admin

```text
login admin                      # sandi: admin123
users
add-user staf_tabanan staf       # sandi akun baru ditanyakan
passwd                           # ganti sandi sendiri
list
backup                           # data/DocSeal_System_Backup.zip
exit                             # logout sekaligus keluar dari shell
```

Perintah yang sama juga bisa dijalankan satu per satu dari terminal tanpa masuk shell, misalnya `docseal list`.

Simulasi otomatis dari unggah sampai ekspor log bisa dijalankan dengan `python3 run_demo.py`. Perhatian: skrip ini menghapus `data/docseal.db` lalu membuat ulang dari awal.

---

## Struktur proyek

```text
DocSeal/
├── main.py                       # Entry point Web UI lokal
├── docseal                       # Pembuka shell CLI tanpa venv aktif, bisa dipanggil dari folder mana pun
├── Start_DocSeal.bat             # Launcher Windows
├── start_docseal.sh              # Launcher Linux/macOS
├── run_demo.py                   # Simulasi otomatis end-to-end (menghapus database lama)
├── pyproject.toml                # Paket Python + perintah `docseal`
├── requirements.txt
├── pytest.ini
├── docs/
│   ├── FLOWCHART_ARSITEKTUR.md          # Flowchart arsitektur dan tautan ke baris kode
│   ├── DOKUMEN_SERAH_TERIMA_MITRA.md    # Templat BAST, form UAT, dan SOP mitra
│   ├── LAPORAN_PROGRES_PROJECT.md
│   └── screenshots_role/                # Tangkapan layar Web UI dan CLI per role
├── data/                         # Tidak ikut di-commit
│   ├── docseal.db                # SQLite: users, documents, audit_logs
│   ├── dummy_docs/               # PDF arsip dan Berita Acara
│   └── encrypted/                # File .seal
├── src/
│   ├── config.py                 # Path, batas ukuran file, SECRET_KEY, DEMO_MODE
│   ├── core/
│   │   ├── hasher.py             # Validasi PDF, SHA-256, approval, versioning, batch scan
│   │   ├── crypto.py             # AES-256-GCM (.seal)
│   │   ├── rbac.py               # Login, lockout, ganti password, matriks 4 role
│   │   ├── audit.py              # audit_logs, ekspor CSV, backup .zip
│   │   └── timefmt.py            # Ubah timestamp UTC SQLite ke waktu lokal
│   ├── database/
│   │   ├── connection.py         # db_session() dan PRAGMA foreign_keys
│   │   ├── models.py             # Skema tabel dan trigger log immutable
│   │   └── seed.py               # Inisialisasi skema dan 4 akun bawaan
│   ├── cli/
│   │   └── main_cli.py           # CLI: shell interaktif dan perintah satu baris
│   └── web/
│       ├── app.py                # Server Flask, CSRF, RBAC per route
│       ├── templates/            # login.html, dashboard.html, error.html
│       └── static/               # app.css, JS, font lokal (lisensi OFL)
└── tests/
    ├── generate_dummy.py         # Generator PDF dummy dan Berita Acara
    ├── test_crypto.py
    ├── test_hasher.py
    ├── test_rbac_audit_web.py    # RBAC, approval, trigger immutable, route web
    └── test_web_theme.py         # Aset tema lokal, tanpa request ke internet
```

Diagram alur kode yang lebih rinci ada di [docs/FLOWCHART_ARSITEKTUR.md](docs/FLOWCHART_ARSITEKTUR.md). Dokumen serah terima untuk instansi ada di [docs/DOKUMEN_SERAH_TERIMA_MITRA.md](docs/DOKUMEN_SERAH_TERIMA_MITRA.md).

---

## Pengujian

```bash
./venv/bin/python -m pytest -v        # 32 tes, semua memakai data dummy
./venv/bin/ruff check src/ tests/     # linter
./venv/bin/bandit -r src/             # pemindaian keamanan statis (SAST)
```
