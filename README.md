# DocSeal — Sistem Proteksi, Verifikasi Integritas, dan Tata Kelola Arsip Digital

**DocSeal** adalah sistem perlindungan dokumen digital berbasis *on-premise* lokal yang dirancang untuk menjaga keaslian berkas (*integrity*), kerahasiaan arsip sensitif (*confidentiality*), serta akuntabilitas aktivitas pengguna (*non-repudiation*) melalui skema berjenjang **Maker-Checker Approval**.

Proyek ini dikembangkan untuk mata kuliah **Applied Cyber Security** dengan implementasi pada **Kantor Kementerian Haji dan Umrah Kabupaten Tabanan**.

> **Catatan Etika & Keamanan Data:** Seluruh pengujian dan simulasi bawaan pada repositori ini menggunakan **100% Data Dummy (Fiktif)** pada lingkungan lokal terisolasi (*On-Premise Environment*) dan seluruh berkas di dalam folder `data/` dikecualikan dari repositori publik melalui `.gitignore`.

---

## Tim Pengembang
* **Indra**
* **Bagas**
* **Yosuanry**

---

## Fitur Keamanan & Operasional Utama

1. **SHA-256 Integrity Verification, Chunking, & Batch Scan:**
   * Menghitung sidik jari digital (*cryptographic hash*) berkas secara bertahap per blok `4096 bytes` (4 KB) untuk efisiensi memori dan mendeteksi modifikasi sekecil 1 bit (*Avalanche Effect*).
   * Dilengkapi fitur **Batch Integrity Scan** untuk memindai keutuhan seluruh arsip lokal yang telah disetujui (`APPROVED`) guna mendeteksi kehilangan file fisik (`MISSING`) atau manipulasi langsung di media penyimpanan (*Direct Disk Tampering* / `MODIFIED`).
   * **Cetak Berita Acara Verifikasi (PDF Resmi):** Menerbitkan dokumen Berita Acara Verifikasi berkop **Kantor Kementerian Haji dan Umrah Kabupaten Tabanan** secara otomatis setelah pemeriksaan keaslian dokumen.
2. **Maker-Checker Document Approval, Smart Deduplication, & Auto-Versioning:**
   * **Alur Persetujuan Berjenjang (*Maker-Checker*):** Berkas yang diunggah oleh `Staf` otomatis masuk ke antrean `PENDING` dan baru sah menjadi arsip resmi setelah disetujui (`APPROVED`) atau ditolak (`REJECTED`) oleh `Operator` atau `Admin` (baik via CLI maupun Web UI). Unggahan langsung oleh `Operator` / `Admin` otomatis berstatus `APPROVED`.
   * Menolak pengunggahan ulang berkas yang memiliki nilai hash SHA-256 identik 100% meskipun nama filenya diubah.
   * Menaikkan versi dokumen secara otomatis (`v1` -> `v2`, dst.) apabila dokumen dengan nama entitas yang sama diperbarui isinya, tanpa menimpa file fisik versi sebelumnya.
3. **AES-256-GCM File Encryption & Decryption (`.seal`):**
   * Mengunci berkas sensitif (*Data-at-Rest*) yang telah berstatus `APPROVED` menggunakan algoritma **AES-256 mode GCM (*Galois/Counter Mode*)** dengan penurunan kunci **PBKDF2-HMAC-SHA256** (100.000 iterasi, 16-byte *Salt*, dan 12-byte *Nonce*).
   * Dilengkapi *Authentication Tag* bawaan untuk menolak dekripsi jika *passphrase* salah atau file `.seal` telah dimodifikasi.
4. **Role-Based Access Control (RBAC), Sesi CLI Bertanda Tangan HMAC, & Brute-Force Protection:**
   * Pembatasan hak akses ketat berdasarkan 4 peran fungsional instansi (`Admin`, `Operator`, `Staf`, `Auditor`), manajemen pengguna (`MANAGE_USERS`) khusus Admin, serta fitur **Ganti Password Mandiri** untuk seluruh pegawai.
   * Sesi login CLI wajib memasukkan sandi tersembunyi (*interactive password prompt*), dilindungi tanda tangan kriptografi `HMAC-SHA256` pada `.cli_session`, serta dapat diakhiri kapan saja dengan perintah `logout` / `exit`.
   * Pengamanan kredensial menggunakan *salted PBKDF2-HMAC-SHA256*, proteksi *Timing Attack* (`hmac.compare_digest`), serta penguncian akun sementara (*Account Lockout*) apabila terjadi ≥ 5 kali gagal login beruntun dalam 15 menit terakhir.
5. **Database-Enforced Immutable Audit Trail, CSV Export, & System Backup (`.ZIP`):**
   * Pencatatan jejak aktivitas bersifat *append-only* untuk melacak waktu, pelaku, jenis aksi (`LOGIN`, `LOGOUT`, `UPLOAD`, `APPROVE`, `REJECT`, `VERIFY`, `EXPORT_CERTIFICATE`, `BATCH_SCAN`, `ENCRYPT`, `DECRYPT`, `DOWNLOAD_SEAL`, `MANAGE_USERS`, `CHANGE_PASSWORD`, `EXPORT_LOGS`, `SYSTEM_BACKUP`), dan status hasilnya (termasuk percobaan `ACCESS_DENIED`).
   * Dilindungi oleh **SQLite Triggers** (`BEFORE UPDATE` dan `BEFORE DELETE`) yang memblokir upaya modifikasi maupun penghapusan log secara paksa, mendukung ekspor laporan ke `.CSV`, serta fitur **Backup Sistem & Arsip Satu Klik (`.ZIP`)** khusus Admin.
6. **Input Validation & Anti-Path Traversal Hardening:**
   * Memverifikasi *magic header* 5-byte pertama berkas unggahan (`%PDF-`), membatasi ukuran maksimum berkas (`MAX_FILE_SIZE = 10 MB`) untuk mencegah *Memory Exhaustion DoS*, mengisolasi path menggunakan `Path.resolve().is_relative_to()`, dan menggunakan *SQL Parameterization* (`?`) 100%.
7. **Dual Interface (CLI Ringkas & Local Web UI) + 1-Click Launcher:**
   * Dapat dioperasikan melalui antarmuka baris perintah (CLI) dengan argumen posisional ringkas maupun antarmuka Web Lokal (Flask) bebas ketergantungan internet (*offline-ready*) melalui *launcher* satu klik (`Start_DocSeal.bat` untuk Windows dan `start_docseal.sh` untuk Linux).

---

## Struktur Arsitektur Proyek

```text
DocSeal/
├── main.py                              # Entry point utama Server Web UI Lokal
├── docseal                              # Wrapper CLI singkat (./docseal <command>)
├── Start_DocSeal.bat                    # Launcher 1-klik untuk komputer Windows mitra
├── start_docseal.sh                     # Launcher 1-klik untuk komputer Linux/macOS
├── run_demo.py                          # Skrip simulasi otomatis end-to-end (1-click demo)
├── pytest.ini                           # Konfigurasi path pengujian otomatis pytest
├── requirements.txt                     # Daftar dependensi pustaka Python
├── docs/
│   ├── FLOWCHART_ARSITEKTUR.md          # Flowchart interaktif arsitektur & tautan baris kode
│   └── DOKUMEN_SERAH_TERIMA_MITRA.md    # Template BAST, Form UAT, & SOP untuk instansi mitra
├── data/
│   ├── docseal.db                       # Database SQLite3 lokal (Users, Documents, Audit Logs)
│   ├── dummy_docs/                      # Penyimpanan berkas PDF & Berita Acara Verifikasi
│   └── encrypted/                       # Penyimpanan berkas terenkripsi (.seal)
├── src/
│   ├── config.py                        # Konfigurasi path, batas ukuran file, & sanitasi path
│   ├── core/                            # Mesin kriptografi & logika keamanan inti
│   │   ├── audit.py                     # Pencatat audit_logs, ekspor CSV, & backup sistem (.zip)
│   │   ├── crypto.py                    # Enkripsi & dekripsi dokumen dengan AES-256-GCM
│   │   ├── hasher.py                    # Validasi PDF, SHA-256, approval, versioning, & batch scan
│   │   └── rbac.py                      # Autentikasi, ganti password, lockout, & matriks 4 role
│   ├── database/                        # Manajemen database SQLite3
│   │   ├── connection.py                # Context manager db_session() & PRAGMA foreign_keys
│   │   ├── models.py                    # Skema tabel & Trigger Immutable Audit Trail
│   │   └── seed.py                      # Inisialisasi skema & 4 akun default RBAC
│   ├── cli/
│   │   └── main_cli.py                  # Antarmuka Command Line Interface (sesi login & argumen ringkas)
│   └── web/
│       ├── app.py                       # Backend server Web UI lokal (Flask)
│       └── templates/                   # Antarmuka HTML (login.html & dashboard.html)
└── tests/
    ├── generate_dummy.py                # Generator PDF dummy paragraf & Berita Acara Verifikasi PDF
    ├── test_crypto.py                   # Unit test otomatis modul AES-256-GCM
    ├── test_hasher.py                   # Unit test otomatis modul SHA-256 & Versioning
    └── test_rbac_audit_web.py           # Unit test RBAC, Approval, Immutable Trigger, & Web UI
```

* **Diagram Alur Kode Interaktif:** Lihat [docs/FLOWCHART_ARSITEKTUR.md](docs/FLOWCHART_ARSITEKTUR.md).
* **Dokumen BAST, Form UAT, & Panduan Dokumentasi Mitra:** Lihat [docs/DOKUMEN_SERAH_TERIMA_MITRA.md](docs/DOKUMEN_SERAH_TERIMA_MITRA.md).

---

## Matriks Hak Akses (RBAC) & Pembagian Tugas Pegawai

Saat database diinisialisasi (`seed.py`), sistem menyediakan 4 akun bawaan sesuai struktur tata kelola arsip instansi:

| Role | Username | Password | Hak Akses (`ROLE_PERMISSIONS`) | Fungsi & Tugas Utama |
| :--- | :--- | :--- | :--- | :--- |
| **Admin** | `admin` | `admin123` | `UPLOAD`, `APPROVE`, `VERIFY`, `ENCRYPT`, `DECRYPT`, `VIEW_LOGS`, `MANAGE_USERS` | Pengelola penuh sistem: manajemen akun pegawai baru, persetujuan dokumen, operasi kriptografi, audit log, serta backup sistem `.ZIP`. |
| **Operator** | `operator` | `operator123` | `UPLOAD`, `APPROVE`, `VERIFY`, `ENCRYPT`, `DECRYPT` | Petugas teknis arsip (*Checker*): meninjau (`approve`/`reject`) unggahan Staf, mengunggah revisi resmi, serta mengenkripsi/mendekripsi arsip `.seal`. |
| **Staf** | `staf` | `staf123` | `UPLOAD`, `VERIFY` | Petugas pelayanan (*Maker*): mengajukan berkas baru ke antrean `PENDING`, memverifikasi keaslian dokumen, mencetak Berita Acara PDF, & *Batch Scan*. |
| **Auditor** | `auditor` | `auditor123` | `VERIFY`, `VIEW_LOGS` | Pengawas independen: memeriksa keutuhan seluruh arsip (`scan`/`verify`) dan mengekspor jejak *Immutable Audit Trail* ke `.CSV` tanpa hak ubah data. |

---

## Cara Instalasi & Menjalankan Sistem

### A. Menjalankan Cepat dengan Launcher Satu Klik
* **Linux / macOS:**
  ```bash
  ./start_docseal.sh
  ```
* **Windows (PC Kantor Mitra):**
  Klik 2x pada berkas **`Start_DocSeal.bat`**.

### B. Instalasi Manual dari Awal
1. **Masuk ke direktori proyek dan aktifkan *Virtual Environment* (`venv`):**
   ```bash
   cd ~/Desktop/DocSeal
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Inisialisasi Database SQLite3 & Akun Default RBAC:**
   ```bash
   python3 -m src.database.seed
   ```

3. **Bangkitkan Berkas PDF Dummy untuk Pengujian:**
   ```bash
   python3 -m tests.generate_dummy --default
   ./docseal generate Surat_Rekomendasi_01
   ```

4. **Jalankan Server Web UI Lokal (`http://127.0.0.1:5000`):**
   ```bash
   python3 main.py
   ```

---

## Panduan Penggunaan Antarmuka CLI & Alur Demo Per Role

Gunakan wrapper `./docseal` (atau `python3 -m src.cli.main_cli` di Windows). Setiap pegawai cukup melakukan `login` satu kali (wajib memasukkan sandi secara interaktif) dan mengakhiri sesi dengan `exit` / `logout`. Argumen file otomatis mengenali berkas di `data/dummy_docs/` tanpa perlu menuliskan path panjang atau ekstensi `.pdf`.

### Persiapan Awal (Opsional: Reset Bersih & Buat Dokumen Dummy)
```bash
# Reset database & arsip percobaan agar ID kembali mulai dari 1
./docseal reset -y

# Bangkitkan paket dokumen simulasi bawaan & dokumen paragraf interaktif
python3 -m tests.generate_dummy --default
./docseal generate Surat_Rekomendasi_01
```

### 1. Role STAF (*Maker* — Pengajuan Berkas & Pemeriksaan Layanan)
```bash
./docseal login staf                  # Masukkan sandi: staf123

# Unggah berkas jamaah -> otomatis masuk status PENDING menunggu persetujuan
./docseal upload Berkas_Jamaah_01
./docseal upload Berkas_Salah_02

# Uji pembatasan RBAC: Staf ditolak jika mencoba menyetujui dokumen sendiri
./docseal approve 1                   # [ACCESS_DENIED]

./docseal exit
```

### 2. Role OPERATOR (*Checker* — Review Approval, Versioning, & Enkripsi `.seal`)
```bash
./docseal login operator              # Masukkan sandi: operator123

# Cek daftar antrean dokumen PENDING dari Staf, lalu setujui / tolak (bisa pakai ID atau Nama)
./docseal pending
./docseal approve 1
./docseal reject 2

# Unggah dokumen langsung oleh Operator -> otomatis berstatus APPROVED
./docseal upload Surat_Rekomendasi_01

# Uji Smart Deduplication (ditolak) & Auto-Versioning (otomatis naik ke v2)
./docseal upload Berkas_Jamaah_01_Copy
./docseal upload Berkas_Jamaah_01_Revisi Berkas_Jamaah_01

# Verifikasi integritas dokumen & terbitkan Berita Acara Verifikasi PDF resmi (--cert)
./docseal verify 1 Berkas_Jamaah_01 --cert

# Kunci arsip sensitif ke format AES-256-GCM (.seal) & dekripsi kembali
./docseal encrypt 1 KunciRahasia2026
./docseal decrypt 1 KunciRahasia2026

./docseal exit
```

### 3. Role AUDITOR (Pengawasan Independen & Ekspor Laporan Audit)
```bash
./docseal login auditor               # Masukkan sandi: auditor123

# Pindai keutuhan seluruh arsip yang telah APPROVED sekaligus (Batch Integrity Scan)
./docseal scan

# Tampilkan 20 riwayat Audit Trail terbaru (termasuk bukti ACCESS_DENIED) & ekspor ke CSV
./docseal logs
./docseal export

./docseal exit
```

### 4. Role ADMIN (Manajemen Akun Pegawai & Backup Sistem Lengkap)
```bash
./docseal login admin                 # Masukkan sandi: admin123

# Lihat daftar akun pegawai, tambah akun baru, & ganti sandi mandiri
./docseal users
./docseal add-user staf_tabanan staf2026 staf
./docseal passwd

# Lihat seluruh arsip terdaftar & buat paket Backup Sistem Lengkap (.ZIP)
./docseal list
./docseal backup

./docseal exit
```

---

## Pengujian Otomatis & Validasi Keamanan Kode

Proyek ini telah dilengkapi rangkaian verifikasi fungsional, *linter*, dan pemindaian keamanan statis (*SAST*):

```bash
./venv/bin/ruff check src/ tests/
./venv/bin/bandit -r src/
./venv/bin/python -m pytest -v
```
