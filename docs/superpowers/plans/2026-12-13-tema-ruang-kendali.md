# Tema "Ruang Kendali" Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ganti font & warna Web UI DocSeal ke tema gelap grafit + amber (mockup C) tanpa mengubah logika.

**Architecture:** Font Public Sans & JetBrains Mono di-self-host sebagai `.woff2` di `src/web/static/fonts/`, dimuat lewat `@font-face` di `app.css`. Palet diganti lewat variabel `:root` dan warna hardcode diganti variabel. Template, route, dan JS tidak diubah.

**Tech Stack:** CSS murni, Flask static, pytest.

**Spec:** `docs/superpowers/specs/2026-12-13-tema-ruang-kendali-design.md`

## Global Constraints
- Tanpa request jaringan keluar saat halaman dibuka (tidak ada CDN / Google Fonts).
- Tidak mengubah HTML template, route Flask, atau `app.js`.
- Kontras teks ≥ 4.5:1 (WCAG AA), termasuk teks di atas tombol.
- Font berlisensi SIL OFL, file lisensi ikut disimpan.

## Review Focus
- Halaman dibuka tanpa internet → font tetap tampil (file lokal), tidak ada URL `http` di CSS. Test: `test_css_has_no_external_urls`.
- File font yang dirujuk `@font-face` benar-benar ada dan dilayani Flask (200). Test: `test_font_files_served`.
- Teks di tombol amber terbaca → tombol utama memakai teks gelap, bukan putih.
- Hasil verifikasi gagal / sukses tetap jelas beda warna dengan latar gelap.
- Hash panjang tetap pakai font mono dan tidak merusak tabel di layar sempit.

---

### Task 1: Self-host font + tema warna

**Files:**
- Create: `src/web/static/fonts/` (`public-sans-{400,600,700}.woff2`, `jetbrains-mono-{400,500}.woff2`, `OFL-PublicSans.txt`, `OFL-JetBrainsMono.txt`)
- Modify: `src/web/static/css/app.css`
- Test: `tests/test_web_theme.py`

- [ ] **Step 1: Tulis test yang gagal** — `test_css_has_no_external_urls` (app.css tidak mengandung `http://`/`https://`/`@import`), `test_font_files_served` (setiap `url(...)` di app.css → GET `/static/...` status 200 lewat Flask test client).
- [ ] **Step 2: Jalankan** `./venv/bin/python -m pytest tests/test_web_theme.py -v` → FAIL (belum ada `@font-face`/file font).
- [ ] **Step 3: Unduh font** latin subset dari paket Fontsource beserta LICENSE ke `src/web/static/fonts/`.
- [ ] **Step 4: Ubah `app.css`** — `@font-face` (swap), palet dari spec di `:root`, ganti warna hardcode ke variabel, tombol utama amber + teks `#1A1408`, status jadi pil berlatar.
- [ ] **Step 5: Jalankan** `./venv/bin/python -m pytest -v` → semua PASS.
- [ ] **Step 6: Cek visual** login, dashboard (role admin), error 404 via screenshot headless.
