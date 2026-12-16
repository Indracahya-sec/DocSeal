# Desain: Ganti font & warna Web UI ke tema "Ruang Kendali"

Tanggal: 2026-12-13 · Ukuran: perubahan kecil

## Tujuan & alasan
Tampilan web sekarang (navy/slate + aksen biru muda + font bawaan sistem) terasa kaku dan
"kelihatan AI". Pengguna ingin font dan warna yang lebih berkarakter tanpa mengubah logika.
Dari tiga mockup (A Arsip Dinas, B Segel Lak, C Ruang Kendali) pengguna memilih **C**.

## Sasaran
- Tema gelap grafit hangat dengan aksen amber, font Public Sans + JetBrains Mono.
- Berlaku di ketiga halaman: login, dashboard, error.
- Tetap lolos kontras WCAG AA (≥ 4.5:1 untuk teks, termasuk teks di atas tombol).

## Bukan sasaran / anti-sasaran
- Tidak mengubah tata letak, struktur HTML, route Flask, atau JS. Logika tetap sama.
- Tidak boleh memuat aset dari internet (CDN / Google Fonts). Gagal jika halaman butuh online.
- Tidak menambah framework CSS (Tailwind/Bootstrap) atau build step.

## Pendekatan yang dipertimbangkan
1. **Ganti token warna & font di `static/css/app.css` + self-host font `.woff2`** — dipilih.
   Semua warna sudah lewat variabel CSS dan ketiga template memakai satu stylesheet, jadi
   perubahannya terpusat dan risikonya rendah.
2. Pindah ke Tailwind yang di-build lokal — butuh Node/build step dan menulis ulang kelas di
   template; berlebihan untuk ganti font & warna.
3. Pakai font sistem saja (tanpa file font) — tidak memenuhi tujuan: font sistem justru bagian
   dari kesan kaku.

## Rancangan
- **Font** (lisensi SIL OFL, disimpan di `src/web/static/fonts/` beserta file lisensinya):
  - Public Sans 400/600/700 → teks & judul.
  - JetBrains Mono 400/500 → hash, `code`.
  - `@font-face` dengan `font-display: swap` dan fallback `system-ui` / `ui-monospace`.
- **Palet** (dari mockup C):
  - Latar `#161719`, permukaan `#1F2023`, header `#1E1F22`, garis `#2E3034`, garis input `#4A4C51`.
  - Teks `#ECE8E1`, teks redup `#A39E95`, label `#C9C3B8`.
  - Aksen amber `#E3A53C` (judul kartu, fokus, tombol utama dengan teks gelap `#1A1408`).
  - Status: sukses hijau `#6FBF8E`/latar `#1B2A20`, bahaya `#F2A49A`/latar `#3D1E1C`,
    peringatan `#F0C67A`/latar `#3A3022`.
  - Tombol sekunder bergaris abu, tombol bahaya merah bata, tombol kripto (kunci/buka)
    diberi warna tersendiri yang selaras (bukan ungu default).
- Warna hardcode yang tersisa di CSS (mis. `#fbbf24`, `#fca5a5`, `#c4b5fd`) diganti variabel.
- Badge role ala "chip" amber, status di tabel jadi pil berlatar seperti mockup.

## Diserahkan ke pembangun
Nilai hover/aktif, warna tombol kripto, dan penyesuaian kecil kontras, asal tetap AA dan
selaras dengan mockup C. Verifikasi: `pytest` tetap lulus, cek visual tiga halaman, dan tidak
ada request jaringan keluar saat halaman dibuka.
