# Audit keamanan aplikasi SecPipe

Aplikasi pemindai keamanan harus lolos audit keamanannya sendiri. Dokumen ini mencatat metode, temuan, perbaikan, dan risiko tersisa.
Status per tanggal pengerjaan: audit dengan Cloudflare `security-audit-skill` **belum dijalankan** (butuh agen Claude Code berbayar milik tim);
panduannya di `docs/RUN_CLOUDFLARE_AUDIT.md`. Bagian 4 diisi setelah audit itu selesai.

## 1. Ruang lingkup dan metode
| Metode | Alat | Hasil mentah |
|---|---|---|
| SAST + secret scan + CVE oleh SecPipe sendiri (dogfooding), `samples/` dan `tests/` dikecualikan | `tools/self_audit.py` | `docs/audit/secpipe_self_scan.*` |
| SAST Python | Bandit | `docs/audit/bandit.json` |
| CVE pustaka | pip-audit | `docs/audit/pip_audit.json` |
| Tinjauan kode manual + uji serangan (input adversarial, SSRF, Zip Slip, XSS, IDOR) | uji tulisan tangan di `tests/` | `tests/test_detection.py`, `tests/test_hardening.py`, `tests/test_web.py` |
| Pengukuran beban | `tools/measure_resources.py` | `docs/RESOURCE_USAGE.md` |
| Audit AI multi-agen | Cloudflare `security-audit-skill` | bagian 4 (menunggu) |

Model ancaman: `THREAT-MODEL.md` (dibaca juga oleh skill Cloudflare).

## 2. Temuan dan perbaikan
| ID | Temuan | Tingkat | Ditemukan oleh | Status |
|---|---|---|---|---|
| F1 | **ReDoS pada regex secret scanner.** Satu baris berisi `password` diulang sekitar 200 kali (1.600 karakter) membuat pemindaian macet lebih dari 20 detik. Pengguna mana pun yang boleh mengunggah file bisa menghentikan server. Penyebab: pola `[\w.\-]*KEY[\w.\-]*` berkuantifier bersarang. | **High** | Uji input adversarial | **Diperbaiki**: kuantifier dibatasi, kata kunci dicek setelah match, baris di atas 2.000 karakter hanya diuji dengan pola linear. Tes regresi: 90 kasus, semua selesai di bawah 1,5 detik. |
| F2 | Redirect GitHub diperiksa **setelah** request dikirim, sehingga permintaan ke host lain tetap terkirim (celah SSRF kecil). | Medium | Tinjauan manual | **Diperbaiki**: redirect diikuti manual, host diperiksa sebelum tiap lompatan, hanya `github.com` dan `codeload.github.com`. Tes memastikan host asing tidak pernah dihubungi. |
| F3 | Batas ukuran upload baru ditegakkan setelah body ditulis ke disk sementara. | Medium | Tinjauan manual | **Diperbaiki**: middleware menolak `Content-Length` di atas 51 MB dengan HTTP 413 sebelum diproses. Keterbatasan: body *chunked* tanpa `Content-Length` tidak tercakup (server berjalan lokal). |
| F4 | Aplikasi tanpa autentikasi dan tanpa isolasi antar pengguna. | Medium | Revisi dosen | **Diperbaiki**: halaman login (nama saja, tanpa password sesuai permintaan), sesi bertanda tangan 8 jam, cookie HttpOnly + SameSite=Strict, token CSRF, hasil hanya bisa dibuka pembuatnya (pengguna lain mendapat 404), pembatas login, pembatas pemindaian, batas 2 pemindaian bersamaan. |
| F5 | Tanpa header keamanan; CSS Bootstrap dimuat dari CDN (risiko rantai pasok dan kebutuhan internet). | Low | Tinjauan manual | **Diperbaiki**: CSP ketat (`script-src 'self'`, `style-src 'self'`, `frame-ancestors 'none'`), nosniff, X-Frame-Options, no-store; Bootstrap 5.3.3 disimpan lokal, tanpa inline script/style; dokumentasi API dimatikan. |
| F6 | SecPipe menandai **kode aturannya sendiri** (tabel pola berisi kata `eval`, `exec`) sebagai temuan. | Low (false positive) | Self-scan | **Diperbaiki**: penanda `secpipe:ignore-file` untuk file aturan. Hasil self-scan: Grade A, 0 temuan. |
| F7 | Dependensi belum di-pin (`>=`), build tidak reproduksibel dan audit CVE tidak akurat. | Low | Self-scan (`UNPINNED_DEPENDENCY`) | **Diperbaiki**: semua versi dipin `==` dan 194 tes lulus di venv bersih dengan versi itu. |
| F8 | Isi file yang dipindai bisa menjadi markup di laporan HTML/PDF. xhtml2pdf mengambil resource dari `<img>`/`<link>`. | Medium (potensi) | Tinjauan manual | **Tidak ditemukan celah**: semua template autoescape; tes membuktikan `<img src=file:///...>` muncul sebagai teks. Tes dikunci di `tests/test_hardening.py`. |

## 3. Risiko yang diterima dan keterbatasan
| Risiko | Alasan diterima | Mitigasi |
|---|---|---|
| **Tidak ada password** (identitas hanya nama yang diketik). Dua orang yang mengetik nama sama berbagi hasil. | Persyaratan revisi dosen. | Server mengikat `127.0.0.1` secara default. Sebelum membagikan link, set `SECPIPE_ACCESS_CODE` (kode akses bersama). |
| Pillow 13.0.0 (dependensi tidak langsung dari `xhtml2pdf`), advisory GHSA-rr9w-vmjp-9cg9 pada `ImageMath` (pembagian INT32_MIN dengan -1). pip-audit tidak menampilkan versi perbaikan. | SecPipe tidak memanggil `ImageMath`, laporan tidak memuat gambar, dan konten penyerang di-escape. Jalur serangan tidak terjangkau. | Jalankan `pip-audit` berkala; perbarui Pillow begitu versi perbaikan rilis. |
| Bandit: 12 temuan, semuanya Low. Hanya **1** di kode aplikasi: B105 pada `scoring.py:12`, false positive (kunci dict bernama `"secret"` bernilai 0). Sisanya **11** di skrip alat `tools/` (B404/B603/B607 pemakaian `subprocess`, B106 string rahasia uji di `measure_resources.py`); argumennya tetap dan dikendalikan operator, bukan input pengguna. | Alat bantu pengembang, tidak ikut dijalankan server. | Tidak ada. |
| Hasil pindaian di memori dan hilang saat server restart. | Cukup untuk prototipe. | Dibatasi 50 hasil. |
| Deteksi berbasis regex, bukan analisis alur data. Bisa terlewat atau salah tandai. | Batas wajar scanner tingkat prototipe. | Tes positif/negatif (`tests/test_detection.py`); `# secpipe:ignore` untuk false positive. |
| Cache OSV di `~/.secpipe_osv_cache.json` bisa diubah pengguna lokal lain. | Butuh akses operator. | Di luar model ancaman. |

## 4. Hasil audit Cloudflare security-audit-skill (isi setelah dijalankan)
Tanggal run: ____  Model/effort: ____  Jumlah run: ____

| ID skill | Temuan | Tingkat | Putusan pemeriksa kedua | Valid? (tim) | Perbaikan / alasan ditolak |
|---|---|---|---|---|---|
| (isi) | | | | | |

Tempel `FINAL-REPORT.md` ke `docs/audit/cloudflare/`.

## 5. Mengulang audit
```powershell
python tools/self_audit.py          # SecPipe + Bandit + pip-audit, hasil di docs/audit/
python -m pytest -q tests           # termasuk tes serangan
python tools/measure_resources.py   # RAM dan CPU
```
