# Pemakaian RAM dan CPU

**Pertanyaan dosen:** apakah web SecPipe memberatkan laptop saat dijalankan?
**Jawaban singkat:** tidak. Server idle memakai sekitar 55.9 MB RAM dan CPU hampir 0%.
Saat memindai, CPU memakai **satu core** selama pindaian berlangsung dan RAM naik ke sekitar 100 MB.
Kasus terburuk yang masih diizinkan aplikasi (hampir 5.000 file, 72 MB kode) memakai sekitar 109.2 MB RAM
dan satu core selama sekitar satu menit.

## Cara mengukur
Alat: `python tools/measure_resources.py` (psutil, sampel tiap 0,1 detik, menjumlahkan proses server dan turunannya).
Alat ini menyalakan server, login, mengunggah ZIP, mengunduh laporan HTML dan PDF, lalu mencatat tiap fase.

## Hasil pengukuran awal (lingkungan pengembangan, BUKAN laptop kalian)
Mesin: Linux-6.18.44-fc-v5796-x86_64-with-glibc2.39, 1 core, RAM 3.9 GB, Python 3.12.3, mode offline (tanpa OSV.dev).

### A. Proyek kecil dan menengah
- `samples/dummy_project`: 6 file, ZIP 2 KB, waktu pindai **0.02 detik**
- `/tmp/bigtarget`: 276 file, ZIP 990 KB, waktu pindai **3.51 detik**

| Fase | Detik | RAM puncak (MB) | RAM rata-rata (MB) | CPU puncak* | CPU rata-rata* |
|---|---|---|---|---|---|
| 1_idle | 2.9 | 55.9 | 55.9 | 9.9% | 0.3% |
| 2_scan_1_dummy_project | 0.0 | 57.1 | 57.1 | 19.8% | 19.8% |
| 3_report_1 | 0.3 | 92.9 | 87.3 | 99.1% | 85.7% |
| 2_scan_2_bigtarget | 3.5 | 96.2 | 96.1 | 105.4% | 97.1% |
| 3_report_2 | 0.0 | 94.3 | 94.3 | 108.9% | 108.9% |
| 4_idle_after | 2.8 | 94.3 | 94.3 | 9.9% | 0.3% |

### B. Kasus terburuk yang diizinkan (mendekati batas 5.000 file)
- `/tmp/worst`: 4968 file, ZIP 17845 KB, waktu pindai **63.67 detik**

| Fase | Detik | RAM puncak (MB) | RAM rata-rata (MB) | CPU puncak* | CPU rata-rata* |
|---|---|---|---|---|---|
| 1_idle | 4.9 | 55.8 | 55.8 | 9.5% | 0.2% |
| 2_scan_1_worst | 63.6 | 61.9 | 61.9 | 109.0% | 98.4% |
| 3_report_1 | 1.5 | 109.2 | 102.0 | 108.9% | 98.0% |
| 4_idle_after | 2.9 | 109.2 | 109.2 | 98.5% | 3.3% |

\* Persen dari **satu** core (100% = satu core penuh). Mesin ukur hanya punya 1 core, jadi angkanya mendekati 100% saat memindai.
Pada laptop 8 core, 100% satu core setara sekitar 12% dari total CPU. File JSON mentah ada di `docs/audit/`.

## Mengapa ringan
- Tidak ada database, model AI, atau proses latar belakang. Server idle tidak melakukan apa pun.
- Pemindaian berupa regex satu thread yang membaca file satu per satu (maksimal 1 MB per file), bukan memuat seluruh proyek ke memori.
- Batas bawaan: ZIP 50 MB, 5.000 file, 200 MB hasil ekstrak, **2 pemindaian bersamaan** (`SECPIPE_MAX_SCANS`), 6 pemindaian per menit per pengguna.
- Folder sementara dihapus setelah selesai. Hasil disimpan di memori, maksimal 50 terakhir.

## Yang perlu diperhatikan
- RAM **tidak turun lagi** setelah laporan PDF dibuat (sekitar 94-109 MB): hasil tersimpan di memori dan Python menahan memori yang sudah dipakai. Ini normal dan terbatas oleh batas 50 hasil.
- Audit OSV.dev menambah **waktu tunggu jaringan**, bukan beban CPU/RAM. Run pertama bisa sekitar 1 menit, berikutnya cepat karena cache.
- Pemindaian berjalan di thread server: saat memindai proyek sangat besar, halaman lain bisa terasa lebih lambat, tetapi tetap melayani.

## Ukur di laptop kalian (wajib untuk laporan)
1. Aktifkan venv, lalu jalankan: `python tools/measure_resources.py --online`
   (tambahkan `--target "D:\folder\proyek-besar"` untuk proyek lain).
2. Salin tabel dari layar ke bagian di bawah ini.
3. Pengukuran manual pembanding: buka **Task Manager** (`Ctrl+Shift+Esc`) -> tab *Details* -> cari `python.exe` -> lihat kolom *Memory* dan *CPU* saat memindai.

### Hasil di laptop tim (isi setelah mengukur)
| Spesifikasi laptop | CPU | RAM total | RAM puncak server | CPU puncak | Waktu pindai proyek demo |
|---|---|---|---|---|---|
| (isi) | (isi) | (isi) | (isi) | (isi) | (isi) |
