# Menjalankan audit dengan Cloudflare `security-audit-skill`

Skill ini open source (MIT) dari Cloudflare: https://github.com/cloudflare/security-audit-skill
Cara kerjanya: **bukan program terpisah**, melainkan "skill" untuk agen coding (Claude Code, Codex, OpenCode, Pi).
Kita cukup menulis `security audit this codebase` di dalam agen, lalu agen menjalankan alur 6 fase dengan banyak
sub-agen, setiap temuan dicek ulang oleh agen kedua yang mencoba membantahnya.

## Yang dibutuhkan
| Kebutuhan | Cek di PowerShell | Catatan |
|---|---|---|
| Node.js 18+ | `node --version` | https://nodejs.org (pilih LTS) |
| Git | `git --version` | https://git-scm.com |
| Claude Code | panel Claude Code di VS Code | Harus **sign in**. Butuh paket berbayar (Pro/Max/Team) atau kredit API |
| Waktu | | Perkiraan `advise.cjs` untuk proyek kita: 2 unit, 22 file, sekitar 25 proses agen, **kurang lebih 0,6 jam** |

**Biaya:** README skill menyebut audit repo menengah berkisar US$17-51 dan repo kecil 20-40 menit. Proyek kita jauh lebih
kecil dari "menengah", tetapi angka pastinya tidak bisa saya pastikan. Pantau pemakaian kuota/kredit di akun Claude kalian.

## Langkah 1 - siapkan salinan khusus audit
Di terminal VS Code (folder proyek `secpipe`, venv aktif):
```powershell
python tools/prepare_audit_copy.py
```
Ini membuat `..\secpipe-audit` (tanpa `samples/`, `tests/`, dan tanpa `.secpipe_secret`) lalu `git init` + commit.
Alasannya: (a) skill memerlukan repo git, (b) `samples/` berisi kerentanan **sengaja** dan rahasia palsu yang akan
dilaporkan sebagai bug sungguhan, (c) agen AI tidak boleh membaca kunci sesi, (d) agen bisa menjalankan perintah, jadi
repo asli sebaiknya tidak ikut disentuh.

## Langkah 2 - pasang skill
Skill-nya tidak memakai symlink, jadi salin biasa sudah cukup di Windows:
```powershell
git clone https://github.com/cloudflare/security-audit-skill.git $HOME\src\security-audit-skill
New-Item -ItemType Directory -Force "$HOME\.claude\skills" | Out-Null
Remove-Item -Recurse -Force "$HOME\.claude\skills\security-audit" -ErrorAction SilentlyContinue
Copy-Item -Recurse "$HOME\src\security-audit-skill\skills\security-audit" "$HOME\.claude\skills\security-audit"
Test-Path "$HOME\.claude\skills\security-audit\SKILL.md"     # harus True
```
Alternatif satu perintah: `npx skills add https://github.com/cloudflare/security-audit-skill --skill security-audit`

## Langkah 3 - buka salinan di VS Code dan mulai Claude Code
1. `File -> Open Folder` -> pilih `..\secpipe-audit` (jendela baru, **bukan** repo asli).
2. Buka panel **Claude Code**, pilih *Claude.ai subscription* (atau Console) dan login.
3. Mulai sesi **baru**, lalu tanya: `skill apa saja yang kamu punya?` -> daftar harus memuat `security-audit`.

## Langkah 4 - jalankan audit
Ketik di Claude Code:
```
security audit this codebase, output to C:\Users\<nama-kamu>\audit-results\secpipe
```
Agen akan menjalankan `advise.cjs`, menampilkan rencana (jumlah agen, waktu, biaya) dan **meminta izin** sebelum:
- menjalankan sub-agen,
- mengirim nama+versi paket publik ke OSV.dev (aman: bukan kode kita),
- mengunduh source dependensi untuk dibaca.

Jawab setuju. Gunakan effort `medium` bila ingin lebih cepat dan murah. Karena ini kode penting untuk nilai, **jalankan dua kali**
(`security audit this codebase` lagi ke folder output lain, lalu minta agen menggabungkan dengan `final-report.cjs --also`).
Satu kali jalan rata-rata hanya menemukan sekitar setengah dari total temuan (data dari README skill).

## Langkah 5 - baca hasil
Di folder output ada `FINAL-REPORT.md` (utama), `final.json`, `findings.json`, dan SARIF. Isi laporan: **Findings**
(jalur serangan, dampak, perbaikan, putusan pemeriksa kedua), **Primitives**, **Facts for the owners**, **Refuted and not security**.
Catatan penting dari pembuatnya: temuan adalah *petunjuk kuat dari membaca kode*, bukan bukti. Tidak ada kode yang dijalankan.
Konfirmasi dulu sebelum mengubah; temuan high umumnya nyata, medium/low sekitar setengahnya hanya noise atau dilebih-lebihkan.

## Langkah 6 - tindak lanjut
1. Salin `FINAL-REPORT.md` ke `docs/audit/cloudflare/` di repo asli.
2. Perbaiki temuan yang valid di repo asli (bukan di salinan), tulis tes untuk tiap perbaikan.
3. Isi tabel "Hasil audit Cloudflare" di `docs/SECURITY_AUDIT.md`.
4. Ulangi `prepare_audit_copy.py --force` dan jalankan audit lagi untuk membuktikan temuan sudah hilang.

## Keamanan saat menjalankan
- Skill menyarankan container/VM karena agen bisa menjalankan perintah pada kode yang diaudit. Untuk **kode kita sendiri**
  salinan terpisah sudah cukup. **Jangan** pakai cara ini untuk repo orang lain yang tidak dikenal tanpa VM.
- Kode kalian dikirim ke penyedia model agen (Anthropic bila memakai Claude Code), tidak ke Cloudflare.
- `THREAT-MODEL.md` di root repo dibaca otomatis oleh skill. Minta anggota tim membacanya dan mengoreksi bagian
  *Wanted / Not wanted* karena itulah yang paling mengubah hasil audit.

## Kalau tidak punya paket Claude berbayar
Audit AI tidak bisa dijalankan. Gunakan hasil audit mandiri di `docs/SECURITY_AUDIT.md` (SecPipe + Bandit + pip-audit + tinjauan manual)
dan sampaikan ke dosen bahwa skill Cloudflare membutuhkan agen berbayar; atau minta salah satu anggota/dosen yang memiliki akses menjalankannya
dengan langkah di atas.
