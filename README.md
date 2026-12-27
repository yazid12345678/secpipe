# SecPipe - Mini DevSecOps Scanner & Secret Leak Detector
Kelompok 07 - DevSecOps & Software Supply Chain Audit

Memindai proyek (ZIP, URL GitHub publik, atau folder lewat CLI) untuk: **kebocoran secret**, **pola kode tidak aman**, dan
**pustaka rentan (CVE via OSV.dev)**, lalu memberi skor/grade A-F, SBOM (CycloneDX), dan laporan HTML/PDF.
Kode yang dipindai hanya dibaca sebagai teks dan **tidak pernah dijalankan**.

## Struktur
```
secpipe/            mesin inti (walker, secret_scanner, code_patterns, dependencies, scoring, ingest, report, cli)
web/                aplikasi FastAPI (app.py, templates/, static/)
samples/dummy_project/   target demo: SENGAJA rentan, semua kredensial PALSU
tests/              194 tes (deteksi, dependensi, web, serangan)
tools/              measure_resources.py, self_audit.py, prepare_audit_copy.py
docs/               SECURITY_AUDIT.md, RESOURCE_USAGE.md, RUN_CLOUDFLARE_AUDIT.md, audit/ (hasil mentah)
THREAT-MODEL.md     model ancaman (dibaca juga oleh skill audit Cloudflare)
.vscode/            settings, launch, tasks, extensions
```

## Mulai cepat (Windows PowerShell, dari folder `secpipe`)
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1          # jika diblokir: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
python -m pip install -r requirements-dev.txt
python -m pytest -q tests           # harus: 194 passed
python -m uvicorn web.app:app --reload
```
Buka http://127.0.0.1:8000 -> **login** (nama saja, tanpa password) -> unggah ZIP dari `samples/dummy_project` atau isi URL GitHub.
Di VS Code juga bisa lewat `Ctrl+Shift+P` -> *Tasks: Run Task* atau tombol Run (F5).

## CLI
```powershell
python -m secpipe.cli samples\dummy_project                    # dengan OSV.dev
python -m secpipe.cli samples\dummy_project --offline --html laporan.html --json hasil.json
python -m secpipe.cli . --exclude samples,tests --fail-on high # untuk CI/CD
```

## Pengaturan (environment variable)
| Variabel | Fungsi | Default |
|---|---|---|
| `SECPIPE_ACCESS_CODE` | Kode akses bersama pada halaman login | kosong (tanpa kode) |
| `SECPIPE_MAX_SCANS` | Pemindaian bersamaan maksimum | 2 |
| `SECPIPE_SECRET` | Kunci tanda tangan sesi | dibuat otomatis di `.secpipe_secret` |
| `SECPIPE_HTTPS` | `1` jika disajikan lewat HTTPS (cookie Secure) | kosong |

## Membagikan link
Server mengikat `127.0.0.1` (hanya laptop sendiri). Untuk demo:
```powershell
$env:SECPIPE_ACCESS_CODE = "kode-rahasia-kelompok"   # WAJIB sebelum dibuka ke jaringan
python -m uvicorn web.app:app --host 0.0.0.0 --port 8000        # satu Wi-Fi: http://<IP laptop>:8000
```
atau tab **Ports** di VS Code -> Forward a Port 8000 -> Visibility Public. Matikan setelah selesai.

## Keamanan, audit, dan beban
- Audit keamanan aplikasi ini sendiri: `docs/SECURITY_AUDIT.md`
- Pemakaian RAM/CPU: `docs/RESOURCE_USAGE.md`
- Menjalankan audit Cloudflare security-audit-skill: `docs/RUN_CLOUDFLARE_AUDIT.md`
