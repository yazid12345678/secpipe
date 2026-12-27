#!/usr/bin/env python
"""Siapkan salinan proyek khusus untuk audit Cloudflare security-audit-skill.

Mengapa salinan?
  - Skill menjalankan agen AI yang bisa menjalankan perintah; salinan terpisah menjaga repo asli tetap aman.
  - samples/ (sengaja rentan, berisi rahasia PALSU) dan tests/ dikeluarkan supaya tidak dilaporkan sebagai bug asli
    dan tidak dianggap dependensi sungguhan.
  - .secpipe_secret (kunci sesi) TIDAK boleh dibaca agen AI, jadi tidak ikut disalin.

Pakai:  python tools/prepare_audit_copy.py            -> membuat ../secpipe-audit (+ git init & commit)
        python tools/prepare_audit_copy.py --force    -> timpa salinan lama
"""
import argparse, os, shutil, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXCLUDE_DIRS = {"samples", "tests", ".git", ".venv", "venv", "__pycache__", ".pytest_cache", "node_modules", "audit"}
EXCLUDE_FILES = {".secpipe_secret"}
EXCLUDE_SUFFIX = (".zip", ".pyc", ".pdf")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dest", default=os.path.join(os.path.dirname(ROOT), "secpipe-audit"))
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    if os.path.exists(a.dest):
        if not a.force:
            sys.exit(f"{a.dest} sudah ada. Pakai --force untuk menimpa.")
        shutil.rmtree(a.dest)
    n = 0
    for dp, dn, fn in os.walk(ROOT):
        dn[:] = [d for d in dn if d not in EXCLUDE_DIRS]
        for f in fn:
            if f in EXCLUDE_FILES or f.endswith(EXCLUDE_SUFFIX):
                continue
            src = os.path.join(dp, f)
            dst = os.path.join(a.dest, os.path.relpath(src, ROOT))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
            n += 1
    print(f"Disalin {n} file ke {a.dest}")
    try:
        git = ["git", "-c", "user.email=audit@local", "-c", "user.name=audit"]
        subprocess.run(["git", "init", "-q"], cwd=a.dest, check=True)
        subprocess.run(["git", "add", "-A"], cwd=a.dest, check=True)
        subprocess.run(git + ["commit", "-qm", "snapshot untuk audit"], cwd=a.dest, check=True)
        print("git init + commit selesai.")
    except (OSError, subprocess.CalledProcessError):
        print("PERINGATAN: git tidak tersedia/gagal. Skill membutuhkan git; instal Git lalu jalankan git init && git add -A && git commit di folder itu.")
    print("\nLangkah berikut: lihat docs/RUN_CLOUDFLARE_AUDIT.md")

if __name__ == "__main__":
    main()
