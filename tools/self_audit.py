#!/usr/bin/env python
"""Audit keamanan aplikasi SecPipe sendiri (dogfooding) dengan 3 alat berbeda.

  1. SecPipe memindai dirinya sendiri (secret + insecure code + dependensi via OSV.dev)
  2. Bandit  - SAST khusus Python
  3. pip-audit - CVE pada pustaka yang dipakai (requirements.txt)

Hasil mentah disimpan di docs/audit/. Pakai:  python tools/self_audit.py
Catatan: audit AI dari Cloudflare dijalankan terpisah di Claude Code (lihat docs/RUN_CLOUDFLARE_AUDIT.md).
"""
import json, os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "audit")
os.makedirs(OUT, exist_ok=True)

def run(cmd, outfile):
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    open(os.path.join(OUT, outfile), "w", encoding="utf-8").write(r.stdout + (("\n--- stderr ---\n" + r.stderr) if r.stderr.strip() else ""))
    return r

print("[1/3] SecPipe memindai dirinya sendiri (samples/ & tests/ dikecualikan: isinya sengaja rentan/palsu)")
r = run([sys.executable, "-m", "secpipe.cli", ".", "--exclude", "samples,tests,docs",
         "--json", os.path.join(OUT, "secpipe_self_scan.json")], "secpipe_self_scan.txt")
print("      " + next((l for l in r.stdout.splitlines() if l.startswith("Grade")), "gagal, lihat docs/audit/secpipe_self_scan.txt"))

print("[2/3] Bandit (SAST Python)")
r = run([sys.executable, "-m", "bandit", "-r", "secpipe", "web", "tools", "-f", "json", "-q"], "bandit.json")
try:
    data = json.loads(r.stdout.split("\n--- stderr")[0])
    res = data["results"]
    print(f"      {len(res)} temuan:", {s: sum(1 for x in res if x['issue_severity'] == s) for s in ('HIGH', 'MEDIUM', 'LOW')})
except (json.JSONDecodeError, KeyError):
    print("      gagal membaca hasil bandit (pip install bandit?)")

print("[3/3] pip-audit (CVE pada pustaka)")
r = run([sys.executable, "-m", "pip_audit", "-r", "requirements.txt", "-f", "json", "--progress-spinner", "off"], "pip_audit.json")
print("      selesai" if r.returncode in (0, 1) else "      gagal/offline, lihat docs/audit/pip_audit.json")
