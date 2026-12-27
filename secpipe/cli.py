import argparse, json, sys
from .scanner import scan_project

COLORS = {"critical": "\033[95m", "high": "\033[91m", "medium": "\033[93m", "low": "\033[94m"}
RESET = "\033[0m"

def main(argv=None):
    ap = argparse.ArgumentParser(prog="secpipe", description="SecPipe - Mini DevSecOps Scanner")
    ap.add_argument("path", help="Folder proyek yang dipindai")
    ap.add_argument("--json", metavar="FILE", help="Simpan hasil lengkap ke file JSON")
    ap.add_argument("--html", metavar="FILE", help="Simpan laporan HTML")
    ap.add_argument("--exclude", default="", help="Folder yang dilewati, pisahkan dengan koma (mis. samples,tests)")
    ap.add_argument("--offline", action="store_true", help="Lewati audit OSV.dev")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                    help="Exit code 1 jika ada temuan >= level ini (untuk CI/CD)")
    a = ap.parse_args(argv)

    try:
        r = scan_project(a.path, offline=a.offline, exclude=[x for x in a.exclude.split(',') if x])
    except FileNotFoundError as e:
        sys.exit(f"Error: {e}")
    s = r["summary"]
    print(f"\n=== SecPipe Report ===\nGrade: {s['grade']}  Skor: {s['score']}/100  "
          f"File dipindai: {r['files_scanned']}  Waktu: {r['duration_sec']}s")
    print("Temuan: " + "  ".join(f"{k.capitalize()}={v}" for k, v in s["counts"].items()) + f"  (Total {s['total']})")

    for title, key in (("SECRET LEAK", "secrets"), ("INSECURE CODE", "code"), ("VULNERABLE DEPENDENCY", "dependencies")):
        print(f"\n--- {title} ({len(r[key])}) ---")
        for f in r[key]:
            c = COLORS[f["severity"]]
            loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
            print(f"{c}[{f['severity'].upper():8}]{RESET} {loc:28} {f['rule_id']:20} {f['snippet']}")
    if r["dependency_error"]:
        print(f"\n[!] {r['dependency_error']}")
    ups = [c for c in r["sbom"] if c["recommended"]]
    if ups:
        print("\n--- REKOMENDASI UPGRADE ---")
        for c in ups:
            print(f"  {c['name']} {c['version']}  ->  >= {c['recommended']}   ({c['vuln_count']} CVE)")
    print(f"\nSBOM: {len(r['sbom'])} pustaka terdata")

    if a.json:
        json.dump(r, open(a.json, "w"), indent=2)
        print(f"Hasil disimpan di {a.json}")
    if a.html:
        from .report import render_html
        import os
        open(a.html, "w", encoding="utf-8").write(render_html(r, os.path.basename(os.path.abspath(a.path))))
        print(f"Laporan HTML disimpan di {a.html}")
    if a.fail_on:
        order = ["critical", "high", "medium", "low"]
        if any(s["counts"][k] for k in order[:order.index(a.fail_on) + 1]):
            sys.exit(1)

if __name__ == "__main__":
    main()
