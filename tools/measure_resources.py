#!/usr/bin/env python
"""Ukur pemakaian RAM & CPU SecPipe saat idle, memindai, dan membuat laporan.

Pakai:   python tools/measure_resources.py
         python tools/measure_resources.py --target "D:\\proyek\\besar" --online
Hasil:   tabel di layar + docs/audit/resource_report.json
Butuh:   pip install psutil requests
"""
import argparse, io, json, os, platform, re, subprocess, sys, threading, time, zipfile
import psutil, requests

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_TARGET = os.path.join(ROOT, "samples", "dummy_project")

def zip_folder(folder):
    buf, n = io.BytesIO(), 0
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for dp, dn, fn in os.walk(folder):
            dn[:] = [d for d in dn if d not in {".git", "node_modules", "__pycache__", ".venv"}]
            for f in fn:
                full = os.path.join(dp, f)
                try:
                    z.write(full, os.path.join(os.path.basename(folder), os.path.relpath(full, folder))); n += 1
                except OSError:
                    pass
    return buf.getvalue(), n

class Sampler(threading.Thread):
    """Ambil sampel RAM (RSS) & CPU seluruh proses server (termasuk child) tiap 0,1 detik."""
    def __init__(self, pid):
        super().__init__(daemon=True)
        self.root, self.procs, self.rows, self.phase, self.stop = psutil.Process(pid), {}, [], "start", False

    def run(self):
        ncpu = psutil.cpu_count() or 1
        while not self.stop:
            try:
                group = [self.root] + self.root.children(recursive=True)
            except psutil.Error:
                break
            rss = cpu = 0.0
            for p in group:
                p = self.procs.setdefault(p.pid, p)
                try:
                    rss += p.memory_info().rss
                    cpu += p.cpu_percent(None)
                except psutil.Error:
                    pass
            self.rows.append((time.time(), self.phase, rss / 1048576, cpu, cpu / ncpu))
            time.sleep(0.1)

def summarize(rows):
    out = {}
    for phase in dict.fromkeys(r[1] for r in rows):
        pr = [r for r in rows if r[1] == phase]
        out[phase] = {"seconds": round(pr[-1][0] - pr[0][0], 1),
                      "ram_peak_mb": round(max(r[2] for r in pr), 1), "ram_avg_mb": round(sum(r[2] for r in pr) / len(pr), 1),
                      "cpu_peak_pct_of_one_core": round(max(r[3] for r in pr), 1),
                      "cpu_avg_pct_of_one_core": round(sum(r[3] for r in pr) / len(pr), 1),
                      "cpu_peak_pct_of_total": round(max(r[4] for r in pr), 1)}
    return out

def token(html):
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", action="append", help="Folder yang dipindai (boleh berulang)")
    ap.add_argument("--online", action="store_true", help="Sertakan audit OSV.dev (butuh internet)")
    ap.add_argument("--port", type=int, default=8765)
    a = ap.parse_args()
    targets = a.target or [DEFAULT_TARGET]
    base = f"http://127.0.0.1:{a.port}"

    env = dict(os.environ, SECPIPE_SECRET="measure-only-secret")
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "web.app:app", "--port", str(a.port), "--log-level", "warning"],
                            cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    s = Sampler(proc.pid)
    try:
        for _ in range(100):
            try:
                requests.get(base + "/login", timeout=1); break
            except requests.RequestException:
                time.sleep(0.2)
        else:
            sys.exit("Server tidak mau menyala.")
        s.start()
        s.phase = "1_idle"; time.sleep(3)

        sess = requests.Session()
        sess.post(base + "/login", data={"name": "Pengukur", "csrf_token": token(sess.get(base + "/login").text)})
        info = {}
        for i, t in enumerate(targets, 1):
            data, nfiles = zip_folder(t)
            info[t] = {"zip_kb": round(len(data) / 1024), "files_in_zip": nfiles}
            s.phase = f"2_scan_{i}_{os.path.basename(t.rstrip('/\\'))}"
            form = {"csrf_token": token(sess.get(base + "/").text)}
            if not a.online:
                form["offline"] = "true"
            t0 = time.time()
            r = sess.post(base + "/scan", data=form, files={"file": ("t.zip", data)}, timeout=300)
            info[t]["scan_seconds"] = round(time.time() - t0, 2)
            s.phase = f"3_report_{i}"
            rid = r.url.rstrip("/").split("/")[-1]
            sess.get(f"{base}/report/{rid}.pdf", timeout=120); sess.get(f"{base}/report/{rid}.html")
        s.phase = "4_idle_after"; time.sleep(3)
    finally:
        s.stop = True; time.sleep(0.3)
        proc.terminate()
        try: proc.wait(5)
        except subprocess.TimeoutExpired: proc.kill()

    summ = summarize(s.rows)
    mach = {"os": platform.platform(), "cpu_cores": psutil.cpu_count(), "ram_total_gb": round(psutil.virtual_memory().total / 2**30, 1),
            "python": platform.python_version(), "online_mode": a.online}
    print(f"\nMesin: {mach['os']} | {mach['cpu_cores']} core | RAM {mach['ram_total_gb']} GB | online={a.online}\n")
    print(f"{'Fase':32}{'Detik':>7}{'RAM puncak':>12}{'RAM rata2':>11}{'CPU puncak*':>13}{'CPU rata2*':>12}")
    for k, v in summ.items():
        print(f"{k:32}{v['seconds']:>7}{v['ram_peak_mb']:>10} MB{v['ram_avg_mb']:>8} MB{v['cpu_peak_pct_of_one_core']:>11}%{v['cpu_avg_pct_of_one_core']:>10}%")
    print("* persen dari SATU core (100% = 1 core penuh). Persen dari total CPU ada di file JSON.")
    for t, i in info.items():
        print(f"Target {t}: {i['files_in_zip']} file, ZIP {i['zip_kb']} KB, waktu scan {i['scan_seconds']} dtk")
    out = os.path.join(ROOT, "docs", "audit", "resource_report.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    json.dump({"machine": mach, "targets": info, "phases": summ}, open(out, "w"), indent=2)
    print("Disimpan:", out)

if __name__ == "__main__":
    main()
