import json
import math
import os
import re
from concurrent.futures import ThreadPoolExecutor

import requests
from packaging.version import InvalidVersion, Version

from .models import Finding

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{}"
CACHE_FILE = os.path.join(os.path.expanduser("~"), ".secpipe_osv_cache.json")

# ------------------------------------------------------------------ parsers
REQ_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(?:\[[^\]]*\])?\s*(?:(===|==|~=|>=|<=|!=|>|<)\s*([A-Za-z0-9.*+!_\-]+))?")

def _norm_py(name):
    return re.sub(r"[-_.]+", "-", name).lower()

def _is_requirements(rel_path):
    base = os.path.basename(rel_path).lower()
    parent = os.path.basename(os.path.dirname(rel_path)).lower()
    return (base.startswith("requirements") and base.endswith(".txt")) or (parent == "requirements" and base.endswith(".txt"))

def parse_requirements(path):
    pkgs = []
    with open(path, encoding="utf-8", errors="ignore") as f:
        for raw in f:
            line = re.split(r"(?:^|\s)#", raw)[0].split(";")[0]
            line = re.sub(r"\s--hash.*$", "", line).rstrip("\\").strip()
            if not line or line.startswith(("-", ".", "git+")) or "://" in line:
                continue
            m = REQ_RE.match(line)
            if not m:
                continue
            op, ver = m.group(2), m.group(3)
            pinned = op in ("==", "===") and ver and "*" not in ver
            pkgs.append({"name": _norm_py(m.group(1)), "version": ver if pinned else None,
                         "ecosystem": "PyPI", "constraint": f"{op or ''}{ver or ''}"})
    return pkgs

def parse_package_json(path):
    pkgs = []
    try:
        data = json.load(open(path, encoding="utf-8", errors="ignore"))
    except (json.JSONDecodeError, OSError):
        return pkgs
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            spec = str(spec).strip()
            m = re.match(r"^[\^~=v\s]*(\d+\.\d+\.\d+(?:[-+][\w.\-]+)?)$", spec)
            pkgs.append({"name": name, "version": m.group(1) if m else None, "ecosystem": "npm",
                         "constraint": spec, "approx": bool(m and spec[:1] in "^~")})
    return pkgs

def parse_package_lock(path):
    """Versi persis (termasuk dependensi transitif) dari package-lock.json."""
    try:
        data = json.load(open(path, encoding="utf-8", errors="ignore"))
    except (json.JSONDecodeError, OSError):
        return []
    found = {}
    if isinstance(data.get("packages"), dict):                      # lockfile v2/v3
        for key, info in data["packages"].items():
            if key and info.get("version") and not info.get("link"):
                found[(info.get("name") or key.split("node_modules/")[-1], info["version"])] = 1
    else:                                                            # lockfile v1
        def walk(deps):
            for n, info in (deps or {}).items():
                if isinstance(info, dict) and info.get("version"):
                    found[(n, info["version"])] = 1
                    walk(info.get("dependencies"))
        walk(data.get("dependencies"))
    return [{"name": n, "version": v, "ecosystem": "npm", "constraint": f"=={v}"} for n, v in found]

def collect_packages(files):
    lock_dirs = {os.path.dirname(rel) for _, rel in files if os.path.basename(rel) == "package-lock.json"}
    pkgs, seen = [], set()
    for abs_path, rel in files:
        base = os.path.basename(rel)
        if _is_requirements(rel):
            found = parse_requirements(abs_path)
        elif base == "package-lock.json":
            found = parse_package_lock(abs_path)
        elif base == "package.json" and os.path.dirname(rel) not in lock_dirs:
            found = parse_package_json(abs_path)
        else:
            continue
        for p in found:
            key = (p["name"], p["version"], p["ecosystem"], rel)
            if key not in seen:
                seen.add(key)
                p["source"] = rel
                pkgs.append(p)
    return pkgs

# ------------------------------------------------------------------ OSV cache & query
def _load_cache():
    try:
        return json.load(open(CACHE_FILE))
    except (OSError, json.JSONDecodeError):
        return {}

def _save_cache(c):
    try:
        json.dump(c, open(CACHE_FILE, "w"))
    except OSError:
        pass

def _fetch_vuln(vid, timeout):
    d = requests.get(OSV_VULN.format(vid), timeout=timeout)
    d.raise_for_status()
    return vid, d.json()

def query_osv(pkgs, timeout=20):
    """Return (vuln_map, error). vuln_map: index -> list of vuln dicts."""
    vuln_map, ids_per_pkg = {}, {}
    # buang entri cache yang rusak (tanpa "id") agar diunduh ulang
    cache = {k: v for k, v in _load_cache().items() if isinstance(v, dict) and v.get("id")}
    queries = [{"package": {"name": p["name"], "ecosystem": p["ecosystem"]}, "version": p["version"]} for p in pkgs]
    try:
        for start in range(0, len(queries), 100):
            r = requests.post(OSV_BATCH, json={"queries": queries[start:start + 100]}, timeout=timeout)
            r.raise_for_status()
            for off, res in enumerate(r.json().get("results", [])):
                ids_per_pkg[start + off] = [v["id"] for v in res.get("vulns", [])]
        missing = {vid for ids in ids_per_pkg.values() for vid in ids if vid not in cache}
        with ThreadPoolExecutor(max_workers=8) as ex:
            for vid, data in ex.map(lambda v: _fetch_vuln(v, timeout), missing):
                if not (isinstance(data, dict) and data.get("id")):
                    raise requests.RequestException(f"respons tidak valid untuk {vid}: {str(data)[:120]}")
                cache[vid] = data
        _save_cache(cache)
        for i, ids in ids_per_pkg.items():
            vuln_map[i] = [cache[v] for v in ids if not cache[v].get("withdrawn")]
        return vuln_map, None
    except requests.RequestException as e:
        return {}, f"Gagal menghubungi OSV.dev: {e}"

# ------------------------------------------------------------------ severity & grouping
_W = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44},
      "UI": {"N": .85, "R": .62}, "CIA": {"H": .56, "L": .22, "N": 0}}

def cvss3_score(vector):
    """Hitung base score CVSS v3.x dari vector string. None jika tidak bisa."""
    try:
        m = dict(x.split(":") for x in vector.split("/")[1:])
        changed = m["S"] == "C"
        pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
        iss = 1 - (1 - _W["CIA"][m["C"]]) * (1 - _W["CIA"][m["I"]]) * (1 - _W["CIA"][m["A"]])
        impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
        expl = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
        if impact <= 0:
            return 0.0
        return math.ceil(min((1.08 if changed else 1) * (impact + expl), 10) * 10) / 10
    except (KeyError, ValueError, AttributeError):
        return None

def _label(score):
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"

def _severity(vuln):
    sev = (vuln.get("database_specific") or {}).get("severity", "").lower()
    sev = "medium" if sev == "moderate" else sev
    if sev in ("critical", "high", "medium", "low"):
        return sev
    for item in vuln.get("severity", []):
        if str(item.get("score", "")).startswith("CVSS:3"):
            sc = cvss3_score(item["score"])
            if sc is not None:
                return _label(sc)
    return "medium"

def group_vulns(vulns):
    """Gabungkan ID yang beralias sama (PYSEC/GHSA/CVE) menjadi satu temuan."""
    groups = []
    for v in vulns:
        ids = set(v.get("aliases", [])) | {v["id"]}
        merged = {"ids": set(ids), "vulns": [v]}
        for g in [g for g in groups if g["ids"] & ids]:
            merged["ids"] |= g["ids"]
            merged["vulns"] += g["vulns"]
            groups.remove(g)
        groups.append(merged)
    return groups

# ------------------------------------------------------------------ versi perbaikan
def _v(s):
    try:
        return Version(str(s))
    except InvalidVersion:
        return None

def _fixed_versions(vuln, name):
    fixed = set()
    for aff in vuln.get("affected", []):
        if aff.get("package", {}).get("name", "").lower().replace("_", "-") != name.lower():
            continue
        for rng in aff.get("ranges", []):
            if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):     # abaikan range berbasis commit git
                continue
            fixed.update(ev["fixed"] for ev in rng.get("events", []) if "fixed" in ev)
    return sorted(fixed, key=lambda x: (_v(x) is None, _v(x) or Version("0")))

def _min_fix(fixed, current):
    cur = _v(current)
    cands = [f for f in fixed if cur and _v(f) and _v(f) > cur]
    return min(cands, key=_v) if cands else None

# ------------------------------------------------------------------ audit
def audit_dependencies(root_files, offline=False):
    pkgs = collect_packages(root_files)
    queryable = [p for p in pkgs if p["version"]]
    vuln_map, error = ({}, None) if (offline or not queryable) else query_osv(queryable)
    qindex = {id(p): i for i, p in enumerate(queryable)}
    order = ["low", "medium", "high", "critical"]
    findings, sbom = [], []
    for p in pkgs:
        eco = "pypi" if p["ecosystem"] == "PyPI" else "npm"
        entry = {"name": p["name"], "version": p["version"] or "unpinned", "ecosystem": p["ecosystem"],
                 "source": p["source"], "vuln_count": 0, "recommended": None,
                 "purl": f"pkg:{eco}/{p['name']}" + (f"@{p['version']}" if p["version"] else "")}
        sbom.append(entry)
        if not p["version"]:
            findings.append(Finding(
                "dependency", "UNPINNED_DEPENDENCY", "low", p["source"], 0, f"{p['name']}{p['constraint']}",
                "Pin versi persis (==) atau pakai lockfile agar audit CVE akurat dan build dapat direproduksi.",
                {"package": p["name"], "summary": "Versi tidak di-pin sehingga tidak bisa dicek terhadap CVE.", "fixed": []}))
            continue
        groups = group_vulns(vuln_map.get(qindex[id(p)], []))
        entry["vuln_count"] = len(groups)
        mins = []
        for g in groups:
            cves = sorted(x for x in g["ids"] if x.startswith("CVE-"))
            vid = cves[0] if cves else sorted(g["ids"])[0]
            sev = max((_severity(v) for v in g["vulns"]), key=order.index)
            fixed = sorted({f for v in g["vulns"] for f in _fixed_versions(v, p["name"])})
            mf = _min_fix(fixed, p["version"])
            if mf:
                mins.append(mf)
            summary = next((v.get("summary") for v in g["vulns"] if v.get("summary")), "")
            rec = (f"Upgrade {p['name']} dari {p['version']} ke >= {mf}." if mf
                   else "Belum ada versi perbaikan yang terdeteksi; periksa advisory dan pertimbangkan alternatif.")
            findings.append(Finding("dependency", vid, sev, p["source"], 0, f"{p['name']}=={p['version']}", rec,
                                    {"package": p["name"], "version": p["version"], "ids": sorted(g["ids"]),
                                     "summary": summary, "fixed": fixed, "approx": p.get("approx", False)}))
        if mins:
            entry["recommended"] = str(max(mins, key=_v))
    return findings, sbom, error
