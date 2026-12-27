import os
import time
from .walker import walk_files
from .secret_scanner import scan_secrets
from .code_patterns import scan_code
from .dependencies import audit_dependencies
from .scoring import compute_score

ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

def scan_project(path, offline=False, exclude=()):
    if not os.path.isdir(path):
        raise FileNotFoundError(f"Folder tidak ditemukan: {path}")
    start = time.time()
    files = list(walk_files(path, exclude))
    findings = []
    for abs_path, rel in files:
        findings += scan_secrets(abs_path, rel)
        findings += scan_code(abs_path, rel)
    dep_findings, sbom, dep_error = audit_dependencies(files, offline=offline)
    findings += dep_findings
    findings.sort(key=lambda f: (ORDER[f.severity], f.file, f.line))
    return {
        "summary": compute_score(findings),
        "files_scanned": len(files),
        "duration_sec": round(time.time() - start, 2),
        "secrets": [f.to_dict() for f in findings if f.type == "secret"],
        "code": [f.to_dict() for f in findings if f.type == "code"],
        "dependencies": [f.to_dict() for f in findings if f.type == "dependency"],
        "sbom": sbom,
        "dependency_error": dep_error,
    }
