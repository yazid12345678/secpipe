import os
from secpipe.scanner import scan_project

DUMMY = os.path.join(os.path.dirname(os.path.dirname(__file__)), "samples", "dummy_project")

def test_dummy_detects_expected_issues():
    r = scan_project(DUMMY, offline=True)
    ids = {f["rule_id"] for f in r["secrets"] + r["code"]}
    assert {"AWS_ACCESS_KEY", "GOOGLE_API_KEY", "HARDCODED_PASSWORD", "PHP_EVAL", "PHP_SHELL_EXEC", "PY_EVAL"} <= ids
    assert r["summary"]["grade"] == "F"
    assert len(r["sbom"]) == 7

def test_clean_file_not_flagged():
    r = scan_project(DUMMY, offline=True)
    assert not [f for f in r["secrets"] + r["code"] if f["file"] == "clean.py"]

def test_secrets_are_masked():
    r = scan_project(DUMMY, offline=True)
    assert all("SuperSecret123" not in f["snippet"] and "IOSFODNN7" not in f["snippet"] for f in r["secrets"])
