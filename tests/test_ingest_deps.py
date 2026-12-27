import io, os, zipfile
import pytest
from secpipe.dependencies import cvss3_score, group_vulns, _severity
from secpipe.ingest import extract_zip, IngestError, GITHUB_RE

def test_cvss_known_scores():
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert _severity({"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}) == "critical"

def test_group_dedup_by_alias():
    v = [{"id": "PYSEC-1", "aliases": ["CVE-1", "GHSA-x"]}, {"id": "GHSA-x", "aliases": ["CVE-1"]}, {"id": "CVE-2", "aliases": []}]
    assert len(group_vulns(v)) == 2

def test_zip_slip_rejected(tmp_path):
    zp = tmp_path / "evil.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("../../evil.txt", "x")
    with pytest.raises(IngestError):
        extract_zip(str(zp), str(tmp_path / "out"))

def test_github_url_validation():
    assert GITHUB_RE.match("https://github.com/pallets/flask")
    assert not GITHUB_RE.match("http://169.254.169.254/latest")
    assert not GITHUB_RE.match("https://evil.com/github.com/a/b")

