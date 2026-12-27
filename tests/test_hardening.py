import io
import pytest
from fastapi.testclient import TestClient
import web.app as webapp
from secpipe import ingest
from secpipe.report import render_html
from secpipe.scanner import scan_project

def test_oversized_upload_rejected_before_processing():
    r = TestClient(webapp.app).post("/scan", content=b"0" * (52 * 1024 * 1024), headers={"content-type": "multipart/form-data; boundary=x"})
    assert r.status_code == 413

def test_github_redirect_to_foreign_host_is_blocked_before_request(monkeypatch):
    calls = []
    class R:
        status_code, headers = 302, {"Location": "http://169.254.169.254/latest/meta-data"}
        def close(self): pass
    monkeypatch.setattr(ingest.requests, "get", lambda url, **kw: (calls.append(url), R())[1])
    with pytest.raises(ingest.IngestError):
        ingest._open_github("https://github.com/a/b/archive/HEAD.zip")
    assert calls == ["https://github.com/a/b/archive/HEAD.zip"]      # host asing tidak pernah dihubungi

def test_github_redirect_to_codeload_is_allowed(monkeypatch):
    seq = iter([(302, {"Location": "https://codeload.github.com/a/b/zip/HEAD"}), (200, {})])
    class R:
        def __init__(self, c, h): self.status_code, self.headers = c, h
        def close(self): pass
    monkeypatch.setattr(ingest.requests, "get", lambda url, **kw: R(*next(seq)))
    assert ingest._open_github("https://github.com/a/b/archive/HEAD.zip").status_code == 200

def test_report_html_escapes_attacker_controlled_content(tmp_path):
    # xhtml2pdf mengunduh resource dari tag <img>/<link>; isi file yang dipindai TIDAK boleh menjadi tag
    (tmp_path / "a.js").write_text('el.innerHTML = "<img src=file:///etc/passwd><link rel=stylesheet href=http://evil/x.css>";\n')
    html = render_html(scan_project(str(tmp_path), offline=True), "<b>nama</b>")
    assert "<img src=file" not in html and "<link rel=stylesheet href=http://evil" not in html and "<b>nama</b>" not in html
    assert "&lt;img src=file" in html
