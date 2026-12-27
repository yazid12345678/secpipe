import io, os, re, threading, zipfile
import pytest
from fastapi.testclient import TestClient
import web.app as webapp

DUMMY = os.path.join(os.path.dirname(os.path.dirname(__file__)), "samples", "dummy_project")

@pytest.fixture(autouse=True)
def _reset():
    webapp.SCAN_LIMITER.hits.clear(); webapp.LOGIN_LIMITER.hits.clear(); webapp.RESULTS.clear()
    yield

def token(html):
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)

def login(name="Alman", **extra):
    c = TestClient(webapp.app)
    t = token(c.get("/login").text)
    r = c.post("/login", data={"name": name, "csrf_token": t, **extra}, follow_redirects=False)
    return c, r

def zip_dummy():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for f in os.listdir(DUMMY):
            z.write(os.path.join(DUMMY, f), f"dummy_project/{f}")
    return buf.getvalue()

def scan(c, data=None, **kw):
    t = token(c.get("/").text)
    return c.post("/scan", data={"offline": "true", "csrf_token": t, **(data or {})}, follow_redirects=False, **kw)

# ---------------- login ----------------
def test_pages_require_login():
    c = TestClient(webapp.app)
    for method, path in (("get", "/"), ("post", "/scan"), ("get", "/result/abc"), ("get", "/report/abc.pdf"), ("get", "/sbom/abc.json")):
        r = getattr(c, method)(path, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/login", path

def test_login_flow_and_logout():
    c, r = login("Alman", group="Kelompok 07")
    assert r.status_code == 303 and r.headers["location"] == "/"
    page = c.get("/").text
    assert "Zahra Ramadani" in page and "Kelompok 07" in page
    c.post("/logout", data={"csrf_token": token(page)})
    assert c.get("/", follow_redirects=False).status_code == 303

@pytest.mark.parametrize("name", ["", "a", "x" * 41, "<script>alert(1)</script>", "a;b"])
def test_login_rejects_bad_names(name):
    assert login(name)[1].status_code == 400

def test_login_requires_csrf():
    c = TestClient(webapp.app)
    c.get("/login")
    assert c.post("/login", data={"name": "Zahra", "csrf_token": "salah"}, follow_redirects=False).status_code == 403

def test_access_code_when_configured(monkeypatch):
    monkeypatch.setattr(webapp, "ACCESS_CODE", "rahasia123")
    assert login("Zahra")[1].status_code == 400
    assert login("Zahra", code="salah")[1].status_code == 400
    assert login("Zahra", code="rahasia123")[1].status_code == 303

def test_login_rate_limit():
    assert 429 in [login(f"User{i}")[1].status_code for i in range(12)]

def test_session_rotates_csrf_on_login():
    c = TestClient(webapp.app)
    before = token(c.get("/login").text)
    c.post("/login", data={"name": "Zahra", "csrf_token": before})
    assert token(c.get("/").text) != before

# ---------------- scan & isolasi hasil ----------------
def test_full_flow_and_downloads():
    c, _ = login("Zahra")
    r = scan(c, files={"file": ("dummy.zip", zip_dummy())})
    assert r.status_code == 303
    loc = r.headers["location"]; rid = loc.split("/")[-1]
    page = c.get(loc)
    assert "AWS Access Key" in page.text and "AKIAIOSFODNN7EXAMPLE" not in page.text
    assert "Laporan Audit" in c.get(f"/report/{rid}.html").text
    assert c.get(f"/report/{rid}.pdf").content[:4] == b"%PDF"
    assert c.get(f"/sbom/{rid}.json").json()["bomFormat"] == "CycloneDX"

def test_results_are_private_per_user():
    a, _ = login("Alice")
    rid = scan(a, files={"file": ("d.zip", zip_dummy())}).headers["location"].split("/")[-1]
    b, _ = login("Bobby")
    for path in (f"/result/{rid}", f"/report/{rid}.html", f"/report/{rid}.pdf", f"/sbom/{rid}.json"):
        assert b.get(path).status_code == 404
    assert a.get(f"/result/{rid}").status_code == 200

def test_scan_requires_csrf():
    c, _ = login("Zahra")
    r = c.post("/scan", data={"offline": "true", "csrf_token": "salah"}, files={"file": ("d.zip", zip_dummy())})
    assert r.status_code == 403

def test_bad_inputs_rejected():
    c, _ = login("Zahra")
    assert "tidak valid" in scan(c, {"url": "http://127.0.0.1/x"}).text
    assert "bukan ZIP" in scan(c, files={"file": ("a.zip", b"notzip")}).text

def test_scan_rate_limit():
    c, _ = login("Zahra")
    assert 429 in [scan(c, {"url": "http://127.0.0.1/x"}).status_code for _ in range(8)]

def test_concurrency_cap(monkeypatch):
    monkeypatch.setattr(webapp, "SCAN_SLOTS", threading.BoundedSemaphore(1))
    webapp.SCAN_SLOTS.acquire()
    c, _ = login("Zahra")
    assert scan(c, files={"file": ("d.zip", zip_dummy())}).status_code == 503

# ---------------- header keamanan & XSS ----------------
def test_security_headers():
    h = TestClient(webapp.app).get("/login").headers
    assert "script-src 'self'" in h["content-security-policy"] and "frame-ancestors 'none'" in h["content-security-policy"]
    assert h["x-content-type-options"] == "nosniff" and h["x-frame-options"] == "DENY" and h["cache-control"] == "no-store"

def test_session_cookie_flags():
    c = TestClient(webapp.app)
    cookie = c.get("/login").headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie

def test_docs_endpoints_disabled():
    c = TestClient(webapp.app)
    assert c.get("/docs").status_code in (303, 404) and c.get("/openapi.json").status_code in (303, 404)

def test_malicious_content_is_escaped():
    c, _ = login("Zahra")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("x/a.js", 'el.innerHTML = "<img src=x onerror=alert(1)>";\n')
    loc = scan(c, files={"file": ("evil.zip", buf.getvalue())}).headers["location"]
    html = c.get(loc).text
    assert "<img src=x onerror" not in html and "&lt;img src=x onerror" in html
