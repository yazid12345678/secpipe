import json
import os
import re
import secrets
import threading
import time
import uuid
from collections import OrderedDict, defaultdict, deque

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware

from secpipe.ingest import IngestError, MAX_ZIP_BYTES, cleanup, extract_zip, fetch_github, make_workdir
from secpipe.report import build_cyclonedx, render_html, render_pdf
from secpipe.scanner import scan_project

BASE = os.path.dirname(__file__)
ROOT = os.path.dirname(BASE)

# ----------------------------------------------------------------- konfigurasi
ACCESS_CODE = os.environ.get("SECPIPE_ACCESS_CODE", "")      # opsional: kode akses bersama (bukan password per-user)
MAX_CONCURRENT_SCANS = int(os.environ.get("SECPIPE_MAX_SCANS", "2"))   # batasi beban CPU/RAM laptop
MAX_RESULTS = 50
NAME_RE = re.compile(r"^[A-Za-z0-9 .'_\-]{2,40}$")
GROUP_RE = re.compile(r"^[A-Za-z0-9 .'_\-/]{0,30}$")

def _load_secret():
    env = os.environ.get("SECPIPE_SECRET")
    if env:
        return env
    path = os.path.join(ROOT, ".secpipe_secret")
    try:
        return open(path).read().strip()
    except OSError:
        key = secrets.token_hex(32)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, key.encode())
            os.close(fd)
        except OSError:
            pass
        return key

class RateLimiter:
    """Pembatas sederhana di memori: maksimal n permintaan per window detik untuk tiap kunci."""
    def __init__(self, n, window):
        self.n, self.window, self.hits, self.lock = n, window, defaultdict(deque), threading.Lock()

    def allow(self, key):
        now = time.monotonic()
        with self.lock:
            dq = self.hits[key]
            while dq and now - dq[0] > self.window:
                dq.popleft()
            if len(dq) >= self.n:
                return False
            dq.append(now)
            if len(self.hits) > 2000:                       # cegah memori membengkak
                for k in [k for k, v in self.hits.items() if not v]:
                    del self.hits[k]
            return True

LOGIN_LIMITER = RateLimiter(10, 60)
SCAN_LIMITER = RateLimiter(6, 60)
SCAN_SLOTS = threading.BoundedSemaphore(MAX_CONCURRENT_SCANS)

# ----------------------------------------------------------------- app
app = FastAPI(title="SecPipe", docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(SessionMiddleware, secret_key=_load_secret(), session_cookie="secpipe_session",
                   max_age=8 * 3600, same_site="strict", https_only=os.environ.get("SECPIPE_HTTPS") == "1")
app.mount("/static", StaticFiles(directory=os.path.join(BASE, "static")), name="static")
templates = Jinja2Templates(directory=os.path.join(BASE, "templates"))
RESULTS = OrderedDict()   # id -> {"name","result","owner"}; di memori, maksimum MAX_RESULTS terakhir

CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; object-src 'none'; "
       "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")

MAX_BODY = MAX_ZIP_BYTES + 1024 * 1024        # 50 MB + ruang untuk field form

@app.middleware("http")
async def security_headers(request: Request, call_next):
    cl = request.headers.get("content-length", "")
    if cl.isdigit() and int(cl) > MAX_BODY:      # tolak sebelum body dibaca/ditulis ke disk sementara
        resp = HTMLResponse("Ukuran permintaan terlalu besar (maks 50 MB).", status_code=413)
    else:
        resp = await call_next(request)
    resp.headers.update({
        "Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=(), microphone=(), geolocation=()"})
    if not request.url.path.startswith("/static"):
        resp.headers["Cache-Control"] = "no-store"
    return resp

class LoginRequired(Exception):
    pass

@app.exception_handler(LoginRequired)
async def _login_required(request, exc):
    return RedirectResponse("/login", status_code=303)

@app.exception_handler(StarletteHTTPException)
async def _http_error(request, exc):
    msgs = {404: ("Tidak ditemukan", "Halaman atau hasil tidak ada (server mungkin di-restart; hasil disimpan di memori)."),
            403: ("Akses ditolak", "Permintaan ditolak (sesi/CSRF tidak valid). Muat ulang halaman lalu coba lagi.")}
    if exc.status_code in msgs:
        t, m = msgs[exc.status_code]
        return HTMLResponse(f'<meta charset="utf-8"><link rel="stylesheet" href="/static/bootstrap.min.css">'
                            f'<div class="container py-5 narrow"><h2>{t}</h2><p>{m}</p>'
                            f'<a href="/">Kembali</a></div>', status_code=exc.status_code)
    return await http_exception_handler(request, exc)

# ----------------------------------------------------------------- helpers
def current_user(request: Request):
    user = request.session.get("user")
    if not user:
        raise LoginRequired()
    return user

def csrf_token(request: Request):
    if "csrf" not in request.session:
        request.session["csrf"] = secrets.token_urlsafe(24)
    return request.session["csrf"]

def check_csrf(request: Request, token: str):
    if not secrets.compare_digest(str(request.session.get("csrf", "")), token or ""):
        raise HTTPException(403, "CSRF")

def ctx(request, **kw):
    return {"user": request.session.get("user"), "group": request.session.get("group"),
            "csrf_token": csrf_token(request), **kw}

def _page(request, error=None, status=200):
    return templates.TemplateResponse(request, "index.html", ctx(request, error=error), status_code=status)

def _login_page(request, error=None, status=200):
    return templates.TemplateResponse(request, "login.html", ctx(request, error=error, need_code=bool(ACCESS_CODE)),
                                      status_code=status)

def _get(rid, user):
    d = RESULTS.get(rid)
    if not d or d["owner"] != user:          # hasil milik pengguna lain diperlakukan seperti tidak ada
        raise HTTPException(404)
    return d

# ----------------------------------------------------------------- login
@app.get("/login")
def login_form(request: Request):
    if request.session.get("user"):
        return RedirectResponse("/", status_code=303)
    return _login_page(request)

@app.post("/login")
def login(request: Request, name: str = Form(""), group: str = Form(""), code: str = Form(""),
          csrf_token_: str = Form("", alias="csrf_token")):
    check_csrf(request, csrf_token_)
    if not LOGIN_LIMITER.allow(request.client.host if request.client else "?"):
        return _login_page(request, "Terlalu banyak percobaan. Tunggu satu menit.", 429)
    name, group = name.strip(), group.strip()
    if not NAME_RE.match(name):
        return _login_page(request, "Nama 2-40 karakter (huruf, angka, spasi, titik, strip).", 400)
    if not GROUP_RE.match(group):
        return _login_page(request, "Kelompok/NIM maksimal 30 karakter dan hanya huruf/angka.", 400)
    if ACCESS_CODE and not secrets.compare_digest(code, ACCESS_CODE):
        return _login_page(request, "Kode akses salah.", 400)
    request.session.clear()                  # sesi baru + token CSRF baru setelah login
    request.session.update({"user": name, "group": group, "csrf": secrets.token_urlsafe(24)})
    return RedirectResponse("/", status_code=303)

@app.post("/logout")
def logout(request: Request, csrf_token_: str = Form("", alias="csrf_token")):
    check_csrf(request, csrf_token_)
    request.session.clear()
    return RedirectResponse("/login", status_code=303)

# ----------------------------------------------------------------- aplikasi
@app.get("/")
def index(request: Request, user: str = Depends(current_user)):
    return _page(request)

@app.post("/scan")
def scan(request: Request, user: str = Depends(current_user), file: UploadFile = File(None),
         url: str = Form(""), offline: bool = Form(False), csrf_token_: str = Form("", alias="csrf_token")):
    check_csrf(request, csrf_token_)
    if not SCAN_LIMITER.allow(user):
        return _page(request, "Terlalu sering memindai. Tunggu sebentar (maks 6 per menit).", 429)
    if not SCAN_SLOTS.acquire(blocking=False):
        return _page(request, "Server sedang memindai proyek lain. Coba lagi beberapa detik.", 503)
    work = make_workdir()
    try:
        if file is not None and file.filename:
            zpath = os.path.join(work, "upload.zip")
            size = 0
            with open(zpath, "wb") as f:
                while chunk := file.file.read(65536):
                    size += len(chunk)
                    if size > MAX_ZIP_BYTES:
                        raise IngestError("File terlalu besar (maks 50 MB).")
                    f.write(chunk)
            dest = os.path.join(work, "src")
            os.makedirs(dest)
            root, name = extract_zip(zpath, dest), os.path.splitext(os.path.basename(file.filename))[0]
        elif url.strip():
            root, name = fetch_github(url, work), url.strip().rstrip("/").split("/")[-1]
        else:
            return _page(request, "Unggah file ZIP atau masukkan URL GitHub.", 400)
        result = scan_project(root, offline=offline)
    except IngestError as e:
        return _page(request, str(e), 400)
    finally:
        cleanup(work)
        SCAN_SLOTS.release()
    rid = uuid.uuid4().hex[:10]
    RESULTS[rid] = {"name": name, "result": result, "owner": user}
    while len(RESULTS) > MAX_RESULTS:
        RESULTS.popitem(last=False)
    return RedirectResponse(f"/result/{rid}", status_code=303)

@app.get("/result/{rid}")
def result(request: Request, rid: str, user: str = Depends(current_user)):
    d = _get(rid, user)
    return templates.TemplateResponse(request, "result.html", ctx(request, rid=rid, name=d["name"], r=d["result"]))

def _download(body, media, filename):
    return Response(body, media_type=media, headers={"Content-Disposition": f'attachment; filename="{filename}"'})

@app.get("/report/{rid}.html")
def report_html(rid: str, user: str = Depends(current_user)):
    d = _get(rid, user)
    return _download(render_html(d["result"], d["name"]), "text/html", f"secpipe_{rid}.html")

@app.get("/report/{rid}.pdf")
def report_pdf(rid: str, user: str = Depends(current_user)):
    d = _get(rid, user)
    return _download(render_pdf(d["result"], d["name"]), "application/pdf", f"secpipe_{rid}.pdf")

@app.get("/sbom/{rid}.json")
def sbom(rid: str, user: str = Depends(current_user)):
    d = _get(rid, user)
    return _download(json.dumps(build_cyclonedx(d["result"], d["name"]), indent=2), "application/json", f"sbom_{rid}.json")
