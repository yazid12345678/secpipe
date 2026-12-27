import os, re, shutil, tempfile, zipfile
import requests
from urllib.parse import urljoin, urlparse

MAX_ZIP_BYTES = 50 * 1024 * 1024
MAX_UNCOMPRESSED = 200 * 1024 * 1024
MAX_FILES = 5000
GITHUB_RE = re.compile(r"^https://github\.com/([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+?)(?:\.git)?/?$")

class IngestError(Exception):
    pass

def make_workdir():
    return tempfile.mkdtemp(prefix="secpipe_")

def _flatten(dest):
    items = os.listdir(dest)
    if len(items) == 1 and os.path.isdir(os.path.join(dest, items[0])):
        return os.path.join(dest, items[0])
    return dest

def extract_zip(zip_path, dest):
    """Ekstrak aman: cegah Zip Slip, zip bomb, dan terlalu banyak file."""
    try:
        with zipfile.ZipFile(zip_path) as z:
            infos = z.infolist()
            if len(infos) > MAX_FILES:
                raise IngestError(f"ZIP berisi terlalu banyak file (maks {MAX_FILES}).")
            if sum(i.file_size for i in infos) > MAX_UNCOMPRESSED:
                raise IngestError("Ukuran hasil ekstrak terlalu besar (maks 200 MB).")
            root = os.path.realpath(dest)
            for i in infos:
                target = os.path.realpath(os.path.join(root, i.filename))
                if target != root and not target.startswith(root + os.sep):
                    raise IngestError("ZIP ditolak: terdeteksi path traversal (Zip Slip).")
            z.extractall(root)
    except zipfile.BadZipFile:
        raise IngestError("File bukan ZIP yang valid.")
    return _flatten(dest)

ALLOWED_HOSTS = ("github.com", "codeload.github.com")

def _open_github(url, max_hops=4):
    """GET dengan redirect manual: setiap lompatan diperiksa SEBELUM request dikirim (anti-SSRF)."""
    for _ in range(max_hops + 1):
        parsed = urlparse(url)
        if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
            raise IngestError("Redirect ke host tidak dikenal ditolak.")
        r = requests.get(url, stream=True, timeout=30, allow_redirects=False)
        if r.status_code in (301, 302, 303, 307, 308):
            url = urljoin(url, r.headers.get("Location", ""))
            r.close()
            continue
        return r
    raise IngestError("Terlalu banyak redirect.")

def fetch_github(url, dest):
    """Unduh arsip repo publik GitHub. Hanya https://github.com/<owner>/<repo> (anti-SSRF)."""
    m = GITHUB_RE.match(url.strip())
    if not m:
        raise IngestError("URL tidak valid. Gunakan format https://github.com/pemilik/repo")
    owner, repo = m.groups()
    zip_path = os.path.join(dest, "_repo.zip")
    try:
        with _open_github(f"https://github.com/{owner}/{repo}/archive/HEAD.zip") as r:
            if r.status_code == 404:
                raise IngestError("Repositori tidak ditemukan atau bersifat privat.")
            r.raise_for_status()
            size = 0
            with open(zip_path, "wb") as f:
                for chunk in r.iter_content(65536):
                    size += len(chunk)
                    if size > MAX_ZIP_BYTES:
                        raise IngestError("Repositori terlalu besar (maks 50 MB).")
                    f.write(chunk)
    except requests.RequestException as e:
        raise IngestError(f"Gagal mengunduh repositori: {e}")
    out = os.path.join(dest, "repo")
    os.makedirs(out)
    root = extract_zip(zip_path, out)
    os.remove(zip_path)
    return root

def cleanup(path):
    shutil.rmtree(path, ignore_errors=True)
