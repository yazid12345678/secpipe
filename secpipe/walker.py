import os

SKIP_DIRS = {".git", "node_modules", "__pycache__", "venv", ".venv", "env", "dist", "build", ".idea", ".vscode",
             "vendor", "site-packages", ".tox", ".mypy_cache", ".pytest_cache", ".next", "coverage",
             "bower_components", ".gradle", "target"}
MAX_FILE_BYTES = 1_000_000
# File yang isinya bukan kode buatan manusia: hash/integrity/minified -> bikin false positive
SKIP_CONTENT_NAMES = {"package-lock.json", "pnpm-lock.yaml", "npm-shrinkwrap.json"}
SKIP_CONTENT_SUFFIX = (".lock", ".min.js", ".min.css", ".map", ".svg", ".pem.pub")

def scannable_text(name):
    name = name.lower()
    return name not in SKIP_CONTENT_NAMES and not name.endswith(SKIP_CONTENT_SUFFIX)

def is_binary(path):
    try:
        with open(path, "rb") as f:
            return b"\x00" in f.read(1024)
    except OSError:
        return True

def walk_files(root, exclude=()):
    """Yield (absolute_path, relative_path) for scannable text files."""
    excl = {e.strip("/\\") for e in exclude}
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS
                       and os.path.normpath(os.path.join(rel_dir, d)).replace(os.sep, "/") not in excl]
        for name in filenames:
            full = os.path.join(dirpath, name)
            try:
                if os.path.islink(full) or os.path.getsize(full) > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            if is_binary(full):
                continue
            yield full, os.path.relpath(full, root)

def read_lines(path):
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return f.read().splitlines()
