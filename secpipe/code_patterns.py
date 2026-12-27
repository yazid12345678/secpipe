# secpipe:ignore-file  (berisi definisi aturan deteksi, bukan kode yang berjalan)
import os
import re
from .models import Finding
from .walker import read_lines

PY, PHP, JS = {".py"}, {".php", ".phtml", ".inc"}, {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
N = r"(?<![\w.>$:])"          # bukan method/atribut: ->exec( , obj.eval( , $x->system(
SQL = r"(?:select|insert\s+into|update|delete\s+from)"
USER_IN = r"\$_(?:GET|POST|REQUEST|COOKIE)"

# (rule_id, exts, regex, severity, deskripsi, rekomendasi)
CODE_RULES = [
    # ---------- Python ----------
    ("PY_EVAL", PY, N + r"eval\s*\(", "high", "Penggunaan eval()",
     "Hindari eval(). Gunakan ast.literal_eval atau logika eksplisit."),
    ("PY_EXEC", PY, N + r"exec\s*\(", "high", "Penggunaan exec()", "Hindari eksekusi kode dinamis dari input."),
    ("PY_OS_SYSTEM", PY, r"\bos\.(?:system|popen)\s*\(", "high", "Command injection via os.system/popen",
     "Gunakan subprocess.run([...], shell=False) dengan argumen list."),
    ("PY_SHELL_TRUE", PY, r"subprocess\.\w+\(.*shell\s*=\s*True", "high", "subprocess dengan shell=True",
     "Set shell=False dan kirim argumen sebagai list."),
    ("PY_PICKLE", PY, r"\b(?:pickle|cPickle|dill|marshal)\.loads?\s*\(", "high", "Deserialisasi tidak aman (pickle/marshal)",
     "Jangan deserialisasi data tak tepercaya; pakai JSON."),
    ("PY_YAML_LOAD", PY, r"\byaml\.load\s*\((?!.*Safe)", "medium", "yaml.load tanpa SafeLoader", "Gunakan yaml.safe_load()."),
    ("PY_SQLI", PY, r"(?i)\.execute(?:many)?\s*\(\s*(?:[rb]?f[\"']|[^,)]*[\"']\s*(?:%|\+)|[^,)]*\.format\s*\()",
     "high", "SQL injection: query dirangkai dari string (f-string / % / + / format)",
     "Gunakan query berparameter: cursor.execute(sql, (nilai,))."),
    ("PY_VERIFY_FALSE", PY, r"verify\s*=\s*False|_create_unverified_context|CERT_NONE", "medium",
     "Verifikasi sertifikat TLS dimatikan", "Aktifkan verifikasi sertifikat."),
    ("PY_JWT_NOVERIFY", PY, r"verify_signature[\"']\s*:\s*False|jwt\.decode\([^)]*verify\s*=\s*False", "high",
     "Verifikasi tanda tangan JWT dimatikan", "Selalu verifikasi signature dan tentukan algoritma."),
    ("PY_WEAK_HASH", PY, r"\bhashlib\.(?:md5|sha1)\s*\((?!.*usedforsecurity\s*=\s*False)", "medium", "Hash lemah (MD5/SHA1)",
     "Untuk password pakai bcrypt/argon2; untuk integritas pakai SHA-256+."),
    ("PY_TEMPLATE_STRING", PY, r"\brender_template_string\s*\(", "medium", "render_template_string (risiko SSTI)",
     "Gunakan render_template dengan file template, jangan rangkai template dari input."),
    ("PY_DEBUG_TRUE", PY, r"(?i)\bdebug\s*=\s*True\b", "low", "Debug mode aktif", "Matikan debug di produksi."),
    ("PY_ALLOWED_HOSTS", PY, r"ALLOWED_HOSTS\s*=\s*\[\s*[\"']\*[\"']", "medium", "ALLOWED_HOSTS menerima semua host",
     "Batasi ke domain yang dipakai."),
    ("PY_BIND_ALL", PY, r"host\s*=\s*[\"']0\.0\.0\.0[\"']", "low", "Server terbuka di semua interface",
     "Bind ke 127.0.0.1 kecuali memang perlu."),
    ("PY_CHMOD_777", PY, r"os\.chmod\([^)]*0o?777", "medium", "Permission file 777", "Gunakan permission minimum (mis. 0o640)."),
    ("PY_MKTEMP", PY, r"\btempfile\.mktemp\s*\(", "low", "tempfile.mktemp (race condition)", "Gunakan tempfile.mkstemp()."),
    # ---------- PHP ----------
    ("PHP_EVAL", PHP, N + r"eval\s*\(", "critical", "Penggunaan eval() di PHP",
     "Hapus eval(); jangan eksekusi string dari input pengguna."),
    ("PHP_SHELL_EXEC", PHP, N + r"(?:shell_exec|exec|system|passthru|popen|proc_open|pcntl_exec)\s*\(", "critical",
     "Eksekusi perintah shell di PHP", "Hindari fungsi shell; gunakan escapeshellarg() dan allowlist perintah."),
    ("PHP_UNSERIALIZE", PHP, N + r"unserialize\s*\(", "high", "unserialize() pada data tak tepercaya", "Gunakan json_decode()."),
    ("PHP_WEAK_HASH", PHP, N + r"(?:md5|sha1)\s*\(", "medium", "Hash lemah (MD5/SHA1)",
     "Untuk password pakai password_hash() (bcrypt/argon2)."),
    ("PHP_SQLI_INPUT", PHP, r"(?i)(?:mysql_query|mysqli_query|->query|->exec)\s*\(.*" + USER_IN, "critical",
     "SQL injection: input pengguna langsung ke query", "Gunakan prepared statement (PDO)."),
    ("PHP_SQLI_CONCAT", PHP, r"(?i)[\"']\s*" + SQL + r"\b[^;]{0,200}[\"']\s*\.\s*\$", "high",
     "SQL injection: query dirangkai dengan variabel (concat)", "Gunakan prepared statement (PDO) dengan placeholder."),
    ("PHP_SQLI_INTERP", PHP, r"(?i)[\"']" + SQL + r"\b[^\"']*\$\w+", "high",
     "SQL injection: variabel disisipkan langsung di string SQL", "Gunakan prepared statement (PDO) dengan placeholder."),
    ("PHP_LFI", PHP, r"(?i)\b(?:include|require)(?:_once)?\b[^;]*" + USER_IN, "critical",
     "Local/Remote File Inclusion dari input pengguna", "Jangan include path dari input; gunakan allowlist."),
    ("PHP_XSS", PHP, r"(?i)\b(?:echo|print)\b[^;]*" + USER_IN, "high", "XSS: input pengguna dicetak tanpa escape",
     "Bungkus dengan htmlspecialchars($x, ENT_QUOTES, 'UTF-8')."),
    ("PHP_MYSQL_OLD", PHP, N + r"mysql_(?:query|connect|select_db)\s*\(", "medium", "Fungsi mysql_* sudah dihapus dari PHP",
     "Pakai PDO atau mysqli dengan prepared statement."),
    # ---------- JavaScript / TypeScript ----------
    ("JS_EVAL", JS, N + r"eval\s*\(", "high", "Penggunaan eval()", "Hindari eval(); gunakan JSON.parse atau logika eksplisit."),
    ("JS_NEW_FUNCTION", JS, r"\bnew\s+Function\s*\(", "high", "new Function() (setara eval)", "Hindari pembuatan kode dinamis."),
    ("JS_INNERHTML", JS, r"\.(?:innerHTML|outerHTML)\s*\+?=", "medium", "innerHTML rawan XSS",
     "Gunakan textContent atau sanitasi (DOMPurify)."),
    ("JS_DOCWRITE", JS, r"\bdocument\.write(?:ln)?\s*\(", "medium", "document.write rawan XSS", "Gunakan manipulasi DOM yang aman."),
    ("JS_DANGEROUS_HTML", JS, r"dangerouslySetInnerHTML", "medium", "dangerouslySetInnerHTML (React)", "Sanitasi HTML sebelum dirender."),
    ("JS_CHILD_EXEC", JS, r"child_process\.exec(?:Sync)?\s*\(|" + N + r"exec(?:Sync)?\s*\(.*(?:\$\{|\+)", "high",
     "Command injection di Node.js", "Gunakan execFile/spawn dengan argumen list."),
    ("JS_SQLI", JS, r"(?i)\.query\s*\(\s*[`'\"]\s*" + SQL + r"[^`'\"]*(?:\$\{|[`'\"]\s*\+)", "high",
     "SQL injection: query dirangkai dari string", "Gunakan query berparameter (placeholder ? / $1)."),
    ("JS_TLS_OFF", JS, r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED", "medium",
     "Verifikasi TLS dimatikan", "Aktifkan verifikasi sertifikat."),
    ("JS_WEAK_HASH", JS, r"createHash\(\s*[\"'](?:md5|sha1)[\"']", "medium", "Hash lemah (MD5/SHA1)", "Gunakan SHA-256+ atau bcrypt/argon2."),
    ("JS_REFLECTED", JS, r"\bres\.(?:send|write)\s*\(.*\breq\.(?:query|body|params)", "medium",
     "Input request dipantulkan ke respons (XSS)", "Escape output atau kirim sebagai JSON."),
    # ---------- Umum ----------
    ("ANY_HTTP_URL", PY | PHP | JS,
     r"^(?!.*\b(?:startswith|endswith|re\.compile|urlparse)\b).*[\"']http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|www\.w3\.org|schemas\.|www\.sitemaps\.org)", "low",
     "URL HTTP tanpa enkripsi", "Gunakan HTTPS."),
]
COMPILED = [(r, e, re.compile(x), s, d, rec) for r, e, x, s, d, rec in CODE_RULES]
C_LIKE = JS | PHP

def iter_code_lines(lines, ext):
    """Lewati komentar & docstring supaya tidak jadi false positive."""
    in_block, doc = False, None
    for i, line in enumerate(lines, start=1):
        if len(line) > 3000:          # kemungkinan minified
            continue
        s = line.strip()
        if ext in C_LIKE:
            if in_block:
                if "*/" not in s:
                    continue
                in_block, s = False, s.split("*/", 1)[1].strip()
            s = re.sub(r"/\*.*?\*/", "", s)
            if "/*" in s:
                in_block, s = True, s.split("/*", 1)[0].strip()
            if s.startswith("//") or (ext in PHP and s.startswith("#")):
                continue
        elif ext == ".py":
            if doc:
                if doc in s:
                    doc = None
                continue
            if s.startswith("#"):
                continue
            skip = False
            for d in ('"""', "'''"):
                n = s.count(d)
                if n == 1:
                    doc, skip = d, True
                    break
                if n >= 2 and s.startswith(d):
                    skip = True
                    break
            if skip:
                continue
        if s:
            yield i, s

def scan_code(abs_path, rel_path):
    ext = os.path.splitext(abs_path)[1].lower()
    rules = [r for r in COMPILED if ext in r[1]]
    if not rules or abs_path.lower().endswith((".min.js", ".map")):
        return []
    lines = read_lines(abs_path)
    if any("secpipe:ignore-file" in l for l in lines[:5]):
        return []
    findings = []
    for i, s in iter_code_lines(lines, ext):
        if "secpipe:ignore" in s:
            continue
        for rid, _, rx, sev, desc, rec in rules:
            if rx.search(s):
                findings.append(Finding("code", rid, sev, rel_path, i, s[:120], rec, {"label": desc}))
    return findings
