# secpipe:ignore-file  (berisi definisi aturan deteksi, bukan kode yang berjalan)
import math
import os
import re
from .models import Finding
from .walker import read_lines, scannable_text

# --- 1. Pola berformat khusus (provider) -> akurat, tanpa konteks nama variabel ---
PROVIDER_RULES = [
    ("AWS_ACCESS_KEY", "AWS Access Key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "critical"),
    ("AWS_SECRET_KEY", "AWS Secret Access Key",
     r"(?i)aws.{0,25}(?:secret|private).{0,25}['\"]([A-Za-z0-9/+=]{40})['\"]", "critical"),
    ("GOOGLE_API_KEY", "Google API Key", r"\bAIza[0-9A-Za-z_\-]{35}\b", "high"),
    ("GOOGLE_OAUTH_TOKEN", "Google OAuth Token", r"\bya29\.[0-9A-Za-z_\-]{20,}\b", "high"),
    ("GITHUB_TOKEN", "GitHub Token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b", "critical"),
    ("PRIVATE_KEY", "Private Key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----", "critical"),
    ("SLACK_TOKEN", "Slack Token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", "high"),
    ("STRIPE_KEY", "Stripe Live Secret Key", r"\b[sr]k_live_[0-9a-zA-Z]{20,}\b", "critical"),
    ("SENDGRID_KEY", "SendGrid API Key", r"\bSG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{30,}\b", "critical"),
    ("TWILIO_KEY", "Twilio API Key", r"\bSK[0-9a-f]{32}\b", "high"),
    ("TELEGRAM_BOT_TOKEN", "Telegram Bot Token", r"\b\d{8,10}:[A-Za-z0-9_\-]{35}\b", "high"),
    ("DISCORD_WEBHOOK", "Discord Webhook", r"https://discord(?:app)?\.com/api/webhooks/\d+/[\w\-]+", "high"),
    ("JWT", "JSON Web Token", r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", "medium"),
    ("URL_CREDENTIALS", "Kredensial di dalam URL / Connection String",
     r"\b[a-z][a-z0-9+.\-]*://[^\s:/@'\"]+:([^\s@'\"/]+)@[^\s'\"/]+", "high"),
]
PROVIDER = [(r, l, re.compile(x), s) for r, l, x, s in PROVIDER_RULES]

# --- 2. Pola berbasis nama variabel (password = "...", 'secret' => '...', dll) ---
KEY = (r"(?:password|passwd|pwd|passphrase|secret|token|api[_\-]?key|apikey|access[_\-]?key|"
       r"private[_\-]?key|client[_\-]?secret|auth[_\-]?key|credential)")
PASSWORD_WORDS = ("password", "passwd", "pwd", "passphrase")
HIGH_WORDS = PASSWORD_WORDS + ("secret", "private")
NOT_SECRET_SUFFIX = ("_url", "_uri", "_path", "_file", "_name", "_field", "_id", "_type", "_header",
                     "_endpoint", "_label", "_text", "_hint", "_regex", "_pattern")

# Catatan keamanan: semua kuantifier dibatasi ({m,n}) dan kata kunci dicek SETELAH match,
# karena pola `[\w.\-]*KEY[\w.\-]*` memiliki backtracking eksponensial (ReDoS) pada baris panjang.
KEY_RE = re.compile(KEY, re.I)
QUOTED = re.compile(
    r"(?P<key>[\w.\-]{1,80})[\"']?\s{0,20}(?::\s{0,20}[\w\[\], ]{1,40})?\s{0,20}(?:=>|:=|[:=])\s{0,20}"
    r"[brfBRF]{0,2}(?P<q>['\"])(?P<val>[^'\"\s]{6,200})(?P=q)")
PHP_DEFINE = re.compile(
    r"(?i)define\(\s{0,20}['\"](?P<key>\w{1,60})['\"]\s{0,20},\s{0,20}['\"](?P<val>[^'\"]{6,200})['\"]")
UNQUOTED = re.compile(
    r"^\s{0,40}(?:-\s{1,5})?(?:export\s{1,5})?(?P<key>[\w.\-]{1,80})\s{0,20}[:=]\s{0,20}"
    r"(?P<val>[^\s#'\"$<{(\[][^\s#]{5,200})\s{0,20}$")
DOC_EXT = {".md", ".rst", ".txt", ".adoc"}
CONFIG_EXT = {".env", ".ini", ".cfg", ".conf", ".properties", ".yml", ".yaml", ".toml"}

PLACEHOLDER_EXACT = {"password", "passwd", "secret", "changeme", "change_me", "yourpassword", "your_password",
                     "example", "test", "none", "null", "undefined", "todo", "token", "apikey", "api_key",
                     "required", "optional", "string", "enter_password", "redacted", "hidden",
                     "pass", "pw", "pwd", "user", "username", "mypassword", "secretpassword", "host", "port"}
PLACEHOLDER_START = ("your", "<", "${", "{{", "%(", "$(", "xxx", "***", "change", "example", "placeholder", "insert", "my_")

ENTROPY_RE = re.compile(r"['\"]([A-Za-z0-9+/=_\-]{24,})['\"]")
ENTROPY_CTX = re.compile(r"(?i)key|secret|token|pass|auth|cred|sign|salt|seed")
ENTROPY_SKIP = re.compile(r"(?i)integrity|sha\d{3}-|data:image|checksum|\bhash\b")

def is_placeholder(val):
    v = val.strip().lower()
    return (v in PLACEHOLDER_EXACT or v.startswith(PLACEHOLDER_START) or v.endswith("}") and "{" in v
            or re.fullmatch(r"(.)\1+", v) is not None or re.fullmatch(r"[*x#.\-_]+", v) is not None)

def looks_secret(val):
    """Kata biasa seperti "comment" bukan rahasia; rahasia umumnya ada angka atau huruf campuran."""
    return bool(re.search(r"\d", val)) or (any(c.isupper() for c in val) and any(c.islower() for c in val))

def shannon_entropy(s):
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in freq.values())

def mask(value):
    """Samarkan rahasia agar laporan tidak membocorkannya lagi."""
    if len(value) <= 8:
        return value[:1] + "****"
    return value[:4] + "****" + value[-2:]

def _is_config_file(name):
    return name.startswith(".env") or os.path.splitext(name)[1] in CONFIG_EXT

def _rec(label):
    return (f"{label} terdeteksi. Cabut/rotasi kredensial, hapus dari kode, pindahkan ke environment "
            "variable atau secret manager, dan bersihkan riwayat git.")

def scan_secrets(abs_path, rel_path):
    name = os.path.basename(abs_path).lower()
    if not scannable_text(name):
        return []
    is_cfg = _is_config_file(name)
    is_doc = os.path.splitext(name)[1] in DOC_EXT
    findings = []
    lines = read_lines(abs_path)
    if any("secpipe:ignore-file" in l for l in lines[:5]):
        return []
    for i, line in enumerate(lines, start=1):
        if len(line) > 5000 or "secpipe:ignore" in line:
            continue
        covered = []   # nilai yang sudah terdeteksi di baris ini (cegah laporan ganda)

        def add(rid, label, sev, raw, snippet=None):
            covered.append(raw)
            findings.append(Finding("secret", rid, sev, rel_path, i, snippet or mask(raw), _rec(label), {"label": label}))

        def seen(val):
            return any(val in c or c in val for c in covered)

        for rid, label, rx, sev in PROVIDER:
            for m in rx.finditer(line):
                raw = m.group(1) if m.groups() else m.group(0)
                if rid == "URL_CREDENTIALS":
                    if is_placeholder(raw):
                        continue
                    add(rid, label, sev, raw, re.sub(r"://[^@]+@", "://****:****@", m.group(0)))
                else:
                    add(rid, label, sev, raw)

        long_line = len(line) > 2000
        for m in ([] if (is_doc or long_line) else list(QUOTED.finditer(line)) + list(PHP_DEFINE.finditer(line))):
            key, val = m.group("key").lower(), m.group("val")
            if not KEY_RE.search(key):
                continue
            if key.endswith(NOT_SECRET_SUFFIX) or is_placeholder(val) or seen(val) or "://" in val or val.startswith(("/", ".")):
                continue
            pw = any(w in key for w in PASSWORD_WORDS)
            if not pw and not looks_secret(val):
                continue
            sev = "high" if any(w in key for w in HIGH_WORDS) else "medium"
            label = "Hardcoded Password" if pw else "Hardcoded Secret/API Key/Token"
            add("HARDCODED_PASSWORD" if pw else "HARDCODED_SECRET", label, sev, val)

        if is_cfg and not is_doc and not long_line:
            m = UNQUOTED.match(line)
            if m and KEY_RE.search(m.group("key")) and not m.group("key").lower().endswith(NOT_SECRET_SUFFIX):
                val = m.group("val")
                pw = any(w in m.group("key").lower() for w in PASSWORD_WORDS)
                if not is_placeholder(val) and not seen(val) and "://" not in val and (pw or looks_secret(val)):
                    add("HARDCODED_PASSWORD" if pw else "HARDCODED_SECRET",
                        "Hardcoded Password" if pw else "Hardcoded Secret/API Key/Token",
                        "high" if any(w in m.group("key").lower() for w in HIGH_WORDS) else "medium", val)

        if not covered and not long_line and not ENTROPY_SKIP.search(line):
            for m in ENTROPY_RE.finditer(line):
                s = m.group(1)
                classes = sum([any(c.islower() for c in s), any(c.isupper() for c in s), any(c.isdigit() for c in s)])
                ctx = ENTROPY_CTX.search(line) is not None
                if shannon_entropy(s) > (4.0 if ctx else 4.7) and classes == 3 and (ctx or len(s) >= 40):
                    findings.append(Finding(
                        "secret", "HIGH_ENTROPY_STRING", "low", rel_path, i, mask(s),
                        "String acak berentropi tinggi, kemungkinan token/kunci. Verifikasi manual.",
                        {"label": "String acak berentropi tinggi"}))
                    break
    return findings
