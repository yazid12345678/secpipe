import json
import pytest
from secpipe.secret_scanner import scan_secrets
from secpipe.code_patterns import scan_code
from secpipe import dependencies as dep

AWS = "AKIAIOSFODNN7EXAMPLE"
GOOG = "AIzaSyD-FAKEKEYFORDEMO00000000000000000"

def run(tmp_path, name, content):
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return scan_secrets(str(p), name) + scan_code(str(p), name)

def ids(findings):
    return {f.rule_id for f in findings}

POSITIVE = [
    (".env", "DB_PASSWORD=hunter2hunter2", "HARDCODED_PASSWORD"),
    (".env", "STRIPE_KEY=sk_live_51HabcdefghijklmnopqrstuvAbCd", "STRIPE_KEY"),
    ("docker-compose.yml", "      - MYSQL_PASSWORD=Zx9kLm2pQw", "HARDCODED_PASSWORD"),
    ("settings.py", 'MYSQL_PASSWORD = "Zx9!kLm2pQ"', "HARDCODED_PASSWORD"),
    ("settings.py", 'ADMIN_PASSWORD = "Adm1nPass!"', "HARDCODED_PASSWORD"),
    ("settings.py", 'password: str = "Adm1nPass!"', "HARDCODED_PASSWORD"),
    ("settings.py", 'SECRET_KEY = "django-insecure-8f3k2j5h6g7d9s0a1q2w"', "HARDCODED_SECRET"),
    ("db.php", "define('DB_PASSWORD', 'rootpass99');", "HARDCODED_PASSWORD"),
    ("db.php", "$c = ['password' => 'secret123'];", "HARDCODED_PASSWORD"),
    ("db.php", '$password = "realpass123"; if ($a < 3) { run(); }', "HARDCODED_PASSWORD"),
    ("cfg.json", '{"password": "jsonpass123"}', "HARDCODED_PASSWORD"),
    ("a.py", f'k = "{AWS}"; g = "{GOOG}"', "AWS_ACCESS_KEY"),
    ("a.py", f'k = "{AWS}"; g = "{GOOG}"', "GOOGLE_API_KEY"),
    ("a.py", 'REDIS = "redis://user:S3cretPw@cache.local:6379"', "URL_CREDENTIALS"),
    ("id_rsa", "-----BEGIN RSA PRIVATE KEY-----", "PRIVATE_KEY"),
    # code
    ("a.py", 'cursor.execute("SELECT * FROM u WHERE id=" + uid)', "PY_SQLI"),
    ("a.py", 'cursor.execute(f"DELETE FROM t WHERE n=\'{name}\'")', "PY_SQLI"),
    ("a.py", 'cursor.execute("SELECT * FROM u WHERE id=%s" % uid)', "PY_SQLI"),
    ("a.py", "DEBUG = True", "PY_DEBUG_TRUE"),
    ("a.py", "h = hashlib.md5(pw).hexdigest()", "PY_WEAK_HASH"),
    ("a.py", "x = eval(user_input)", "PY_EVAL"),
    ("a.py", "yaml.load(cfg)", "PY_YAML_LOAD"),
    ("a.php", '$q = "SELECT * FROM u WHERE id=" . $_GET["id"];', "PHP_SQLI_CONCAT"),
    ("a.php", '$q = "SELECT * FROM u WHERE id=$id";', "PHP_SQLI_INTERP"),
    ("a.php", "include($_GET['page']);", "PHP_LFI"),
    ("a.php", "echo $_GET['name'];", "PHP_XSS"),
    ("a.php", "shell_exec('ls ' . $d);", "PHP_SHELL_EXEC"),
    ("a.js", "el.innerHTML = userInput;", "JS_INNERHTML"),
    ("a.js", "const r = eval(code);", "JS_EVAL"),
    ("a.js", "const f = new Function('a', body);", "JS_NEW_FUNCTION"),
    ("a.js", "exec(`ls ${dir}`);", "JS_CHILD_EXEC"),
    ("a.js", 'db.query("SELECT * FROM u WHERE id=" + id);', "JS_SQLI"),
]

@pytest.mark.parametrize("name,content,expected", POSITIVE)
def test_detects(tmp_path, name, content, expected):
    assert expected in ids(run(tmp_path, name, content))

NEGATIVE = [
    ("a.py", 'password = os.environ["DB_PASSWORD"]'),
    ("a.py", 'password = "changeme"'),
    ("a.py", 'password = "${DB_PASSWORD}"'),
    ("a.py", 'password = "<your-password>"'),
    ("a.py", 'password = "password"'),
    ("a.py", 'token_url = "https://example.com/oauth/token"'),
    ("a.py", 'if password == "adminadmin": pass'),
    (".env", "DB_PASSWORD=${DB_PASSWORD}"),
    (".env", "API_TOKEN="),
    ("package-lock.json", '{"integrity":"sha512-Zk3j8dK2mP9qR7sT1vW4xY6aB0cD2eF5gH8iJ1kL4mN7oP0qR3sT6uV9wX2yZ5aB8cD1eF4gH7iJ0kL3mN6oQ=="}'),
    ("yarn.lock", 'resolved "https://x/y#a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"'),
    ("a.php", '$pdo->exec("SET NAMES utf8");'),
    ("a.php", '$this->system("x");'),
    ("a.php", '$q = "SELECT * FROM u WHERE id = ?";'),
    ("a.py", "# eval(x) hanya komentar"),
    ("a.py", '"""\nJangan pakai eval(x) di sini\n"""\nx = 1'),
    ("a.js", "/* eval(x)\n   eval(y) */\nconst a = 1;"),
    ("a.js", "// el.innerHTML = x"),
    ("a.py", 'cursor.execute("SELECT * FROM u WHERE id=%s", (uid,))'),
    ("a.py", "yaml.load(f, Loader=yaml.SafeLoader)"),
    ("a.py", 'API_KEY = os.environ.get("API_KEY")'),
    ("a.html", '<a href="http://x.com">'),   # ekstensi tidak dipindai oleh rule kode
]

@pytest.mark.parametrize("name,content", NEGATIVE)
def test_no_false_positive(tmp_path, name, content):
    assert run(tmp_path, name, content) == []

def test_multiple_secrets_on_one_line(tmp_path):
    assert {"AWS_ACCESS_KEY", "GOOGLE_API_KEY"} <= ids(run(tmp_path, "a.py", f'a="{AWS}"; b="{GOOG}"'))

def test_no_duplicate_for_same_secret(tmp_path):
    f = [x for x in run(tmp_path, "a.py", f'GOOGLE_API_KEY = "{GOOG}"') if x.type == "secret"]
    assert len(f) == 1

def test_snippets_never_contain_full_secret(tmp_path):
    for x in run(tmp_path, "a.py", f'k="{AWS}"\npassword = "Sup3rS3cretValue"'):
        assert AWS not in x.snippet and "Sup3rS3cretValue" not in x.snippet

# ---------------- dependencies ----------------
def test_parse_requirements_variants(tmp_path):
    p = tmp_path / "requirements.txt"
    p.write_text("# komentar\nflask>=1.0\nRequests[security]==2.19.0 ; python_version>'3'\n"
                 "-r base.txt\nDjango_Rest.Framework==3.1 --hash=sha256:abc\ngit+https://x/y.git\nnumpy~=1.2\n")
    got = {x["name"]: x["version"] for x in dep.parse_requirements(str(p))}
    assert got == {"flask": None, "requests": "2.19.0", "django-rest-framework": "3.1", "numpy": None}

def test_requirements_filename_variants():
    assert dep._is_requirements("requirements-dev.txt") and dep._is_requirements("requirements/base.txt")
    assert not dep._is_requirements("notes.txt")

def test_package_json_and_lock(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"lodash": "4.17.15", "express": "^4.16.0", "x": "latest"}}))
    got = {x["name"]: (x["version"], x.get("approx")) for x in dep.parse_package_json(str(tmp_path / "package.json"))}
    assert got == {"lodash": ("4.17.15", False), "express": ("4.16.0", True), "x": (None, False)}
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": {
        "": {}, "node_modules/lodash": {"version": "4.17.21"}, "node_modules/a/node_modules/b": {"version": "1.0.0"}}}))
    names = {(x["name"], x["version"]) for x in dep.parse_package_lock(str(tmp_path / "package-lock.json"))}
    assert names == {("lodash", "4.17.21"), ("b", "1.0.0")}

def test_lockfile_replaces_package_json(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"lodash": "4.17.15"}}))
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.21"}}}))
    files = [(str(tmp_path / n), n) for n in ("package.json", "package-lock.json")]
    assert [(p["name"], p["version"]) for p in dep.collect_packages(files)] == [("lodash", "4.17.21")]

def _vuln(vid, cve, fixed, sev="HIGH"):
    return {"id": vid, "aliases": [cve], "database_specific": {"severity": sev}, "summary": "s",
            "affected": [{"package": {"name": "django"}, "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]},
                {"type": "GIT", "events": [{"fixed": "deadbeefcafe"}]}]}]}

def test_audit_recommends_minimal_safe_version(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("django==2.2.0\nflask>=1\n")
    v = [_vuln("GHSA-1", "CVE-1", "2.2.10"), _vuln("PYSEC-1", "CVE-1", "2.2.10"), _vuln("GHSA-2", "CVE-2", "2.2.28", "CRITICAL")]
    monkeypatch.setattr(dep, "query_osv", lambda pkgs: ({0: v}, None))
    findings, sbom, err = dep.audit_dependencies([(str(tmp_path / "requirements.txt"), "requirements.txt")])
    real = [f for f in findings if f.rule_id != "UNPINNED_DEPENDENCY"]
    assert err is None and len(real) == 2                       # CVE-1 digabung
    assert "2.2.10" in [f for f in real if f.rule_id == "CVE-1"][0].recommendation
    assert "deadbeefcafe" not in str([f.extra["fixed"] for f in real])
    assert {c["name"]: c["recommended"] for c in sbom}["django"] == "2.2.28"
    assert any(f.rule_id == "UNPINNED_DEPENDENCY" for f in findings)

def test_dependency_penalty_capped():
    from secpipe.scoring import compute_score
    from secpipe.models import Finding
    fs = [Finding("dependency", f"CVE-{i}", "critical", "r.txt", 0, "x", "r") for i in range(20)]
    assert compute_score(fs)["score"] == 50

# ---------------- regresi dari pemindaian library nyata ----------------
@pytest.mark.parametrize("name,content", [
    ("lexer.py", 'TOKEN_COMMENT: "comment",'),
    ("docs.md", 'password = "supersecret"'),
    ("a.py", "hashlib.md5(x, usedforsecurity=False).hexdigest()"),
    ("a.py", 'if url.startswith(("http://", "https://")): pass'),
    ("a.py", 'secret_word = "letmeinplease"'),
])
def test_regressions_no_fp(tmp_path, name, content):
    assert run(tmp_path, name, content) == []

def test_provider_key_still_flagged_in_docs(tmp_path):
    assert "AWS_ACCESS_KEY" in ids(run(tmp_path, "README.md", f"key {AWS}"))

def test_weak_password_word_still_flagged(tmp_path):
    assert "HARDCODED_PASSWORD" in ids(run(tmp_path, "a.py", 'password = "letmeinplease"'))

def test_url_format_examples_are_not_credentials(tmp_path):
    assert run(tmp_path, "a.py", 'u = "https://user:pass@host:port/path"') == []

# ---------------- regresi ReDoS: baris adversarial harus selesai cepat ----------------
import time

ADVERSARIAL = {
    "password-repeat": "password" * 600, "api_key-dots": "api_key." * 600, "url-dots": "a." * 2400,
    "env-key": "KEY=" * 1200, "token-colon": "token: " * 800, "define": 'define("a",' * 400,
    "sql-quotes": '.execute("a" ' * 350, "exec-plus": "exec(" + "+" * 2900, "quote-mix": "pass'\"=" * 800,
}

@pytest.mark.parametrize("cut", [1900, 5000])     # 1900 menguji regex itu sendiri; 5000 menguji batas panjang baris
@pytest.mark.parametrize("label", ADVERSARIAL)
@pytest.mark.parametrize("fname", ["a.py", "a.php", "a.js", ".env", "a.yml"])
def test_adversarial_lines_do_not_hang(tmp_path, label, fname, cut):
    start = time.perf_counter()
    run(tmp_path, fname, ADVERSARIAL[label][:cut] + "\n")
    assert time.perf_counter() - start < 1.5, f"{label} di {fname} terlalu lambat (ReDoS?)"

def test_rule_files_are_not_flagged_by_self_scan():
    import os
    root = os.path.join(os.path.dirname(os.path.dirname(__file__)), "secpipe")
    for name in ("code_patterns.py", "secret_scanner.py"):
        p = os.path.join(root, name)
        assert scan_code(p, name) == [] and scan_secrets(p, name) == []
