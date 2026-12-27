# Threat model: SecPipe
<!-- threat-model-format: 1 -->

## System
SecPipe is a student-built DevSecOps scanner. A FastAPI web app (`web/`) and a CLI (`secpipe/cli.py`) share one
engine (`secpipe/`) that reads a project (ZIP upload, public GitHub URL, or local folder) as text and reports
leaked secrets, insecure code patterns, and vulnerable dependencies (OSV.dev). It runs on a developer's own laptop,
bound to 127.0.0.1 by default; it may be shared on a LAN or through a port-forward tunnel for a demo. No database:
results live in process memory. Does not ship: `samples/` (intentionally vulnerable demo project with FAKE secrets),
`tests/`, `tools/`, `docs/`.

## Principals
- P1 Network visitor: anyone who can reach the port (only when the operator exposes it beyond localhost).
  Controls: HTTP requests without a session. Trusted for: nothing.
- P2 Logged-in user: anyone who types a name on `/login`. There is no password by design (course requirement);
  an optional shared access code (`SECPIPE_ACCESS_CODE`) can gate it. Controls: uploaded ZIP, GitHub URL, `offline` flag,
  name and group strings. Trusted for: scanning their own projects and reading their own results only.
- P3 Author of a scanned project: whoever wrote the files inside a ZIP or repository (may be a stranger's repo that P2
  chose to scan). Controls: file names, paths, sizes, and every byte of file content. Trusted for: nothing; content is data.
- P4 Operator: the person running the server or CLI. Trusted for: everything (config, environment, filesystem).

## Assets
- A1 Host availability and integrity: CPU, RAM, disk, and files outside the temporary work folder.
- A2 Other users' scan results: findings describe weaknesses of someone's project.
- A3 Session signing secret (`.secpipe_secret` or `SECPIPE_SECRET`): forging it forges any identity.
- A4 Network position of the server: reachability of internal addresses (SSRF).
- A5 Integrity of reports: HTML/PDF/SBOM downloads must faithfully show findings and must not run attacker content.

## Wanted
- W1 Reading, deleting, or writing files outside the work folder via ZIP names or paths (Zip Slip, symlinks). Where: S2, S3.
- W2 One user reading another user's results, reports, or SBOM. Where: S1, S4.
- W3 Reaching any host other than github.com / codeload.github.com through the GitHub ingestion. Where: S2.
- W4 One request exhausting CPU, RAM, or disk (catastrophic regex, zip bomb, huge upload). Where: S2, S3.
- W5 Attacker-controlled text becoming markup or a fetched resource in the web pages, HTML report, or PDF (XSS; xhtml2pdf
  fetches `<img>`/`<link>` resources). Where: S4.
- W6 A full secret value appearing in output, reports, or logs instead of the masked form. Where: S3, S4.
- W7 Any path where scanned content is executed, imported, or evaluated. Where: S3.
- W8 Bypass of login, CSRF protection, rate limits, or the concurrent-scan cap. Where: S1.

## Not wanted
- N1 Missing password. Reason: accepted by the course requirement; identity is self-asserted, so two people who type the same
  name share results. Source: lecturer's revision note; mitigated by `SECPIPE_ACCESS_CODE` and localhost binding.
- N2 Anything in `samples/` or `tests/`. Reason: intentionally vulnerable or fake data used as scan targets / fixtures.
- N3 Findings that require operator access (editing config, environment, `.secpipe_secret`, the OSV cache file in the home folder).
- N4 Detection quality: false negatives or false positives of the regex rules. Reason: tracked separately in `tests/test_detection.py`.
- N5 Vulnerabilities in third-party packages that SecPipe does not reach (for example Pillow `ImageMath`: SecPipe never calls it).
- N6 Missing `Secure` cookie flag or HSTS when served over plain HTTP on localhost. Reason: set `SECPIPE_HTTPS=1` behind TLS.
- N7 Denial of service by a logged-in user within the documented limits (6 scans/min, 2 concurrent, 50 MB, 5000 files).

## Validation
- V1 A finding names the principal, the request or input file, and the code path from entry to the harmful operation.
- V2 Reproduce with `python -m pytest -q tests`; add a failing test first. Web checks can use `fastapi.testclient`.
- V3 A resource-exhaustion finding counts only if a single input within the upload limits takes over 10 seconds
  of CPU or over 500 MB of RAM (measure with `python tools/measure_resources.py`).
- V4 A path-traversal or SSRF finding must show the exact string that survives the checks, not only that a check is missing.

## Surfaces
### S1 Login, session, CSRF, limits
- paths: `web/app.py`, `web/templates/login.html`, `web/templates/_userbar.html`
- reached by: P1, P2
- input: login form fields (name, group, code, csrf_token); session cookie; every route's Depends.
- invariants:
  - I1 Every route except `/login`, `/static/*` requires a session user. Enforced: `web/app.py` `current_user`.
  - I2 Every state-changing POST verifies a per-session CSRF token. Enforced: `web/app.py` `check_csrf`.
  - I3 A result is returned only to the user who created it. Enforced: `web/app.py` `_get`.
  - I4 The session and CSRF token are replaced at login. Enforced: `web/app.py` `login`.
  - I5 Scans are limited per user and globally. Enforced: `web/app.py` `SCAN_LIMITER`, `SCAN_SLOTS`.
- sinks: session dict, `RESULTS` store, file-system secret creation in `_load_secret`.

### S2 Upload and GitHub ingestion
- paths: `secpipe/ingest.py`, `web/app.py` (`scan`, `security_headers`)
- reached by: P2, P3
- input: multipart ZIP (name, entries, sizes), GitHub URL string, remote GitHub responses and redirects.
- invariants:
  - I6 No ZIP entry resolves outside the extraction folder. Enforced: `secpipe/ingest.py` `extract_zip`.
  - I7 ZIP entry count and declared uncompressed size are capped. Enforced: `extract_zip` (`MAX_FILES`, `MAX_UNCOMPRESSED`).
  - I8 Only `https://github.com/<owner>/<repo>` is accepted, and every redirect hop is checked before it is requested.
    Enforced: `secpipe/ingest.py` `GITHUB_RE`, `_open_github`.
  - I9 Request bodies over the limit are refused before parsing. Enforced: `web/app.py` `security_headers` (`MAX_BODY`).
  - I10 The temporary folder is always deleted. Enforced: `web/app.py` `scan` (`finally: cleanup`).
- sinks: `zipfile.extractall`, `requests.get`, temp-file writes.

### S3 Scanning engine (file content is hostile)
- paths: `secpipe/walker.py`, `secpipe/secret_scanner.py`, `secpipe/code_patterns.py`, `secpipe/dependencies.py`, `secpipe/scanner.py`
- reached by: P3
- input: every file name and byte inside the scanned project; `requirements*.txt`, `package.json`, `package-lock.json`.
- invariants:
  - I11 Files are only read as text; symlinks, binaries, and files over 1 MB are skipped. Enforced: `walker.py` `walk_files`.
  - I12 Regex rules use bounded quantifiers; lines over 2000 (secrets) or 3000 (code) characters skip the risky rules.
    Enforced: `secret_scanner.py` `scan_secrets`, `code_patterns.py` `iter_code_lines`.
  - I13 Secret values are masked before they enter a finding. Enforced: `secret_scanner.py` `mask`.
  - I14 Package names from manifests are sent to OSV.dev only as data (JSON body), never as part of a command or path.
    Enforced: `dependencies.py` `query_osv`.
- sinks: `re` engine, `json.load` of manifests, outbound HTTPS to api.osv.dev.

### S4 Reports and pages
- paths: `secpipe/report.py`, `web/templates/**`, `web/static/**`
- reached by: P2 (downloads), P3 (content shown)
- input: findings (file names, code snippets, project name) derived from P3 content.
- invariants:
  - I15 All HTML templates autoescape. Enforced: `report.py` `env` (`select_autoescape`), `web/app.py` `Jinja2Templates`.
  - I16 No inline script or style; CSP is `script-src 'self'; style-src 'self'`. Enforced: `web/app.py` `CSP`.
  - I17 Long tokens are split for PDF only through `brk`, which adds spaces and never markup. Enforced: `report.py` `_brk`.
- sinks: Jinja2 rendering, `xhtml2pdf.pisa.CreatePDF`, `Content-Disposition` headers.

### S5 CLI and developer tools
- paths: `secpipe/cli.py`, `tools/**`
- reached by: P4
- input: command-line arguments, local folders.
- invariants:
  - I18 The CLI never executes scanned content. Enforced: `secpipe/cli.py` (calls `scan_project` only).

## Global invariants
- G1 Scanned content is data: it is never executed, imported, or passed to a shell. Enforced: no `eval`, `exec`, `subprocess`
  on scanned data anywhere in `secpipe/` and `web/`.
- G2 The server binds to 127.0.0.1 unless the operator passes `--host`. Enforced: documented start command in `README.md`.
