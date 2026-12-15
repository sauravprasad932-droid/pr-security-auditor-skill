# PR Security Auditor Skill

[![CI](https://github.com/sauravprasad932-droid/pr-security-auditor-skill/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sauravprasad932-droid/pr-security-auditor-skill/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Version: v1.0.1](https://img.shields.io/badge/Version-v1.0.1-informational.svg)](SKILL.md)
[![Offline / Zero-Network](https://img.shields.io/badge/Network-Offline%20%2F%20Zero--Network-brightgreen.svg)](#privacy-and-zero-network-guarantee)
[![Agent Skill](https://img.shields.io/badge/Agent%20Skill-SKILL.md-purple.svg)](SKILL.md)

A deterministic, zero-dependency AI Agent Skill for auditing pull requests, diffs, and repositories. Release **`v1.0.1`** pairs a 15-rule Python 3 standard-library static preflight scanner (`scripts/static_preflight.py`)—featuring quote- and comment-aware multi-line and indirect SQL injection detection (`CWE-89`)—with structured contextual auditing for IDOR/BOLA ownership checks, TOCTOU race conditions, and error leakage (`CTX-001`–`CTX-003`), verified by **10/10 passing unit tests** with **0 false positives**.

---

## Key Capabilities (`v1.0.1`)

- **15 Offline Static Rules (`SEC-001`–`SEC-015`)**: Python 3 stdlib scanner with deterministic JSON output, comment-line skipping, `--git-diff` scoping, and repeatable `--exclude` rules.
- **Quote- & Comment-Aware SQLi Engine (`CWE-89`)**: Detects single-line, Black/Ruff/Prettier multi-line `.execute()`/`.query()`/`.raw()` calls, and indirect SQL DML variable assignments (`SELECT ... FROM`, `INSERT INTO`, `UPDATE ... SET`, `DELETE FROM`) without false positives on parameterized `%s`/`$1` queries, SQLAlchemy `text()`, or English prose f-strings.
- **Contextual Logic Auditing (`CTX-001`–`CTX-003`)**: Enforces manual agent inspection for flaws regex cannot catch—IDOR/BOLA ownership checks, TOCTOU race conditions on balances/quotas, and stack-trace leakage.
- **Verified Reliability**: Backed by 10/10 `unittest` checks covering all 15 static rules, Windows/POSIX path normalization, and false-positive guards.

---

## Features & Detection Coverage

### 15 Deterministic Static Rules (`scripts/static_preflight.py`)

| Rule ID | Severity | CWE | Vulnerability Pattern |
| :--- | :--- | :--- | :--- |
| `SEC-001` | `CRITICAL` | `CWE-798` | Hardcoded API keys and service tokens (AWS, GitHub, Stripe, OpenAI, Google, Slack) |
| `SEC-002` | `CRITICAL` | `CWE-798` | Hardcoded private key headers (`RSA`, `EC`, `OPENSSH`, `PRIVATE KEY`) |
| `SEC-003` | `CRITICAL` | `CWE-89` | SQL injection via single-line/multi-line `.execute()`, `.query()`, `.raw()` or indirect SQL DML string construction |
| `SEC-004` | `CRITICAL` | `CWE-78` | OS command injection via `shell=True`, `os.system()`, `os.popen()`, `child_process.exec()` |
| `SEC-005` | `CRITICAL` | `CWE-502` | Unsafe deserialization (`pickle.loads`, `marshal.loads`, `yaml.load` without `SafeLoader`) |
| `SEC-006` | `HIGH` | `CWE-95` | Dynamic code execution (`eval()`, `exec()`, `new Function()`) |
| `SEC-007` | `HIGH` | `CWE-347` | Insecure JWT decoding (`verify_signature=False`, `algorithms=["none"]`, unverified `jwt.decode`) |
| `SEC-008` | `MEDIUM` | `CWE-328` | Weak cryptographic hash algorithms (`hashlib.md5`, `hashlib.sha1`, `crypto.createHash`) |
| `SEC-009` | `HIGH` | `CWE-295` | Disabled TLS certificate validation (`verify=False`, `rejectUnauthorized: false`) |
| `SEC-010` | `HIGH` | `CWE-79` | React / DOM XSS sinks (`dangerouslySetInnerHTML`, `innerHTML =`, `document.write`) |
| `SEC-011` | `MEDIUM` | `CWE-942` | Wildcard CORS origin (`*`) combined with credentials (`allow_credentials=True` / `credentials: true`) |
| `SEC-012` | `LOW` | `CWE-489` | Debug mode enabled in production configs (`DEBUG = True`, `app.run(debug=True)`) |
| `SEC-013` | `MEDIUM` | `CWE-330` | Insecure randomness (`random.choice`, `Math.random`) assigned to token, secret, or OTP variables |
| `SEC-014` | `HIGH` | `CWE-918` | SSRF-prone dynamic URL fetches directly from request inputs (`requests.get(request.*)`, `fetch(req.query/body)`) |
| `SEC-015` | `HIGH` | `CWE-22` | Unvalidated path traversal sinks (`open(os.path.join(..., request.*))`, `fs.readFile(req.*)`) |

### Contextual Audit Checks (Regex-Immune Flaws)

| Audit ID | Severity | CWE | What the Agent Verifies |
| :--- | :--- | :--- | :--- |
| `CTX-001` | `HIGH` | `CWE-639` | **IDOR / BOLA Ownership Checks**: Ensures object lookups and mutations enforce `owner_id == current_user.id` or tenant authorization. |
| `CTX-002` | `HIGH` | `CWE-362` | **TOCTOU Race Conditions**: Flags non-atomic balance, credit, or quota check-then-act flows missing `SELECT ... FOR UPDATE` or atomic SQL updates. |
| `CTX-003` | `LOW` | `CWE-209` | **Error & Stack-Trace Leakage**: Catches raw exception messages, SQL tracebacks, and internal filesystem paths returned in HTTP responses. |

---

## Example FastAPI + SQL Before-and-After Audit

### Vulnerable Pull Request Diff (`invoices.py`)

```python
@app.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: str, current_user: User = Depends(get_current_user)):
    try:
        row = cursor.execute(
            f"SELECT id, amount, pdf_path FROM invoices WHERE id = '{invoice_id}'"
        ).fetchone()
        return {"invoice": row}
    except Exception as exc:
        return JSONResponse(status_code=500, content={"error": str(exc)})
```

### Audit Output Summary

- **`[SEC-003]` SQL injection via string interpolation** (`CRITICAL`, `CWE-89`, `BLOCK MERGE`) at `invoices.py:4` — Attacker-controlled `invoice_id` is interpolated inside a multi-line `cursor.execute(...)` call.
- **`[CTX-001]` Broken Object-Level Authorization (IDOR)** (`HIGH`, `CWE-639`, `BLOCK MERGE`) at `invoices.py:2` — `current_user` is authenticated, but the SQL query never scopes `owner_id = current_user.id`, allowing any user to read another tenant's invoice.
- **`[CTX-003]` Raw exception leakage** (`LOW`, `CWE-209`, `ADVISORY`) at `invoices.py:8` — Returns `str(exc)` to external clients, exposing database driver and schema details.

### Drop-In Patched Code

```python
@app.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: str, current_user: User = Depends(get_current_user)):
    try:
        row = cursor.execute(
            "SELECT id, amount, pdf_path FROM invoices WHERE id = %s AND owner_id = %s",
            (invoice_id, current_user.id),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Invoice not found")
        return {"invoice": row}
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to fetch invoice", extra={"user_id": current_user.id})
        raise HTTPException(status_code=500, detail="Internal server error")
```

---

## Installation

### Option 1: Skills CLI (Recommended)

```bash
npx skills add sauravprasad932-droid/pr-security-auditor-skill
```

### Option 2: Manual Installation

Clone directly into your project's agent skill directory:

```bash
# Claude Code / Codex / Cursor
git clone https://github.com/sauravprasad932-droid/pr-security-auditor-skill.git .claude/skills/pr-security-auditor

# Antigravity / .agent workspace skills
git clone https://github.com/sauravprasad932-droid/pr-security-auditor-skill.git .agent/skills/pr-security-auditor
```

*(For global installation across all projects, clone into `~/.claude/skills/pr-security-auditor` or `~/.agent/skills/pr-security-auditor`.)*

---

## Standalone CLI Usage

Run the static preflight scanner directly in local workflows or CI gates:

```bash
# Scan the current repository
python scripts/static_preflight.py .

# Scan only uncommitted changes in git diff --name-only HEAD
python scripts/static_preflight.py --git-diff

# Fail CI with exit code 1 if any findings are detected
python scripts/static_preflight.py src/ --fail-on-findings

# Add custom exclusions alongside defaults (.git, node_modules, .venv, venv, dist, build, __pycache__, tests/fixtures)
python scripts/static_preflight.py . --exclude legacy --exclude vendor
```

---

## Privacy and Zero-Network Guarantee

- **100% Local Execution**: `scripts/static_preflight.py` depends exclusively on the Python 3 standard library (`argparse`, `dataclasses`, `fnmatch`, `json`, `pathlib`, `re`, `subprocess`, `sys`, `typing`).
- **Zero Outbound Network Calls**: No telemetry, no external API calls, and no cloud uploads—source code and secrets never leave your machine or CI runner.
- **Cross-Platform Safe**: Tested on Windows (`python`) and macOS/Linux (`python3`) with UTF-8 file handling and normalized POSIX JSON paths.

---

## Support & Pro Rule Packs

If `pr-security-auditor-skill` helps protect your repositories or saves review hours on every PR, consider sponsoring maintenance via GitHub Sponsors (`.github/FUNDING.yml`).

---

## Custom Agent Skills & Security Audits

Need private enterprise rulesets (Terraform/IaC, GraphQL authorization, SOC 2 audit templates) or custom AI coding-agent workflows tailored to your stack?

- **Email**: [sauravprasad932@gmail.com](mailto:sauravprasad932@gmail.com)
- **LinkedIn**: [https://www.linkedin.com/in/saurav-prasad-9b9094339](https://www.linkedin.com/in/saurav-prasad-9b9094339)

---

## License

MIT License — see [LICENSE](LICENSE).
