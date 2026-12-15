# PR Security Auditor Skill

[![CI](https://github.com/sauravprasad932-droid/pr-security-auditor-skill/actions/workflows/ci.yml/badge.svg)](https://github.com/sauravprasad932-droid/pr-security-auditor-skill/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Offline / Zero-Network](https://img.shields.io/badge/Network-Offline%20%2F%20Zero--Network-brightgreen.svg)](#privacy-and-zero-network-guarantee)
[![Agent Skill](https://img.shields.io/badge/Agent%20Skill-v1.0.0-purple.svg)](SKILL.md)

A deterministic, zero-dependency AI Agent Skill for auditing pull requests, diffs, and repositories. It pairs a 15-rule Python 3 standard-library static preflight scanner (`scripts/static_preflight.py`) with structured contextual auditing for authorization, concurrency, and error-leakage flaws—delivering reproducible JSON telemetry and drop-in remediation patches.

---

## Features & Detection Coverage

### 15 Deterministic Static Rules (`scripts/static_preflight.py`)

| Rule ID | Severity | CWE | Vulnerability Pattern |
| :--- | :--- | :--- | :--- |
| `SEC-001` | `CRITICAL` | `CWE-798` | Hardcoded API keys and service tokens (AWS, GitHub, Stripe, OpenAI, Google, Slack) |
| `SEC-002` | `CRITICAL` | `CWE-798` | Hardcoded private key headers (`RSA`, `EC`, `OPENSSH`, `PRIVATE KEY`) |
| `SEC-003` | `CRITICAL` | `CWE-89` | SQL injection via interpolation, f-strings, or concatenation in `.execute()`, `.query()`, `.raw()` |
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

- **`[SEC-003]` SQL injection via string interpolation** (`CRITICAL`, `CWE-89`, `BLOCK MERGE`) at `invoices.py:4` — Attacker-controlled `invoice_id` is interpolated directly into `cursor.execute(f"SELECT ...")`.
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

Clone directly into your agent's skill directory (for Claude Code, Cursor, Codex CLI, or Windsurf):

```bash
git clone https://github.com/sauravprasad932-droid/pr-security-auditor-skill.git .claude/skills/pr-security-auditor
```

*(For global installation across all projects, clone into `~/.claude/skills/pr-security-auditor`.)*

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

- **100% Local Execution**: `scripts/static_preflight.py` depends exclusively on the Python 3 standard library (`argparse`, `json`, `pathlib`, `re`, `subprocess`, `sys`).
- **Zero Outbound Network Calls**: No telemetry, no external API calls, and no cloud uploads—source code and secrets never leave your machine or CI runner.
- **Cross-Platform Safe**: Tested on Windows and POSIX filesystems with UTF-8 file handling and normalized POSIX JSON paths.

---

## Support & Pro Rule Packs

If `pr-security-auditor-skill` helps protect your repositories or saves review hours on every PR, consider sponsoring maintenance via GitHub Sponsors (`.github/FUNDING.yml`). Teams looking for custom framework rule packs (Terraform/IaC, GraphQL authorization, or compliance audit templates) can reach out or watch releases for upcoming Pro extensions.

---

## License

MIT License — see [LICENSE](LICENSE).
