# Security Severity Rubric & Merge Policy

Use this rubric during Step 2 and Step 4 of every PR security audit to classify static preflight findings (`SEC-001` through `SEC-015`) and contextual logic flaws into deterministic severity levels and merge actions.

## Merge Policies

| Policy | Severities | Required Action |
| :--- | :--- | :--- |
| **BLOCK MERGE** | `CRITICAL`, `HIGH` | PR must not merge. Exploit path is direct, high-impact, or violates authentication/authorization boundaries. Require patched code and re-verification before approval. |
| **FIX BEFORE RELEASE** | `MEDIUM` | Flag as required remediation before production release or behind a tracked security issue if explicitly deferred for non-sensitive dev tooling. |
| **ADVISORY** | `LOW` | Informational hardening or hygiene finding. Confirm environment gating (e.g., dev-only flag) and recommend cleanup without hard-blocking unless stacked with higher-risk issues. |

## Static Rule Mapping (`SEC-001` through `SEC-015`)

| Rule ID | CWE | Vulnerability Class | Default Severity | Merge Policy |
| :--- | :--- | :--- | :--- | :--- |
| `SEC-001` | `CWE-798` | Hardcoded API keys, cloud credentials, or service tokens | `CRITICAL` | `BLOCK MERGE` |
| `SEC-002` | `CWE-798` | Hardcoded cryptographic private key blocks (`RSA`, `EC`, `OPENSSH`) | `CRITICAL` | `BLOCK MERGE` |
| `SEC-003` | `CWE-89` | SQL injection via string interpolation, f-strings, or concatenation in `.execute()`/`.query()`/`.raw()` | `CRITICAL` | `BLOCK MERGE` |
| `SEC-004` | `CWE-78` | OS command injection via `shell=True`, `os.system()`, `os.popen()`, or `child_process.exec()` | `CRITICAL` | `BLOCK MERGE` |
| `SEC-005` | `CWE-502` | Unsafe deserialization (`pickle.loads`, `marshal.loads`, `yaml.load` without `SafeLoader`) | `CRITICAL` | `BLOCK MERGE` |
| `SEC-006` | `CWE-95` | Dynamic code execution (`eval()`, `exec()`, `new Function()`) | `HIGH` | `BLOCK MERGE` |
| `SEC-007` | `CWE-347` | Insecure JWT decoding (`verify_signature=False`, `algorithms=["none"]`, unverified `jwt.decode`) | `HIGH` | `BLOCK MERGE` |
| `SEC-008` | `CWE-328` | Weak cryptographic hash algorithm (`MD5`, `SHA-1`) | `MEDIUM` | `FIX BEFORE RELEASE` |
| `SEC-009` | `CWE-295` | Disabled TLS certificate verification (`verify=False`, `rejectUnauthorized: false`) | `HIGH` | `BLOCK MERGE` |
| `SEC-010` | `CWE-79` | React / DOM cross-site scripting sinks (`dangerouslySetInnerHTML`, `innerHTML =`, `document.write`) | `HIGH` | `BLOCK MERGE` |
| `SEC-011` | `CWE-942` | Wildcard CORS origin (`*`) paired with credentials (`allow_credentials=True` / `credentials: true`) | `MEDIUM` | `FIX BEFORE RELEASE` |
| `SEC-012` | `CWE-489` | Debug mode enabled (`DEBUG = True`, `app.run(debug=True)`) | `LOW` | `ADVISORY` |
| `SEC-013` | `CWE-330` | Insecure PRNG (`random.choice`, `Math.random`) assigned to token, secret, or OTP variables | `MEDIUM` | `FIX BEFORE RELEASE` |
| `SEC-014` | `CWE-918` | Server-side request forgery (SSRF) via untrusted request URL in `requests`/`fetch`/`axios` | `HIGH` | `BLOCK MERGE` |
| `SEC-015` | `CWE-22` | Path traversal via unvalidated request path in `open()`/`os.path.join()`/`fs.readFile()` | `HIGH` | `BLOCK MERGE` |

## Contextual Logic Flaw Mapping (Manual Audit)

Regex preflight checks cannot infer authorization semantics, transactional atomicity, or data exposure boundaries. Always audit modified handlers and service methods for the following flaws:

| Audit ID | CWE | Flaw Class | Default Severity | Merge Policy | Escalation Criteria |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CTX-001` | `CWE-639` | Broken Object-Level Authorization (IDOR / BOLA) — missing `owner_id == current_user.id` or tenant scope on object lookup/mutation | `HIGH` | `BLOCK MERGE` | Escalate to `CRITICAL` if endpoint modifies billing, admin state, or leaks PII/secrets across tenants. |
| `CTX-002` | `CWE-362` | TOCTOU / Race Condition — non-atomic read-then-write on balances, credits, quotas, inventory, or single-use tokens without row locks (`SELECT ... FOR UPDATE`) or atomic updates | `HIGH` | `BLOCK MERGE` | Escalate to `CRITICAL` on financial ledgers, wallet transfers, or privilege grants. |
| `CTX-003` | `CWE-209` | Error & Stack-Trace Leakage — returning raw exception messages, SQL errors, file paths, or tracebacks to HTTP clients | `LOW` | `ADVISORY` | Escalate to `MEDIUM` (`FIX BEFORE RELEASE`) if internal hostnames, SQL queries, or tokens appear in error payloads. |

## Verification & Calibration Rules

1. **Confirm Exploitability**: Never dismiss a `SEC-*` finding without inspecting surrounding sanitization, ORM parameterization, or path canonicalization (`Path.resolve().is_relative_to(...)`).
2. **Escalate Chained Flaws**: Upgrade `MEDIUM` (`SEC-011` CORS + `CTX-001` IDOR, or `SEC-012` Werkzeug debugger exposed on `0.0.0.0`) to `HIGH` (`BLOCK MERGE`).
3. **Verify Test Scope**: Only downgrade findings in non-production files when confirmed unreachable by runtime code and clear of real credentials.
