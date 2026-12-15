---
name: pr-security-auditor
description: Offline, zero-network security auditor for pull requests and repositories. Combines a 15-rule Python stdlib static preflight scanner (hardcoded secrets, SQLi, command injection, unsafe deserialization, SSRF, path traversal, weak JWT/TLS/CORS/crypto, XSS) with contextual logic auditing for IDOR/BOLA ownership checks, TOCTOU race conditions, and error leakage, rendering actionable patch reports.
version: 1.0.1
author: sauravprasad932-droid
license: MIT
compatibility: Claude Code, Cursor, Codex CLI, Windsurf
allowed-tools: Bash(python *), Bash(python3 *), Read, Grep, Glob
metadata:
  category: security-and-review
  requires_network: false
---

# PR Security Auditor

Perform a deterministic, offline security audit on a repository, directory, file, or uncommitted git diff. Execute every step below in strict sequence and never fabricate unverified file paths, line numbers, or scan counts.

## Path & Runtime Resolution (Mandatory)

- Let `<SKILL_DIR>` be the installed directory containing this `SKILL.md` (for example `.agent/skills/pr-security-auditor/`, `.claude/skills/pr-security-auditor/`, or your global skill folder). Always resolve `scripts/static_preflight.py`, `references/severity-rubric.md`, and `assets/report-template.md` relative to `<SKILL_DIR>`, **not** the user's project root.
- Choose the Python executable by OS: use `python` on **Windows** (avoiding the Microsoft Store `python3` alias error) and `python3` on **macOS/Linux**.

## Step 1: Run Static Preflight Scanner

Invoke `<SKILL_DIR>/scripts/static_preflight.py` against the target project path or `--git-diff`:

```bash
# Windows:
python "<SKILL_DIR>/scripts/static_preflight.py" "<target>"
python "<SKILL_DIR>/scripts/static_preflight.py" "<target>" --git-diff

# macOS / Linux:
python3 "<SKILL_DIR>/scripts/static_preflight.py" "<target>"
python3 "<SKILL_DIR>/scripts/static_preflight.py" "<target>" --git-diff
```

- Inspect the JSON output (`scanned_files`, `summary`, `finding_count`, `findings`).
- Verify every reported finding by reading the surrounding function context in the flagged file using `Read`. Confirm whether each hit is a true positive and note exact line numbers.

## Step 2: Load Severity & Merge Policy Rubric

Read `<SKILL_DIR>/references/severity-rubric.md` before assigning final severity or merge verdicts.

- Map all confirmed static findings (`SEC-001` through `SEC-015`) to their CWE, severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), and merge policy (`BLOCK MERGE`, `FIX BEFORE RELEASE`, `ADVISORY`).
- Apply any escalation rules documented in `<SKILL_DIR>/references/severity-rubric.md` (for example, chained vulnerabilities or exposed debuggers).

## Step 3: Contextual Security Audit (Beyond Regex)

Regex preflight alone cannot catch authorization or concurrency bugs. Read the target/changed source files (using `Read` and `Grep`) and explicitly audit for:

1. **IDOR / BOLA Ownership Checks (`CTX-001`, `CWE-639`)**:
   - Inspect route handlers, controllers, and service queries accepting object IDs (`id`, `user_id`, `account_id`, `org_id`, `order_id`).
   - Confirm every read, update, and delete scopes queries by the authenticated principal (`owner_id == current_user.id` or tenant membership check), rather than trusting caller-supplied IDs.
2. **TOCTOU & Race Conditions (`CTX-002`, `CWE-362`)**:
   - Inspect balance transfers, credit/quota deductions, coupon redemptions, seat reservations, and single-use token consumption.
   - Flag check-then-act sequences lacking database row locks (`SELECT ... FOR UPDATE`), atomic conditional updates (`UPDATE ... WHERE balance >= amount`), or idempotency constraints.
3. **Error & Stack-Trace Leakage (`CTX-003`, `CWE-209`)**:
   - Inspect exception handlers, HTTP 500 responses, and catch blocks.
   - Flag raw exception strings (`str(exc)`, `err.stack`), SQL statements, internal file paths, or configuration details returned to external callers.

## Step 4: Render the Audit Report

Read `<SKILL_DIR>/assets/report-template.md` and format your final response strictly according to its markdown schema:

- Populate **Section 1 (Findings Summary)** with exact counts from preflight + contextual checks and the highest-precedence merge verdict (`BLOCK MERGE` > `FIX BEFORE RELEASE` > `ADVISORY` > `APPROVED`).
- If findings exist, populate **Section 2 (Detailed Findings)** sorted from `CRITICAL` to `LOW`, providing a concrete exploit scenario and minimal drop-in patched code for every issue.
- If zero static and zero contextual issues exist, omit Section 2 and render **Section 3 (Clean Verification)**.
