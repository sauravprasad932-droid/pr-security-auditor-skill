# PR Security Audit Report

## 1. Findings Summary

- **Target / Scope**: `<target path or --git-diff scope>`
- **Files Scanned**: `<N>`
- **Static Preflight (`scripts/static_preflight.py`)**: `<finding_count> findings`
- **Contextual Audit (`CTX-001`–`CTX-003`)**: `<N findings>`
- **Merge Verdict**: `<BLOCK MERGE | FIX BEFORE RELEASE | ADVISORY | APPROVED>`

| Severity | Static Findings | Contextual Findings | Total | Merge Policy |
| :--- | :---: | :---: | :---: | :--- |
| `CRITICAL` | 0 | 0 | 0 | `BLOCK MERGE` |
| `HIGH` | 0 | 0 | 0 | `BLOCK MERGE` |
| `MEDIUM` | 0 | 0 | 0 | `FIX BEFORE RELEASE` |
| `LOW` | 0 | 0 | 0 | `ADVISORY` |

---

## 2. Detailed Findings

*(Repeat the block below for every confirmed static or contextual finding, ordered from `CRITICAL` to `LOW`. Omit this section and use Section 3 when zero findings exist.)*

### `[<RULE_ID or CTX_ID>] <Short Vulnerability Title>`

- **Severity**: `<CRITICAL | HIGH | MEDIUM | LOW>`
- **CWE**: `<CWE-XXX>`
- **Merge Policy**: `<BLOCK MERGE | FIX BEFORE RELEASE | ADVISORY>`
- **Location**: `<path/to/file>:<line_number>`
- **Vulnerable Snippet**:
  ```<lang>
  <exact offending line(s)>
  ```
- **Exploit Scenario**:
  <Concrete step-by-step explanation of how an attacker triggers the flaw and what impact results.>
- **Drop-In Patched Code**:
  ```<lang>
  <minimal, production-ready replacement preserving surrounding interfaces>
  ```

---

## 3. Clean Verification (Zero-Findings Path Only)

*(Include this block ONLY when both static preflight and contextual audit produce zero findings.)*

- **Verification Status**: `PASSED — 0 vulnerabilities detected`
- **Static Preflight Coverage**: Executed `scripts/static_preflight.py` across `<N>` scannable files (`SEC-001` through `SEC-015`: `0` findings).
- **Contextual Audit Checks Verified**:
  - `CTX-001` (IDOR / BOLA): Verified resource lookups and mutations enforce authenticated owner/tenant checks.
  - `CTX-002` (TOCTOU / Race Conditions): Verified state transitions, quotas, and balance updates use atomic operations or transactional locks.
  - `CTX-003` (Error Leakage): Verified handlers return sanitized client errors without raw stack traces or internal metadata.
- **Merge Verdict**: `APPROVED`
