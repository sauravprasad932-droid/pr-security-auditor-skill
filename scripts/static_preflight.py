#!/usr/bin/env python3
"""Offline static security preflight scanner for PR and repository audits.

Uses Python 3 standard library only and performs zero network calls.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path
from typing import TYPE_CHECKING, TypedDict

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

DEFAULT_EXCLUDES: tuple[str, ...] = (
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    "__pycache__",
    "tests/fixtures",
)

SCANNABLE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".pyw",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".mts",
        ".cts",
        ".html",
        ".htm",
        ".vue",
        ".svelte",
        ".yml",
        ".yaml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
        ".sh",
        ".bash",
        ".zsh",
        ".sql",
        ".rb",
        ".php",
        ".go",
        ".java",
        ".cs",
        ".rs",
        ".kt",
        ".swift",
        ".tf",
        ".tfvars",
    }
)

SEVERITY_ORDER: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
SEVERITY_RANK: dict[str, int] = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}

COMMENT_PREFIXES: tuple[str, ...] = ("#", "//", "/*", "*")
MAX_SNIPPET_LENGTH = 200
CORS_MULTILINE_WINDOW = 6
MAX_SQL_SPAN_LINES = 25

SQL_SINK_CALL_RE = re.compile(r"\.(?:execute|executemany|query|raw)\s*\(")
SQL_SINK_CLAUSE_RE = re.compile(
    r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|WITH)\b",
    re.IGNORECASE,
)
SQL_DML_CLAUSE_RE = re.compile(
    r"^\s*(?:\(\s*)*"
    r"(?:"
    r"SELECT\s+(?:DISTINCT\s+|ALL\s+)?"
    r"(?:\*|[\w.`\"\[\]]+(?:\s*\([^)]*\))?(?:\s+AS\s+[\w.\"`]+)?"
    r"(?:\s*,\s*[\w.`\"\[\]*]+(?:\s*\([^)]*\))?(?:\s+AS\s+[\w.\"`]+)?)*)"
    r"\s+FROM\s+(?:[\w.`\"\[\]]+|\{[^}]+\}(?=\s+(?:WHERE|JOIN|ORDER|GROUP|LIMIT)\b))"
    r"|INSERT\s+(?:OR\s+\w+\s+|IGNORE\s+)?INTO\s+[\w.`\"\[\]]+"
    r"|UPDATE\s+[\w.`\"\[\]]+\s+SET\s+"
    r"|DELETE\s+FROM\s+[\w.`\"\[\]]+"
    r")\b",
    re.IGNORECASE | re.DOTALL,
)
FSTRING_INTERP_RE = re.compile(r"(?<!\{)\{[^{}]+\}(?!\})")
TEMPLATE_INTERP_RE = re.compile(r"\$\{[^}]+\}")
AFTER_CONCAT_OR_FORMAT_RE = re.compile(r"^\s*(?:\+|%(?!=)|\.format\s*\()")
BEFORE_CONCAT_RE = re.compile(r"\+\s*$")
STMT_UNCLOSED_ASSIGN_RE = re.compile(r"(?:=|return\b)")


class Finding(TypedDict):
    """Structured security finding emitted by the static preflight scanner."""

    file: str
    line: int
    rule_id: str
    severity: str
    cwe: str
    title: str
    snippet: str


class AuditReport(TypedDict):
    """Top-level JSON report produced by the static preflight scanner."""

    scanned_files: list[str]
    summary: dict[str, int]
    finding_count: int
    findings: list[Finding]


@dataclass(frozen=True)
class SecurityRule:
    """Definition of a single deterministic static security rule."""

    rule_id: str
    severity: str
    cwe: str
    title: str
    pattern: re.Pattern[str] | None


@dataclass(frozen=True)
class _StringSegment:
    """Extracted string or template literal segment within source text."""

    prefix: str
    quote: str
    body: str
    start: int
    end: int


CORS_WILDCARD_ORIGIN_RE = re.compile(
    r"(?:"
    r"\ballow_origins\s*=\s*\[\s*[\"']\*[\"']\s*\]"
    r"|\borigin\s*:\s*(?:\[\s*)?[\"']\*[\"']"
    r")"
)
CORS_CREDENTIALS_RE = re.compile(
    r"(?:"
    r"\ballow_credentials\s*=\s*True\b"
    r"|\bcredentials\s*:\s*true\b"
    r")"
)


RULES: tuple[SecurityRule, ...] = (
    SecurityRule(
        rule_id="SEC-001",
        severity="CRITICAL",
        cwe="CWE-798",
        title="Hardcoded API key or service token",
        pattern=re.compile(
            r"(?:"
            r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
            r"|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b"
            r"|\bgithub_pat_[A-Za-z0-9_]{22,}\b"
            r"|\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b"
            r"|\bsk-(?:proj-|testfake)[A-Za-z0-9_-]{16,}\b"
            r"|\bsk-[A-Za-z0-9]{24,}\b"
            r"|\bAIza[0-9A-Za-z_-]{35}\b"
            r"|\bxox[baprs]-[0-9A-Za-z-]{10,}\b"
            r"|(?i:\b(?:api_key|aws_secret_access_key|secret_key|private_token)\b"
            r"\s*[:=]\s*[\"'](?!your_|example|placeholder|changeme|replace)"
            r"[A-Za-z0-9+/=_-]{24,}[\"'])"
            r")"
        ),
    ),
    SecurityRule(
        rule_id="SEC-002",
        severity="CRITICAL",
        cwe="CWE-798",
        title="Hardcoded private key block",
        pattern=re.compile(r"-----BEGIN\s+(?:[A-Z0-9]+\s+)?PRIVATE\s+KEY-----"),
    ),
    SecurityRule(
        rule_id="SEC-003",
        severity="CRITICAL",
        cwe="CWE-89",
        title="SQL injection via string interpolation or concatenation",
        pattern=None,
    ),
    SecurityRule(
        rule_id="SEC-004",
        severity="CRITICAL",
        cwe="CWE-78",
        title="Command injection via shell execution",
        pattern=re.compile(
            r"(?:"
            r"\bshell\s*=\s*True\b"
            r"|\bos\.(?:system|popen)\s*\("
            r"|\bchild_process\.exec(?:Sync)?\s*\("
            r")"
        ),
    ),
    SecurityRule(
        rule_id="SEC-005",
        severity="CRITICAL",
        cwe="CWE-502",
        title="Unsafe deserialization of untrusted data",
        pattern=re.compile(
            r"(?:"
            r"\b(?:pickle|cPickle|marshal|shelve)\.(?:loads?|Unpickler)\s*\("
            r"|\byaml\.unsafe_load\s*\("
            r"|\byaml\.load\s*\((?![^)]*(?:Loader\s*=\s*(?:yaml\.)?C?SafeLoader\b|SafeLoader\b))"
            r")"
        ),
    ),
    SecurityRule(
        rule_id="SEC-006",
        severity="HIGH",
        cwe="CWE-95",
        title="Dynamic code execution",
        pattern=re.compile(
            r"(?:"
            r"(?<![.\w])(?:eval|exec)\s*\("
            r"|\b(?:window|global|globalThis)\.(?:eval|exec)\s*\("
            r"|\bnew\s+Function\s*\("
            r")"
        ),
    ),
    SecurityRule(
        rule_id="SEC-007",
        severity="HIGH",
        cwe="CWE-347",
        title="Insecure JWT signature verification",
        pattern=re.compile(
            r"(?:"
            r"[\"']verify_signature[\"']\s*:\s*False\b"
            r"|\bverify_signature\s*=\s*False\b"
            r"|\bjwt\.decode\s*\([^#\n]*\bverify\s*=\s*False\b"
            r"|\balgorithms\s*[:=]\s*\[[^\]]*[\"']none[\"']"
            r"|\bjwt\.decode\s*\(\s*[^,)]+\s*\)"
            r")",
            re.IGNORECASE,
        ),
    ),
    SecurityRule(
        rule_id="SEC-008",
        severity="MEDIUM",
        cwe="CWE-328",
        title="Weak cryptographic hash algorithm",
        pattern=re.compile(
            r"(?:"
            r"\bhashlib\.(?:md5|sha1)\s*\("
            r"|\bhashlib\.new\s*\(\s*[\"'](?:md5|sha1)[\"']"
            r"|\bcrypto\.createHash\s*\(\s*[\"'](?:md5|sha1)[\"']"
            r")",
            re.IGNORECASE,
        ),
    ),
    SecurityRule(
        rule_id="SEC-009",
        severity="HIGH",
        cwe="CWE-295",
        title="Disabled TLS certificate verification",
        pattern=re.compile(
            r"(?:"
            r"(?!.*\bjwt\.decode\b)[^#\n]*\bverify\s*=\s*False\b"
            r"|\brejectUnauthorized\s*:\s*false\b"
            r"|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0[\"']?"
            r"|\bssl\._create_unverified_context\b"
            r")"
        ),
    ),
    SecurityRule(
        rule_id="SEC-010",
        severity="HIGH",
        cwe="CWE-79",
        title="Cross-site scripting (XSS) via unsafe DOM sink",
        pattern=re.compile(
            r"(?:"
            r"\bdangerouslySetInnerHTML\b"
            r"|\.\s*(?:innerHTML|outerHTML)\s*(?:\+?=)"
            r"|\bdocument\.write(?:ln)?\s*\("
            r")"
        ),
    ),
    SecurityRule(
        rule_id="SEC-011",
        severity="MEDIUM",
        cwe="CWE-942",
        title="Wildcard CORS origin combined with credentials",
        pattern=None,
    ),
    SecurityRule(
        rule_id="SEC-012",
        severity="LOW",
        cwe="CWE-489",
        title="Debug mode enabled in application configuration",
        pattern=re.compile(
            r"(?:"
            r"(?<![.\w])DEBUG\s*=\s*True\b"
            r"|\.run\s*\([^#\n]*\bdebug\s*=\s*True\b"
            r"|\bapp\.debug\s*=\s*True\b"
            r")"
        ),
    ),
    SecurityRule(
        rule_id="SEC-013",
        severity="MEDIUM",
        cwe="CWE-330",
        title="Insecure random generator used for security token or secret",
        pattern=re.compile(
            r"\b[A-Za-z0-9_]*(?:token|secret|otp|nonce|salt|csrf|session_id|reset_code|api_key|password)[A-Za-z0-9_]*\b"
            r"\s*=\s*[^#\n]*\b(?:random\.(?:choice|choices|randint|randrange|random|getrandbits)|Math\.random)\s*\(",
            re.IGNORECASE,
        ),
    ),
    SecurityRule(
        rule_id="SEC-014",
        severity="HIGH",
        cwe="CWE-918",
        title="Server-side request forgery (SSRF) via untrusted request URL",
        pattern=re.compile(
            r"\b(?:requests\.(?:get|post|put|delete|patch|head|request)"
            r"|httpx\.(?:get|post|put|delete|patch|head|request)"
            r"|urllib\.request\.urlopen"
            r"|fetch"
            r"|axios(?:\.(?:get|post|put|delete|patch|head|request))?)\s*\([^#\n;]*"
            r"(?:\brequest\.(?:args|form|values|json|data|query_params|GET|POST|url)\b|\breq\.(?:query|body|params)\b)"
        ),
    ),
    SecurityRule(
        rule_id="SEC-015",
        severity="HIGH",
        cwe="CWE-22",
        title="Path traversal via unvalidated request file path",
        pattern=re.compile(
            r"(?:(?<![.\w])open|os\.path\.join|send_file|FileResponse"
            r"|fs\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|promises\.readFile)"
            r"|path\.(?:join|resolve)"
            r"|res\.(?:sendFile|download))\s*\([^#\n;]*"
            r"(?:\brequest\.(?:args|form|values|json|data|query_params|GET|POST)\b|\breq\.(?:query|body|params)\b)"
        ),
    ),
)

RULE_BY_ID: dict[str, SecurityRule] = {rule.rule_id: rule for rule in RULES}


def normalize_posix(path: Path, base: Path | None = None) -> str:
    """Return a normalized POSIX path string relative to base when possible."""
    if base is not None:
        try:
            rel = path.resolve().relative_to(base.resolve())
            return rel.as_posix()
        except ValueError:
            pass
    return path.as_posix()


def is_scannable_file(path: Path) -> bool:
    """Return True if the file extension or name belongs to scannable source/config."""
    name = path.name
    if name == ".env" or name.startswith(".env."):
        return True
    return path.suffix.lower() in SCANNABLE_EXTENSIONS


def normalize_exclude_pattern(raw: str) -> str:
    """Normalize an exclude path or glob into POSIX form without trailing slashes."""
    return raw.replace("\\", "/").strip().strip("/")


def path_matches_excludes(rel_posix: str, excludes: Sequence[str]) -> bool:
    """Check whether a relative POSIX path matches any exclude entry."""
    if not rel_posix or rel_posix == ".":
        return False
    parts = rel_posix.split("/")
    for raw_pattern in excludes:
        pattern = normalize_exclude_pattern(raw_pattern)
        if not pattern:
            continue
        if "/" not in pattern:
            if any(part == pattern or fnmatch(part, pattern) for part in parts):
                return True
        elif (
            rel_posix == pattern
            or rel_posix.startswith(f"{pattern}/")
            or fnmatch(rel_posix, pattern)
            or f"/{pattern}/" in f"/{rel_posix}/"
        ):
            return True
    return False


def is_comment_only_line(line: str) -> bool:
    """Return True for empty lines or comment-only lines."""
    stripped = line.lstrip()
    if not stripped:
        return True
    return stripped.startswith(COMMENT_PREFIXES)


def format_snippet(line: str) -> str:
    """Trim whitespace and cap snippet length for compact JSON output."""
    text = line.strip()
    if len(text) > MAX_SNIPPET_LENGTH:
        return f"{text[: MAX_SNIPPET_LENGTH - 3]}..."
    return text


def _make_finding(
    display_path: str, line_no: int, rule: SecurityRule, snippet: str
) -> Finding:
    """Build a structured Finding dictionary for a rule match."""
    return {
        "file": display_path,
        "line": line_no,
        "rule_id": rule.rule_id,
        "severity": rule.severity,
        "cwe": rule.cwe,
        "title": rule.title,
        "snippet": snippet,
    }


def _match_quote_at(text: str, pos: int) -> tuple[str, str, int] | None:
    """Detect string/template opening at pos; return (prefix, quote, body_start)."""
    for prefix_len in (2, 1, 0):
        quote_pos = pos + prefix_len
        if quote_pos >= len(text):
            continue
        prefix = text[pos:quote_pos]
        if prefix and not (
            set(prefix.lower()).issubset({"f", "r", "u", "b"})
            and (pos == 0 or not (text[pos - 1].isalnum() or text[pos - 1] == "_"))
        ):
            continue
        if text.startswith('"""', quote_pos) or text.startswith("'''", quote_pos):
            return prefix, text[quote_pos : quote_pos + 3], quote_pos + 3
        ch = text[quote_pos]
        if ch in {'"', "'"} or (prefix_len == 0 and ch == "`"):
            return prefix, ch, quote_pos + 1
    return None


def _consume_string(text: str, body_start: int, quote: str) -> tuple[int, bool]:
    """Advance past a string body and return (index_after_quote, was_closed)."""
    j = body_start
    qlen = len(quote)
    while j < len(text):
        if text[j] == "\\":
            j += 2
            continue
        if text.startswith(quote, j):
            return j + qlen, True
        j += 1
    return len(text), False


def _skip_comment(text: str, pos: int) -> int | None:
    """If pos starts a line or block comment outside strings, return index after it."""
    if text[pos] == "#" or text.startswith("//", pos):
        nl = text.find("\n", pos)
        return len(text) if nl == -1 else nl
    if text.startswith("/*", pos):
        end = text.find("*/", pos + 2)
        return len(text) if end == -1 else end + 2
    return None


def _scan_string_segments(text: str) -> list[_StringSegment]:
    """Extract string and template literal segments while skipping comments."""
    segments: list[_StringSegment] = []
    i = 0
    while i < len(text):
        comment_end = _skip_comment(text, i)
        if comment_end is not None:
            i = comment_end
            continue
        opened = _match_quote_at(text, i)
        if opened is not None:
            prefix, quote, body_start = opened
            end, was_closed = _consume_string(text, body_start, quote)
            body_end = end - len(quote) if was_closed else end
            segments.append(
                _StringSegment(
                    prefix=prefix,
                    quote=quote,
                    body=text[body_start:body_end],
                    start=i,
                    end=end,
                )
            )
            i = end
            continue
        i += 1
    return segments


def _group_implicit_strings(
    text: str, segments: list[_StringSegment]
) -> list[tuple[list[_StringSegment], str, str]]:
    """Merge Python adjacent string literals separated only by whitespace."""
    groups: list[list[_StringSegment]] = []
    for seg in segments:
        if groups and not text[groups[-1][-1].end : seg.start].strip():
            groups[-1].append(seg)
        else:
            groups.append([seg])

    result: list[tuple[list[_StringSegment], str, str]] = []
    for idx, grp in enumerate(groups):
        prev_end = groups[idx - 1][-1].end if idx > 0 else 0
        next_start = groups[idx + 1][0].start if idx + 1 < len(groups) else len(text)
        before = text[prev_end : grp[0].start]
        after = text[grp[-1].end : next_start]
        result.append((grp, before, after))
    return result


def _segment_has_interpolation(seg: _StringSegment) -> bool:
    """Return True if a string or template segment performs interpolation."""
    if "f" in seg.prefix.lower() and FSTRING_INTERP_RE.search(seg.body):
        return True
    return seg.quote == "`" and bool(TEMPLATE_INTERP_RE.search(seg.body))


def _analyze_sql_expression(expr_text: str, *, require_strict_dml: bool) -> bool:
    """Return True if expr_text constructs a dynamic SQL query unsafely."""
    segments = _scan_string_segments(expr_text)
    if not segments:
        return False

    clause_re = SQL_DML_CLAUSE_RE if require_strict_dml else SQL_SINK_CLAUSE_RE
    for grp, before, after in _group_implicit_strings(expr_text, segments):
        combined_body = "".join(seg.body for seg in grp)
        if not clause_re.search(combined_body):
            continue
        has_interp = any(_segment_has_interpolation(seg) for seg in grp)
        has_concat = bool(
            AFTER_CONCAT_OR_FORMAT_RE.match(after) or BEFORE_CONCAT_RE.search(before)
        )
        if has_interp or has_concat:
            return True
    return False


def _extract_balanced_block(
    lines: Sequence[str],
    start_idx: int,
    open_col: int,
    max_lines: int = MAX_SQL_SPAN_LINES,
) -> tuple[int, str]:
    """Extract text from start_idx[open_col:] until paren depth closes or max_lines."""
    depth = 0
    end_idx = min(len(lines) - 1, start_idx + max_lines - 1)
    snippet_text = "\n".join(lines[start_idx : end_idx + 1])
    i = open_col
    while i < len(snippet_text):
        comment_end = _skip_comment(snippet_text, i)
        if comment_end is not None:
            i = comment_end
            continue
        opened = _match_quote_at(snippet_text, i)
        if opened is not None:
            _, quote, body_start = opened
            i, _ = _consume_string(snippet_text, body_start, quote)
            continue
        ch = snippet_text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth <= 0:
                closed_text = snippet_text[: i + 1]
                span_lines = closed_text.count("\n")
                return start_idx + span_lines, closed_text
        i += 1
    return end_idx, snippet_text


def _has_unclosed_delimiters(text: str) -> bool:
    """Return True if text leaves parens, quotes, or line continuation open."""
    if text.rstrip().endswith("\\"):
        return True
    depth = 0
    i = 0
    while i < len(text):
        comment_end = _skip_comment(text, i)
        if comment_end is not None:
            i = comment_end
            continue
        opened = _match_quote_at(text, i)
        if opened is not None:
            _, quote, body_start = opened
            end, was_closed = _consume_string(text, body_start, quote)
            if not was_closed:
                return True
            i = end
            continue
        if text[i] in "([{":
            depth += 1
        elif text[i] in ")]}":
            depth = max(0, depth - 1)
        i += 1
    return depth > 0


def _collect_sink_sql_findings(
    display_path: str, lines: Sequence[str], rule: SecurityRule
) -> tuple[list[Finding], set[int]]:
    """Detect single-line and multi-line SQLi inside .execute/.query/.raw calls."""
    findings: list[Finding] = []
    covered_lines: set[int] = set()
    idx = 0
    while idx < len(lines):
        raw_line = lines[idx]
        if is_comment_only_line(raw_line):
            idx += 1
            continue
        match = SQL_SINK_CALL_RE.search(raw_line)
        if match is None:
            idx += 1
            continue
        open_col = match.end() - 1
        end_idx, call_text = _extract_balanced_block(lines, idx, open_col)
        if _analyze_sql_expression(call_text, require_strict_dml=False):
            findings.append(
                _make_finding(display_path, idx + 1, rule, format_snippet(raw_line))
            )
            covered_lines.update(range(idx + 1, end_idx + 2))
            idx = end_idx + 1
            continue
        idx += 1
    return findings, covered_lines


def _extract_statement_block(
    lines: Sequence[str],
    start_idx: int,
    max_lines: int = MAX_SQL_SPAN_LINES,
) -> tuple[int, str]:
    """Collect lines from start_idx until delimiters/quotes balance or max_lines."""
    end_limit = min(len(lines) - 1, start_idx + max_lines - 1)
    for end_idx in range(start_idx, end_limit + 1):
        candidate = "\n".join(lines[start_idx : end_idx + 1])
        if not _has_unclosed_delimiters(candidate):
            return end_idx, candidate
    return end_limit, "\n".join(lines[start_idx : end_limit + 1])


def _collect_indirect_sql_findings(
    display_path: str,
    lines: Sequence[str],
    covered_lines: set[int],
    rule: SecurityRule,
) -> list[Finding]:
    """Detect dynamic SQL DML string assignments and multi-line SQL expressions."""
    findings: list[Finding] = []
    idx = 0
    while idx < len(lines):
        line_no = idx + 1
        raw_line = lines[idx]
        if line_no in covered_lines or is_comment_only_line(raw_line):
            idx += 1
            continue

        if _has_unclosed_delimiters(raw_line) and STMT_UNCLOSED_ASSIGN_RE.search(
            raw_line
        ):
            end_idx, block_text = _extract_statement_block(lines, idx)
            if _analyze_sql_expression(block_text, require_strict_dml=True):
                findings.append(
                    _make_finding(display_path, line_no, rule, format_snippet(raw_line))
                )
                idx = end_idx + 1
                continue
        elif _analyze_sql_expression(raw_line, require_strict_dml=True):
            findings.append(
                _make_finding(display_path, line_no, rule, format_snippet(raw_line))
            )
        idx += 1
    return findings


def _evaluate_cors_line(
    raw_line: str,
    line_no: int,
    last_wildcard_line: int | None,
    last_credentials_line: int | None,
) -> tuple[bool, int | None, int | None]:
    """Track single-line and adjacent-line wildcard CORS + credentials pairs."""
    has_wildcard = bool(CORS_WILDCARD_ORIGIN_RE.search(raw_line))
    has_credentials = bool(CORS_CREDENTIALS_RE.search(raw_line))

    if has_wildcard and has_credentials:
        return True, None, None
    if has_wildcard:
        if (
            last_credentials_line is not None
            and line_no - last_credentials_line <= CORS_MULTILINE_WINDOW
        ):
            return True, None, None
        return False, line_no, last_credentials_line
    if has_credentials:
        if (
            last_wildcard_line is not None
            and line_no - last_wildcard_line <= CORS_MULTILINE_WINDOW
        ):
            return True, None, None
        return False, last_wildcard_line, line_no
    return False, last_wildcard_line, last_credentials_line


def scan_lines(display_path: str, lines: Iterable[str]) -> list[Finding]:
    """Scan file lines against all security rules and return structured findings."""
    line_list = list(lines)
    sql_rule = RULE_BY_ID["SEC-003"]
    cors_rule = RULE_BY_ID["SEC-011"]

    findings, covered_sql_lines = _collect_sink_sql_findings(
        display_path, line_list, sql_rule
    )
    findings.extend(
        _collect_indirect_sql_findings(
            display_path, line_list, covered_sql_lines, sql_rule
        )
    )

    last_wildcard_line: int | None = None
    last_credentials_line: int | None = None

    for line_no, raw_line in enumerate(line_list, start=1):
        if is_comment_only_line(raw_line):
            continue

        snippet = format_snippet(raw_line)
        findings.extend(
            _make_finding(display_path, line_no, rule, snippet)
            for rule in RULES
            if rule.pattern is not None and rule.pattern.search(raw_line)
        )

        cors_hit, last_wildcard_line, last_credentials_line = _evaluate_cors_line(
            raw_line, line_no, last_wildcard_line, last_credentials_line
        )
        if cors_hit:
            findings.append(_make_finding(display_path, line_no, cors_rule, snippet))

    return findings


def scan_file(path: Path, display_path: str) -> list[Finding]:
    """Read a UTF-8 file (ignoring invalid bytes safely) and return findings."""
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return scan_lines(display_path, content.splitlines())


def _resolve_git_repo_root(target: Path) -> Path:
    """Resolve the enclosing git repository root for target."""
    work_dir = target if target.is_dir() else target.parent
    if not work_dir.exists():
        work_dir = Path.cwd()

    top_proc = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=str(work_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if top_proc.returncode != 0:
        raise RuntimeError(
            top_proc.stderr.strip() or "Target is not inside a git repository."
        )
    return Path(top_proc.stdout.strip()).resolve()


def _is_within_target(candidate: Path, resolved_target: Path, repo_root: Path) -> bool:
    """Return True if candidate is inside resolved_target when target is scoped."""
    if resolved_target == repo_root or candidate == resolved_target:
        return True
    try:
        candidate.relative_to(resolved_target)
        return True
    except ValueError:
        return False


def collect_git_diff_files(
    target: Path,
    default_excludes: Sequence[str],
    user_excludes: Sequence[str],
) -> list[tuple[Path, str]]:
    """Collect uncommitted modified files from `git diff --name-only HEAD`."""
    repo_root = _resolve_git_repo_root(target)
    diff_proc = subprocess.run(
        ["git", "-c", "core.quotepath=false", "diff", "--name-only", "HEAD"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if diff_proc.returncode != 0:
        raise RuntimeError(
            diff_proc.stderr.strip() or "Failed to run git diff --name-only HEAD."
        )

    resolved_target = target.resolve()
    active_excludes = list(default_excludes) + list(user_excludes)
    files: list[tuple[Path, str]] = []

    for raw_line in diff_proc.stdout.splitlines():
        rel_str = raw_line.strip()
        if not rel_str:
            continue
        candidate = (repo_root / rel_str).resolve()
        if not candidate.is_file() or not is_scannable_file(candidate):
            continue
        if not _is_within_target(candidate, resolved_target, repo_root):
            continue
        rel_repo = normalize_posix(candidate, repo_root)
        if not path_matches_excludes(rel_repo, active_excludes):
            files.append((candidate, rel_repo))

    files.sort(key=lambda item: item[1])
    return files


def collect_target_files(
    target: Path,
    default_excludes: Sequence[str],
    user_excludes: Sequence[str],
) -> list[tuple[Path, str]]:
    """Collect scannable files under target while honoring exclude rules."""
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    cwd = Path.cwd().resolve()
    resolved_target = target.resolve()

    if resolved_target.is_file():
        display = normalize_posix(resolved_target, cwd)
        if user_excludes and path_matches_excludes(display, user_excludes):
            return []
        if not is_scannable_file(resolved_target):
            return []
        return [(resolved_target, display)]

    target_rel_cwd = normalize_posix(resolved_target, cwd)
    effective_defaults = [
        ex
        for ex in default_excludes
        if not (
            target_rel_cwd == normalize_exclude_pattern(ex)
            or target_rel_cwd.startswith(f"{normalize_exclude_pattern(ex)}/")
        )
    ]
    active_excludes = effective_defaults + list(user_excludes)

    collected: list[tuple[Path, str]] = []
    for path in sorted(resolved_target.rglob("*")):
        if not path.is_file() or not is_scannable_file(path):
            continue
        rel_to_target = normalize_posix(path, resolved_target)
        rel_to_cwd = normalize_posix(path, cwd)
        if path_matches_excludes(rel_to_target, active_excludes):
            continue
        if rel_to_cwd != rel_to_target and path_matches_excludes(
            rel_to_cwd, active_excludes
        ):
            continue
        collected.append((path, rel_to_target))

    collected.sort(key=lambda item: item[1])
    return collected


def build_report(file_entries: Sequence[tuple[Path, str]]) -> AuditReport:
    """Scan collected files and construct the deterministic JSON audit report."""
    findings: list[Finding] = []
    scanned_files: list[str] = []

    for file_path, display_path in file_entries:
        scanned_files.append(display_path)
        findings.extend(scan_file(file_path, display_path))

    findings.sort(
        key=lambda item: (
            SEVERITY_RANK.get(item["severity"], 99),
            item["file"],
            item["line"],
            item["rule_id"],
        )
    )

    summary = dict.fromkeys(SEVERITY_ORDER, 0)
    for finding in findings:
        sev = finding["severity"]
        if sev in summary:
            summary[sev] += 1

    return {
        "scanned_files": scanned_files,
        "summary": summary,
        "finding_count": len(findings),
        "findings": findings,
    }


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for the static preflight scanner."""
    parser = argparse.ArgumentParser(
        description=(
            "Deterministic offline static security preflight scanner "
            "(Python 3 standard library only)."
        )
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="File or directory path to scan (default: current directory).",
    )
    parser.add_argument(
        "--git-diff",
        action="store_true",
        help="Scan only uncommitted modified files from `git diff --name-only HEAD`.",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=None,
        help=(
            "Path or directory pattern to exclude (repeatable). "
            f"Defaults include: {', '.join(DEFAULT_EXCLUDES)}."
        ),
    )
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with status code 1 when one or more findings are detected.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint."""
    args = parse_args(argv)
    target = Path(args.target)
    user_excludes = list(args.exclude) if args.exclude else []

    try:
        if args.git_diff:
            files = collect_git_diff_files(target, DEFAULT_EXCLUDES, user_excludes)
        else:
            files = collect_target_files(target, DEFAULT_EXCLUDES, user_excludes)
    except (FileNotFoundError, RuntimeError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    report = build_report(files)
    print(json.dumps(report, indent=2))

    if args.fail_on_findings and report["finding_count"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
