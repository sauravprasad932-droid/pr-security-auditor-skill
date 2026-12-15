#!/usr/bin/env python3
"""Offline static security preflight scanner for PR and repository audits.

Uses Python 3 standard library only and performs zero network calls.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from fnmatch import fnmatch
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Iterable, Sequence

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
SEVERITY_RANK: dict[str, int] = {
    sev: idx for idx, sev in enumerate(SEVERITY_ORDER)
}

COMMENT_PREFIXES: tuple[str, ...] = ("#", "//", "/*", "*")
MAX_SNIPPET_LENGTH = 200
CORS_MULTILINE_WINDOW = 6


@dataclass(frozen=True)
class SecurityRule:
    """Definition of a single deterministic static security rule."""

    rule_id: str
    severity: str
    cwe: str
    title: str
    pattern: re.Pattern[str] | None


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
        pattern=re.compile(
            r"-----BEGIN\s+(?:[A-Z0-9]+\s+)?PRIVATE\s+KEY-----"
        ),
    ),
    SecurityRule(
        rule_id="SEC-003",
        severity="CRITICAL",
        cwe="CWE-89",
        title="SQL injection via string interpolation or concatenation",
        pattern=re.compile(
            r"\.(?:execute|executemany|query|raw)\s*\(\s*(?:"
            r"[fF][rR]?\"[^\"]*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|WITH)\b[^\"]*\{[^}]+\}"
            r"|[fF][rR]?'[^']*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|WITH)\b[^']*\{[^}]+\}"
            r"|`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|WITH)\b[^`]*\$\{[^}]+\}`?"
            r"|\"[^\"]*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|WITH)\b[^\"]*\"\s*(?:\+|%(?!\s*,)|\.format\s*\()"
            r"|'[^']*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|WITH)\b[^']*'\s*(?:\+|%(?!\s*,)|\.format\s*\()"
            r")",
            re.IGNORECASE,
        ),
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
        else:
            if (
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


def scan_lines(display_path: str, lines: Iterable[str]) -> list[dict[str, object]]:
    """Scan file lines against all security rules and return structured findings."""
    findings: list[dict[str, object]] = []
    cors_rule = RULE_BY_ID["SEC-011"]
    last_wildcard_line: int | None = None
    last_credentials_line: int | None = None

    for line_no, raw_line in enumerate(lines, start=1):
        if is_comment_only_line(raw_line):
            continue

        snippet = format_snippet(raw_line)
        for rule in RULES:
            if rule.pattern is None:
                continue
            if rule.pattern.search(raw_line):
                findings.append(
                    {
                        "file": display_path,
                        "line": line_no,
                        "rule_id": rule.rule_id,
                        "severity": rule.severity,
                        "cwe": rule.cwe,
                        "title": rule.title,
                        "snippet": snippet,
                    }
                )

        has_wildcard = bool(CORS_WILDCARD_ORIGIN_RE.search(raw_line))
        has_credentials = bool(CORS_CREDENTIALS_RE.search(raw_line))

        if has_wildcard and has_credentials:
            findings.append(
                {
                    "file": display_path,
                    "line": line_no,
                    "rule_id": cors_rule.rule_id,
                    "severity": cors_rule.severity,
                    "cwe": cors_rule.cwe,
                    "title": cors_rule.title,
                    "snippet": snippet,
                }
            )
            last_wildcard_line = None
            last_credentials_line = None
        elif has_wildcard:
            if (
                last_credentials_line is not None
                and line_no - last_credentials_line <= CORS_MULTILINE_WINDOW
            ):
                findings.append(
                    {
                        "file": display_path,
                        "line": line_no,
                        "rule_id": cors_rule.rule_id,
                        "severity": cors_rule.severity,
                        "cwe": cors_rule.cwe,
                        "title": cors_rule.title,
                        "snippet": snippet,
                    }
                )
                last_wildcard_line = None
                last_credentials_line = None
            else:
                last_wildcard_line = line_no
        elif has_credentials:
            if (
                last_wildcard_line is not None
                and line_no - last_wildcard_line <= CORS_MULTILINE_WINDOW
            ):
                findings.append(
                    {
                        "file": display_path,
                        "line": line_no,
                        "rule_id": cors_rule.rule_id,
                        "severity": cors_rule.severity,
                        "cwe": cors_rule.cwe,
                        "title": cors_rule.title,
                        "snippet": snippet,
                    }
                )
                last_wildcard_line = None
                last_credentials_line = None
            else:
                last_credentials_line = line_no

    return findings


def scan_file(path: Path, display_path: str) -> list[dict[str, object]]:
    """Read a UTF-8 file (ignoring invalid bytes safely) and return findings."""
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return scan_lines(display_path, content.splitlines())


def collect_git_diff_files(
    target: Path,
    default_excludes: Sequence[str],
    user_excludes: Sequence[str],
) -> list[tuple[Path, str]]:
    """Collect uncommitted modified files from `git diff --name-only HEAD`."""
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

    repo_root = Path(top_proc.stdout.strip()).resolve()
    diff_proc = subprocess.run(
        ["git", "diff", "--name-only", "HEAD"],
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
        if resolved_target != repo_root:
            try:
                candidate.relative_to(resolved_target)
            except ValueError:
                if candidate != resolved_target:
                    continue
        rel_repo = normalize_posix(candidate, repo_root)
        if path_matches_excludes(rel_repo, active_excludes):
            continue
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


def build_report(file_entries: Sequence[tuple[Path, str]]) -> dict[str, object]:
    """Scan collected files and construct the deterministic JSON audit report."""
    findings: list[dict[str, object]] = []
    scanned_files: list[str] = []

    for file_path, display_path in file_entries:
        scanned_files.append(display_path)
        findings.extend(scan_file(file_path, display_path))

    findings.sort(
        key=lambda item: (
            SEVERITY_RANK.get(str(item["severity"]), 99),
            str(item["file"]),
            int(item["line"]),
            str(item["rule_id"]),
        )
    )

    summary = {sev: 0 for sev in SEVERITY_ORDER}
    for finding in findings:
        sev = str(finding["severity"])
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

    if args.fail_on_findings and int(report["finding_count"]) > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
