"""Automated unit tests for scripts/static_preflight.py."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"
SCRIPT_PATH = SCRIPTS_DIR / "static_preflight.py"

try:
    from scripts import static_preflight
except ModuleNotFoundError:
    sys.path.insert(0, str(REPO_ROOT))
    from scripts import static_preflight


EXPECTED_RULE_IDS = {f"SEC-{idx:03d}" for idx in range(1, 16)}


class StaticPreflightTests(unittest.TestCase):
    """Verify all 15 static rules, clean baseline, CLI flags, and path handling."""

    def test_all_rules_triggered_across_vulnerable_fixtures(self) -> None:
        files = static_preflight.collect_target_files(
            FIXTURES_DIR, static_preflight.DEFAULT_EXCLUDES, []
        )
        report = static_preflight.build_report(files)
        findings = report["findings"]
        triggered = {item["rule_id"] for item in findings}

        self.assertEqual(triggered, EXPECTED_RULE_IDS)
        self.assertEqual(report["finding_count"], len(findings))
        self.assertEqual(sum(report["summary"].values()), report["finding_count"])

        required_keys = {
            "file",
            "line",
            "rule_id",
            "severity",
            "cwe",
            "title",
            "snippet",
        }
        for item in findings:
            self.assertEqual(set(item.keys()), required_keys)
            self.assertNotIn("\\", item["file"])
            self.assertGreater(item["line"], 0)
            self.assertTrue(item["snippet"])

    def test_python_and_typescript_fixtures_individual_coverage(self) -> None:
        py_file = FIXTURES_DIR / "vulnerable_sample.py"
        ts_file = FIXTURES_DIR / "vulnerable_sample.ts"

        py_rules = {
            f["rule_id"]
            for f in static_preflight.scan_file(py_file, "vulnerable_sample.py")
        }
        ts_rules = {
            f["rule_id"]
            for f in static_preflight.scan_file(ts_file, "vulnerable_sample.ts")
        }

        expected_py = EXPECTED_RULE_IDS - {"SEC-010"}
        expected_ts = {
            "SEC-001",
            "SEC-003",
            "SEC-004",
            "SEC-006",
            "SEC-007",
            "SEC-008",
            "SEC-009",
            "SEC-010",
            "SEC-011",
            "SEC-013",
            "SEC-014",
            "SEC-015",
        }
        self.assertEqual(py_rules, expected_py)
        self.assertTrue(expected_ts.issubset(ts_rules))

    def test_clean_sample_produces_zero_findings(self) -> None:
        clean_file = FIXTURES_DIR / "clean_sample.py"
        report = static_preflight.build_report(
            [(clean_file, "tests/fixtures/clean_sample.py")]
        )
        self.assertEqual(report["finding_count"], 0)
        self.assertEqual(report["findings"], [])
        self.assertEqual(
            report["summary"],
            {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
        )

    def test_comment_only_lines_are_skipped(self) -> None:
        # Construct sample comment lines dynamically so this test file stays clean.
        comment_lines = [
            "# " + "she" + "ll=True",
            "// " + "ev" + "al(payload)",
            "/* " + "os." + "system(cmd) */",
            " * " + "ver" + "ify=False",
            "   ",
        ]
        findings = static_preflight.scan_lines("comment_check.py", comment_lines)
        self.assertEqual(findings, [])

    def test_cli_fail_on_findings_and_json_output(self) -> None:
        vuln_proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT_PATH),
                str(FIXTURES_DIR / "vulnerable_sample.py"),
                "--fail-on-findings",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(vuln_proc.returncode, 1)
        vuln_payload = json.loads(vuln_proc.stdout)
        self.assertGreater(vuln_payload["finding_count"], 0)

        clean_proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT_PATH),
                str(FIXTURES_DIR / "clean_sample.py"),
                "--fail-on-findings",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(clean_proc.returncode, 0)
        clean_payload = json.loads(clean_proc.stdout)
        self.assertEqual(clean_payload["finding_count"], 0)

    def test_exclude_flag_filters_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            shutil.copy2(
                FIXTURES_DIR / "vulnerable_sample.py",
                tmp_path / "skip_me.py",
            )
            shutil.copy2(
                FIXTURES_DIR / "clean_sample.py",
                tmp_path / "keep_me.py",
            )

            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    str(tmp_path),
                    "--exclude",
                    "skip_me.py",
                    "--fail-on-findings",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            self.assertEqual(proc.returncode, 0)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["scanned_files"], ["keep_me.py"])
            self.assertEqual(payload["finding_count"], 0)

    def test_git_diff_scans_only_modified_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            repo_dir = Path(tmp_dir)
            subprocess.run(
                ["git", "init"],
                cwd=str(repo_dir),
                capture_output=True,
                check=True,
            )
            subprocess.run(
                ["git", "config", "user.name", "Test User"],
                cwd=str(repo_dir),
                capture_output=True,
                check=True,
            )
            subprocess.run(
                ["git", "config", "user.email", "test@example.com"],
                cwd=str(repo_dir),
                capture_output=True,
                check=True,
            )

            shutil.copy2(FIXTURES_DIR / "clean_sample.py", repo_dir / "clean.py")
            shutil.copy2(FIXTURES_DIR / "clean_sample.py", repo_dir / "edited.py")

            subprocess.run(
                ["git", "add", "."],
                cwd=str(repo_dir),
                capture_output=True,
                check=True,
            )
            subprocess.run(
                ["git", "commit", "-m", "initial"],
                cwd=str(repo_dir),
                capture_output=True,
                check=True,
            )

            # Modify only edited.py so --git-diff inspects it exclusively.
            shutil.copy2(FIXTURES_DIR / "vulnerable_sample.py", repo_dir / "edited.py")

            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), str(repo_dir), "--git-diff"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            self.assertEqual(proc.returncode, 0)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["scanned_files"], ["edited.py"])
            self.assertGreater(payload["finding_count"], 0)

    def test_repository_self_scan_has_zero_findings(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), str(REPO_ROOT), "--fail-on-findings"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["finding_count"], 0)
        self.assertIn("scripts/static_preflight.py", payload["scanned_files"])

    def test_multiline_and_indirect_sqli_detection(self) -> None:
        # Build vulnerable snippets dynamically so this test file remains clean.
        sel = "SEL" + "ECT"
        dml_del = "DEL" + "ETE"
        py_lines = [
            "cursor.execute(",
            f'    f"{sel} * FROM reports WHERE tenant = {{tenant_id}}"',
            ")",
            f'sql = f"{dml_del} FROM temp_exports WHERE id = {{item_id}}"',
            "cursor.execute(sql)",
            f'query = "{sel} * FROM users WHERE id = " + user_id',
        ]
        py_findings = [
            f
            for f in static_preflight.scan_lines("multiline_sql.py", py_lines)
            if f["rule_id"] == "SEC-003"
        ]
        self.assertEqual([f["line"] for f in py_findings], [1, 4, 6])
        self.assertTrue(all(f["cwe"] == "CWE-89" for f in py_findings))

        ts_lines = [
            "await db.query(",
            f"  `{sel} id, total FROM invoices",
            "   WHERE id = ${req.params.id}`",
            ");",
            f"const q = `{sel} * FROM orders WHERE owner = ${{ownerId}}`;",
        ]
        ts_findings = [
            f
            for f in static_preflight.scan_lines("multiline_sql.ts", ts_lines)
            if f["rule_id"] == "SEC-003"
        ]
        self.assertEqual([f["line"] for f in ts_findings], [1, 5])

    def test_sec003_false_positive_guards(self) -> None:
        safe_lines = [
            "cursor.execute(",
            '    "SELECT * FROM users WHERE id = %s",',
            "    (user_id,),",
            ")",
            'stmt = text("SELECT * FROM invoices WHERE id = :id")',
            'session.execute(stmt, {"id": invoice_id})',
            'msg = f"Please select a report from {available_reports}"',
            'note = f"User updated profile settings for {user_id}"',
            'log_msg = f"Deleted temporary file from {bucket_name}"',
            "ts_msg = `Please select an item from ${options}`",
            'price_q = ("SELECT price + tax FROM orders WHERE id = %s", (order_id,))',
        ]
        findings = static_preflight.scan_lines("safe_sql_and_prose.py", safe_lines)
        self.assertEqual(findings, [])

    def test_utf8_bom_is_stripped_from_snippets(self) -> None:
        sel = "SEL" + "ECT"
        with tempfile.TemporaryDirectory() as tmp_dir:
            bom_file = Path(tmp_dir) / "bom_sample.py"
            bom_file.write_text(
                "cursor.execute(\n"
                f"    f\"{sel} * FROM invoices WHERE id = '{{invoice_id}}'\"\n"
                ")\n",
                encoding="utf-8-sig",
            )
            findings = static_preflight.scan_file(bom_file, "bom_sample.py")
        sec003 = [f for f in findings if f["rule_id"] == "SEC-003"]
        self.assertEqual(len(sec003), 1)
        self.assertEqual(sec003[0]["cwe"], "CWE-89")
        self.assertNotIn("\ufeff", sec003[0]["snippet"])
        self.assertEqual(sec003[0]["snippet"], "cursor.execute(")


if __name__ == "__main__":
    unittest.main()
