"""Unit tests for CodeLens AI static analyzers, secret redaction, and scoring."""

from __future__ import annotations

import unittest

from app.analyzer.engine import analyze_code, detect_language
from app.analyzer.security_checks import redact_secrets


class TestSecretRedaction(unittest.TestCase):
    def test_masks_credentials_and_tokens(self) -> None:
        raw = (
            'DB_PASSWORD = "SuperSecretProdPassword99"\n'
            'TOKEN = "ghp_1234567890abcdefghijklmnop"\n'
            'AWS_KEY = "AKIA1234567890ABCDEF"\n'
        )
        redacted, count = redact_secrets(raw)
        self.assertGreaterEqual(count, 3)
        self.assertNotIn("SuperSecretProdPassword99", redacted)
        self.assertNotIn("ghp_1234567890abcdefghijklmnop", redacted)
        self.assertNotIn("AKIA1234567890ABCDEF", redacted)
        self.assertIn("REDACTED", redacted)

    def test_ignores_placeholders(self) -> None:
        raw = 'API_KEY = "your_api_key"\nPASSWORD = "${ENV_PASSWORD}"\n'
        redacted, count = redact_secrets(raw)
        self.assertEqual(count, 0)
        self.assertEqual(redacted, raw)


class TestLanguageDetection(unittest.TestCase):
    def test_detects_by_extension(self) -> None:
        self.assertEqual(detect_language("print(1)", "auto", "report.sql"), "sql")
        self.assertEqual(detect_language("SELECT 1;", "auto", "app.py"), "python")

    def test_detects_sql_content(self) -> None:
        sql = "SELECT id, name FROM users WHERE active = 1 GROUP BY id, name;"
        self.assertEqual(detect_language(sql, "auto"), "sql")

    def test_detects_python_content(self) -> None:
        py = "def greet(name: str) -> str:\n    return f'hi {name}'\n"
        self.assertEqual(detect_language(py, "auto"), "python")


class TestPythonAnalyzer(unittest.TestCase):
    def test_flags_security_and_bug_risks(self) -> None:
        code = (
            'import os\n'
            'import unused_mod\n'
            'PASSWORD = "UltraSecretValue123"\n'
            'def login(user, items=[]):\n'
            '    cur.execute(f"SELECT * FROM users WHERE name = \'{user}\'")\n'
            '    try:\n'
            '        return eval(user)\n'
            '    except:\n'
            '        pass\n'
            '    os.system(user)\n'
        )
        res = analyze_code(code, language="python", enable_ai_summary=False)
        rule_ids = {f.rule_id for f in res.findings}

        self.assertIn("SEC-106", rule_ids)  # Hardcoded secret
        self.assertIn("SEC-002", rule_ids)  # SQL injection
        self.assertIn("SEC-001", rule_ids)  # eval()
        self.assertIn("SEC-004", rule_ids)  # os.system()
        self.assertIn("PY-004", rule_ids)   # Mutable default arg
        self.assertIn("PY-005", rule_ids)   # Bare except
        self.assertIn("PY-006", rule_ids)   # Silent except pass
        self.assertIn("PY-007", rule_ids)   # Unused import
        self.assertGreaterEqual(res.secrets_redacted, 1)
        self.assertNotIn("UltraSecretValue123", res.redacted_preview)
        self.assertEqual(res.grade, "F")

    def test_clean_python_scores_grade_a(self) -> None:
        code = (
            '"""Discount utilities."""\n\n'
            'def discount(amount: float, rate: float) -> float:\n'
            '    """Return discounted amount for valid non-negative inputs."""\n'
            '    if amount < 0 or not (0.0 <= rate <= 1.0):\n'
            '        raise ValueError("Invalid input")\n'
            '    return round(amount * (1.0 - rate), 2)\n'
        )
        res = analyze_code(code, language="python", enable_ai_summary=False)
        self.assertEqual(res.findings, [])
        self.assertEqual(res.score, 100)
        self.assertEqual(res.grade, "A")

    def test_handles_syntax_error_gracefully(self) -> None:
        res = analyze_code("def broken(:\n    pass\n", language="python", enable_ai_summary=False)
        self.assertTrue(any(f.rule_id == "PY-000" for f in res.findings))

    def test_detects_high_cyclomatic_complexity_and_nesting(self) -> None:
        code = (
            "def complex_fn(a: int, b: int, c: int, d: int) -> int:\n"
            '    """Branchy example."""\n'
            "    if a > 0:\n"
            "        if b > 0:\n"
            "            if c > 0:\n"
            "                if d > 0:\n"
            "                    return 1\n"
            "    return 0\n"
        )
        res = analyze_code(code, language="python", enable_ai_summary=False)
        rule_ids = {f.rule_id for f in res.findings}
        self.assertIn("PY-003", rule_ids)
        self.assertGreaterEqual(res.metrics.max_nesting_depth, 4)


class TestSQLAnalyzer(unittest.TestCase):
    def test_flags_unsafe_and_slow_sql(self) -> None:
        sql = (
            "SELECT * FROM orders, customers\n"
            "WHERE LOWER(email) LIKE '%@example.com'\n"
            "AND orders.user_id NOT IN (SELECT id FROM banned)\n"
            "ORDER BY RAND();\n\n"
            "DELETE FROM sessions;\n"
            "TRUNCATE TABLE temp_events;\n"
        )
        res = analyze_code(sql, language="sql", enable_ai_summary=False)
        rule_ids = {f.rule_id for f in res.findings}

        self.assertIn("SQL-001", rule_ids)  # DELETE without WHERE
        self.assertIn("SQL-002", rule_ids)  # SELECT *
        self.assertIn("SQL-003", rule_ids)  # Leading wildcard LIKE
        self.assertIn("SQL-004", rule_ids)  # ORDER BY RAND()
        self.assertIn("SQL-005", rule_ids)  # TRUNCATE
        self.assertIn("SQL-007", rule_ids)  # NOT IN subquery
        self.assertIn("SQL-008", rule_ids)  # Function in WHERE
        self.assertIn("SQL-010", rule_ids)  # Comma join
        self.assertEqual(res.metrics.sql_statements, 3)

    def test_sql_findings_report_exact_lines(self) -> None:
        sql = (
            "-- Header comment\n"
            "SELECT * FROM orders, customers\n"
            "WHERE LOWER(email) LIKE '%@example.com'\n"
            "AND orders.user_id NOT IN (SELECT id FROM banned)\n"
            "ORDER BY RAND();\n\n"
            "DELETE FROM sessions;\n\n"
            "SELECT id FROM invoices\n"
            "WHERE user_name = '${user_input}';\n"
        )
        res = analyze_code(sql, language="sql", enable_ai_summary=False)
        lines_by_rule = {f.rule_id: f.line for f in res.findings}
        self.assertEqual(lines_by_rule["SQL-002"], 2)
        self.assertEqual(lines_by_rule["SQL-003"], 3)
        self.assertEqual(lines_by_rule["SQL-007"], 4)
        self.assertEqual(lines_by_rule["SQL-004"], 5)
        self.assertEqual(lines_by_rule["SQL-001"], 7)
        self.assertEqual(lines_by_rule["SQL-009"], 10)

    def test_clean_sql_has_zero_findings(self) -> None:
        sql = (
            "SELECT id, email, created_at\n"
            "FROM users\n"
            "WHERE created_at >= '2026-01-01'\n"
            "ORDER BY created_at DESC\n"
            "LIMIT 50;\n"
        )
        res = analyze_code(sql, language="sql", enable_ai_summary=False)
        self.assertEqual(res.findings, [])
        self.assertEqual(res.score, 100)


if __name__ == "__main__":
    unittest.main()
