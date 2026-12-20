"""API integration tests using FastAPI TestClient and an isolated temp SQLite DB."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import create_app


class TestCodeLensAPI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        db_path = Path(self._tmpdir.name) / "test_codelens.db"
        self.app = create_app(db_path=db_path)
        self.client_cm = TestClient(self.app)
        self.client = self.client_cm.__enter__()

    def tearDown(self) -> None:
        self.client_cm.__exit__(None, None, None)
        self._tmpdir.cleanup()

    def test_health_and_ui_served(self) -> None:
        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        body = health.json()
        self.assertEqual(body["status"], "healthy")
        self.assertEqual(body["database"], "ok")

        index = self.client.get("/")
        self.assertEqual(index.status_code, 200)
        self.assertIn("CodeLens", index.text)

    def test_full_review_crud_and_markdown_export(self) -> None:
        payload = {
            "title": "Sample API Review",
            "language": "python",
            "code": (
                'SECRET = "TopSecretToken98765"\n'
                'def run(x):\n'
                '    return eval(x)\n'
            ),
        }
        create_res = self.client.post("/api/reviews", json=payload)
        self.assertEqual(create_res.status_code, 201)
        created = create_res.json()
        review_id = created["id"]

        self.assertGreaterEqual(created["secrets_redacted"], 1)
        self.assertNotIn("TopSecretToken98765", created["redacted_preview"])
        self.assertTrue(any(f["rule_id"] == "SEC-001" for f in created["findings"]))

        # List & fetch
        list_res = self.client.get("/api/reviews")
        self.assertEqual(list_res.status_code, 200)
        self.assertEqual(len(list_res.json()), 1)

        get_res = self.client.get(f"/api/reviews/{review_id}")
        self.assertEqual(get_res.status_code, 200)
        self.assertEqual(get_res.json()["title"], "Sample API Review")

        # Markdown export
        md_res = self.client.get(f"/api/reviews/{review_id}/markdown")
        self.assertEqual(md_res.status_code, 200)
        self.assertIn("## CodeLens AI Review", md_res.text)
        self.assertIn("SEC-001", md_res.text)

        # Analytics
        analytics = self.client.get("/api/analytics").json()
        self.assertEqual(analytics["total_reviews"], 1)
        self.assertGreaterEqual(analytics["total_secrets_redacted"], 1)
        self.assertEqual(analytics["by_language"]["python"], 1)

        # Delete & 404 check
        del_res = self.client.delete(f"/api/reviews/{review_id}")
        self.assertEqual(del_res.status_code, 204)
        self.assertEqual(self.client.get(f"/api/reviews/{review_id}").status_code, 404)

    def test_upload_sql_file(self) -> None:
        sql_bytes = b"SELECT * FROM orders;\nDELETE FROM orders;\n"
        res = self.client.post(
            "/api/reviews/upload",
            files={"file": ("cleanup.sql", sql_bytes, "text/plain")},
        )
        self.assertEqual(res.status_code, 201)
        data = res.json()
        self.assertEqual(data["language"], "sql")
        self.assertTrue(any(f["rule_id"] == "SQL-001" for f in data["findings"]))

    def test_rejects_unsupported_extension_and_blank_code(self) -> None:
        bad_file = self.client.post(
            "/api/reviews/upload",
            files={"file": ("malware.exe", b"MZ", "application/octet-stream")},
        )
        self.assertEqual(bad_file.status_code, 400)

        blank_req = self.client.post("/api/reviews", json={"title": "Empty", "code": "   \n  "})
        self.assertEqual(blank_req.status_code, 422)


if __name__ == "__main__":
    unittest.main()
