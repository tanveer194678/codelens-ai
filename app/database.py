"""SQLite repository layer (parameterized SQL; stores only redacted previews)."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from app.analyzer.engine import AnalysisResult
from app.config import settings
from app.schemas import (
    AnalyticsSummary,
    CodeMetrics,
    Finding,
    ReviewListItem,
    ReviewResponse,
    SeverityCounts,
)


class ReviewRepository:
    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = Path(db_path or settings.db_path)

    def init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS reviews (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    title TEXT NOT NULL,
                    filename TEXT,
                    language TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    grade TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    reviewer_mode TEXT NOT NULL,
                    secrets_redacted INTEGER NOT NULL DEFAULT 0,
                    redacted_preview TEXT NOT NULL,
                    severity_counts_json TEXT NOT NULL,
                    metrics_json TEXT NOT NULL,
                    findings_json TEXT NOT NULL,
                    ai_note TEXT
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_reviews_created_at ON reviews (created_at DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_reviews_language ON reviews (language)")
            conn.commit()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    def save_review(self, title: str, filename: str | None, result: AnalysisResult) -> ReviewResponse:
        created_at = datetime.now(UTC).isoformat(timespec="seconds")
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO reviews (
                    created_at, title, filename, language, score, grade,
                    summary, reviewer_mode, secrets_redacted, redacted_preview,
                    severity_counts_json, metrics_json, findings_json, ai_note
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    created_at,
                    title,
                    filename,
                    result.language,
                    result.score,
                    result.grade,
                    result.summary,
                    result.reviewer_mode,
                    result.secrets_redacted,
                    result.redacted_preview,
                    result.severity_counts.model_dump_json(),
                    result.metrics.model_dump_json(),
                    json.dumps([f.model_dump() for f in result.findings]),
                    result.ai_note,
                ),
            )
            conn.commit()
            review_id = int(cur.lastrowid)

        return ReviewResponse(
            id=review_id,
            created_at=created_at,
            title=title,
            filename=filename,
            language=result.language,
            score=result.score,
            grade=result.grade,
            summary=result.summary,
            reviewer_mode=result.reviewer_mode,
            secrets_redacted=result.secrets_redacted,
            redacted_preview=result.redacted_preview,
            severity_counts=result.severity_counts,
            metrics=result.metrics,
            findings=result.findings,
            ai_note=result.ai_note,
        )

    def _row_to_response(self, row: sqlite3.Row) -> ReviewResponse:
        return ReviewResponse(
            id=row["id"],
            created_at=row["created_at"],
            title=row["title"],
            filename=row["filename"],
            language=row["language"],
            score=row["score"],
            grade=row["grade"],
            summary=row["summary"],
            reviewer_mode=row["reviewer_mode"],
            secrets_redacted=row["secrets_redacted"],
            redacted_preview=row["redacted_preview"],
            severity_counts=SeverityCounts(**json.loads(row["severity_counts_json"])),
            metrics=CodeMetrics(**json.loads(row["metrics_json"])),
            findings=[Finding(**item) for item in json.loads(row["findings_json"])],
            ai_note=row["ai_note"],
        )

    def list_reviews(self, limit: int = 30) -> list[ReviewListItem]:
        safe_limit = max(1, min(limit, 100))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, created_at, title, filename, language, score, grade,
                       secrets_redacted, severity_counts_json
                FROM reviews
                ORDER BY id DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()

        items: list[ReviewListItem] = []
        for row in rows:
            counts = json.loads(row["severity_counts_json"])
            total = sum(counts.values())
            items.append(
                ReviewListItem(
                    id=row["id"],
                    created_at=row["created_at"],
                    title=row["title"],
                    filename=row["filename"],
                    language=row["language"],
                    score=row["score"],
                    grade=row["grade"],
                    finding_count=total,
                    critical_count=counts.get("critical", 0),
                    high_count=counts.get("high", 0),
                    secrets_redacted=row["secrets_redacted"],
                )
            )
        return items

    def get_review(self, review_id: int) -> ReviewResponse | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM reviews WHERE id = ?", (review_id,)).fetchone()
        return self._row_to_response(row) if row else None

    def delete_review(self, review_id: int) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM reviews WHERE id = ?", (review_id,))
            conn.commit()
            return cur.rowcount > 0

    def get_analytics(self) -> AnalyticsSummary:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT language, score, secrets_redacted, severity_counts_json, findings_json FROM reviews"
            ).fetchall()

        if not rows:
            return AnalyticsSummary(
                total_reviews=0,
                avg_score=0.0,
                total_findings=0,
                total_secrets_redacted=0,
                by_language={},
                by_category={},
                by_severity={"critical": 0, "high": 0, "medium": 0, "low": 0},
            )

        by_lang: dict[str, int] = {}
        by_cat: dict[str, int] = {}
        by_sev: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        total_findings = 0
        total_secrets = 0
        score_sum = 0

        for row in rows:
            lang = row["language"]
            by_lang[lang] = by_lang.get(lang, 0) + 1
            score_sum += row["score"]
            total_secrets += row["secrets_redacted"]

            sev_counts = json.loads(row["severity_counts_json"])
            for sev, cnt in sev_counts.items():
                by_sev[sev] = by_sev.get(sev, 0) + cnt
                total_findings += cnt

            for f in json.loads(row["findings_json"]):
                cat = f.get("category", "other")
                by_cat[cat] = by_cat.get(cat, 0) + 1

        return AnalyticsSummary(
            total_reviews=len(rows),
            avg_score=round(score_sum / len(rows), 1),
            total_findings=total_findings,
            total_secrets_redacted=total_secrets,
            by_language=by_lang,
            by_category=by_cat,
            by_severity=by_sev,
        )

    def ping(self) -> str:
        try:
            with self._connect() as conn:
                conn.execute("SELECT 1").fetchone()
            return "ok"
        except sqlite3.Error:
            return "error"
