"""FastAPI application entry point for CodeLens AI."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from app.analyzer.engine import analyze_code
from app.config import settings
from app.database import ReviewRepository
from app.schemas import (
    AnalyticsSummary,
    HealthResponse,
    ReviewListItem,
    ReviewRequest,
    ReviewResponse,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
ALLOWED_UPLOAD_EXTS = {".py", ".sql", ".txt"}


def format_markdown_report(review: ReviewResponse) -> str:
    """Render a pull-request-ready Markdown code review comment."""
    lines = [
        f"## CodeLens AI Review — {review.title}",
        "",
        f"- **Language:** `{review.language}`",
        f"- **Score:** **{review.score}/100 (Grade {review.grade})**",
        (
            f"- **Findings:** {review.severity_counts.critical} Critical · "
            f"{review.severity_counts.high} High · {review.severity_counts.medium} Medium · "
            f"{review.severity_counts.low} Low"
        ),
        f"- **Secrets Redacted:** {review.secrets_redacted}",
        f"- **Reviewer Mode:** {review.reviewer_mode}",
        "",
        "### Summary",
        review.summary,
    ]
    if review.ai_note:
        lines.extend(["", "### AI Reviewer Note (Secret-Redacted Input)", review.ai_note])

    lines.extend(["", "### Findings"])
    if not review.findings:
        lines.append("No issues triggered across the analyzed ruleset.")
    else:
        for f in review.findings:
            cwe_tag = f" ({f.cwe})" if f.cwe else ""
            lines.extend(
                [
                    "",
                    f"#### `[{f.severity.upper()}]` {f.rule_id}{cwe_tag} — {f.title} (Line {f.line})",
                    f"```{review.language}\n{f.snippet}\n```",
                    f"- **Why it matters:** {f.explanation}",
                    f"- **Recommended fix:** {f.suggestion}",
                ]
            )
    return "\n".join(lines) + "\n"


def create_app(db_path: Path | None = None) -> FastAPI:
    repo = ReviewRepository(db_path=db_path)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        repo.init_db()
        yield

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "Automated Python & SQL code review platform featuring AST complexity checks, "
            "OWASP-aligned static security scanning, secret redaction before optional LLM handoff, "
            "and review history analytics."
        ),
        lifespan=lifespan,
    )
    app.state.repo = repo

    @app.get("/api/health", response_model=HealthResponse, tags=["System"])
    def health() -> HealthResponse:
        return HealthResponse(
            status="healthy",
            version=settings.app_version,
            llm_configured=settings.llm_enabled,
            database=repo.ping(),
        )

    @app.post("/api/reviews", response_model=ReviewResponse, status_code=201, tags=["Reviews"])
    def create_review(payload: ReviewRequest) -> ReviewResponse:
        if len(payload.code) > settings.max_code_chars:
            raise HTTPException(
                status_code=413,
                detail=f"Code payload exceeds max allowed size ({settings.max_code_chars} characters).",
            )
        result = analyze_code(
            payload.code,
            language=payload.language,
            filename=payload.filename,
            enable_ai_summary=payload.enable_ai_summary,
        )
        return repo.save_review(payload.title, payload.filename, result)

    @app.post("/api/reviews/upload", response_model=ReviewResponse, status_code=201, tags=["Reviews"])
    async def upload_and_review(
        file: Annotated[UploadFile, File()],
        title: Annotated[str | None, Query(max_length=120)] = None,
    ) -> ReviewResponse:
        filename = file.filename or "upload.py"
        suffix = Path(filename).suffix.lower()
        if suffix not in ALLOWED_UPLOAD_EXTS:
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported file type '{suffix or 'unknown'}'. Upload a .py, .sql, or .txt file.",
            )
        raw_bytes = await file.read()
        if len(raw_bytes) > settings.max_code_chars * 4:
            raise HTTPException(status_code=413, detail="Uploaded file is too large.")
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise HTTPException(status_code=400, detail="File must be UTF-8 encoded text.") from exc
        if not text.strip():
            raise HTTPException(status_code=400, detail="Uploaded file is empty.")
        if len(text) > settings.max_code_chars:
            raise HTTPException(
                status_code=413,
                detail=f"Code payload exceeds max allowed size ({settings.max_code_chars} characters).",
            )
        result = analyze_code(text, language="auto", filename=filename, enable_ai_summary=True)
        return repo.save_review(title or filename, filename, result)

    @app.get("/api/reviews", response_model=list[ReviewListItem], tags=["Reviews"])
    def list_reviews(limit: int = Query(default=30, ge=1, le=100)) -> list[ReviewListItem]:
        return repo.list_reviews(limit=limit)

    @app.get("/api/reviews/{review_id}", response_model=ReviewResponse, tags=["Reviews"])
    def get_review(review_id: int) -> ReviewResponse:
        review = repo.get_review(review_id)
        if not review:
            raise HTTPException(status_code=404, detail="Review not found.")
        return review

    @app.get("/api/reviews/{review_id}/markdown", response_class=PlainTextResponse, tags=["Reviews"])
    def export_review_markdown(review_id: int) -> PlainTextResponse:
        review = repo.get_review(review_id)
        if not review:
            raise HTTPException(status_code=404, detail="Review not found.")
        return PlainTextResponse(content=format_markdown_report(review), media_type="text/markdown")

    @app.delete("/api/reviews/{review_id}", status_code=204, tags=["Reviews"])
    def delete_review(review_id: int) -> None:
        deleted = repo.delete_review(review_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Review not found.")

    @app.get("/api/analytics", response_model=AnalyticsSummary, tags=["Analytics"])
    def analytics() -> AnalyticsSummary:
        return repo.get_analytics()

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

        @app.get("/", include_in_schema=False)
        def serve_index() -> FileResponse:
            return FileResponse(STATIC_DIR / "index.html")

    return app


app = create_app()
