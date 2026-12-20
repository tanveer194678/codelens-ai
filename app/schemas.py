"""Pydantic v2 request and response schemas for CodeLens AI."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator

Language = Literal["python", "sql", "auto"]
DetectedLanguage = Literal["python", "sql"]
Severity = Literal["critical", "high", "medium", "low"]
Category = Literal["security", "bug", "performance", "maintainability", "style"]


class Finding(BaseModel):
    rule_id: str = Field(..., description="Stable identifier, e.g., SEC-001 or SQL-002")
    title: str
    severity: Severity
    category: Category
    line: int = Field(..., ge=1)
    snippet: str
    explanation: str
    suggestion: str
    cwe: str | None = Field(default=None, description="Optional CWE reference for security findings")


class CodeMetrics(BaseModel):
    total_lines: int
    code_lines: int
    comment_lines: int
    blank_lines: int
    functions: int = 0
    classes: int = 0
    max_cyclomatic_complexity: int = 0
    avg_cyclomatic_complexity: float = 0.0
    max_nesting_depth: int = 0
    sql_statements: int = 0


class SeverityCounts(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0


class ReviewRequest(BaseModel):
    title: str = Field(default="Untitled Snippet", max_length=120)
    filename: str | None = Field(default=None, max_length=120)
    language: Language = Field(default="auto")
    code: str = Field(..., min_length=1)
    enable_ai_summary: bool = Field(
        default=True,
        description="Run optional LLM summary after secret redaction when configured.",
    )

    @field_validator("title")
    @classmethod
    def clean_title(cls, value: str) -> str:
        cleaned = value.strip()
        return cleaned or "Untitled Snippet"

    @field_validator("code")
    @classmethod
    def ensure_non_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Code payload cannot be empty or whitespace only.")
        return value


class ReviewResponse(BaseModel):
    id: int
    created_at: str
    title: str
    filename: str | None
    language: DetectedLanguage
    score: int = Field(..., ge=0, le=100)
    grade: Literal["A", "B", "C", "D", "F"]
    summary: str
    reviewer_mode: str
    secrets_redacted: int = Field(
        ...,
        description="Number of sensitive credential patterns masked before summary/AI handoff.",
    )
    redacted_preview: str
    severity_counts: SeverityCounts
    metrics: CodeMetrics
    findings: list[Finding]
    ai_note: str | None = None


class ReviewListItem(BaseModel):
    id: int
    created_at: str
    title: str
    filename: str | None
    language: DetectedLanguage
    score: int
    grade: str
    finding_count: int
    critical_count: int
    high_count: int
    secrets_redacted: int


class AnalyticsSummary(BaseModel):
    total_reviews: int
    avg_score: float
    total_findings: int
    total_secrets_redacted: int
    by_language: dict[str, int]
    by_category: dict[str, int]
    by_severity: dict[str, int]


class HealthResponse(BaseModel):
    status: str
    version: str
    llm_configured: bool
    database: str
