"""Orchestrator combining language detection, analyzers, redaction, and scoring."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from app.analyzer.ast_checks import analyze_python_ast
from app.analyzer.reviewer import get_review_provider
from app.analyzer.security_checks import analyze_security, redact_secrets
from app.analyzer.sql_checks import analyze_sql
from app.schemas import CodeMetrics, DetectedLanguage, Finding, SeverityCounts

SEVERITY_PENALTY = {"critical": 22, "high": 12, "medium": 5, "low": 2}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

SQL_KEYWORDS_RE = re.compile(
    r"\b(?:SELECT|FROM|WHERE|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|CREATE\s+TABLE|GROUP\s+BY|JOIN)\b",
    re.IGNORECASE,
)
PYTHON_KEYWORDS_RE = re.compile(
    r"(?m)^\s*(?:def|class|import|from\s+\w+\s+import|async\s+def|if\s+__name__|for\s+\w+\s+in)\b"
)


@dataclass(frozen=True)
class AnalysisResult:
    language: DetectedLanguage
    score: int
    grade: Literal["A", "B", "C", "D", "F"]
    summary: str
    reviewer_mode: str
    secrets_redacted: int
    redacted_preview: str
    severity_counts: SeverityCounts
    metrics: CodeMetrics
    findings: list[Finding]
    ai_note: str | None


def detect_language(code: str, requested: str, filename: str | None = None) -> DetectedLanguage:
    if requested in {"python", "sql"}:
        return requested  # type: ignore[return-value]

    if filename:
        lower = filename.lower()
        if lower.endswith(".sql"):
            return "sql"
        if lower.endswith(".py"):
            return "python"

    sql_hits = len(SQL_KEYWORDS_RE.findall(code))
    py_hits = len(PYTHON_KEYWORDS_RE.findall(code))
    if sql_hits >= 2 and py_hits == 0:
        return "sql"
    return "python"


def compute_base_metrics(lines: list[str], language: DetectedLanguage) -> CodeMetrics:
    total = len(lines)
    blank = sum(1 for line in lines if not line.strip())
    comment_prefix = "--" if language == "sql" else "#"
    comments = sum(1 for line in lines if line.strip().startswith(comment_prefix))
    code_lines = max(0, total - blank - comments)
    return CodeMetrics(
        total_lines=total,
        code_lines=code_lines,
        comment_lines=comments,
        blank_lines=blank,
    )


def compute_score_and_grade(findings: list[Finding]) -> tuple[int, Literal["A", "B", "C", "D", "F"]]:
    # Diminishing-penalty cap per rule_id avoids unfairly zeroing large clean files
    # that repeat the same minor style rule 10 times.
    per_rule_counts: dict[str, int] = {}
    penalty = 0
    for f in findings:
        count = per_rule_counts.get(f.rule_id, 0) + 1
        per_rule_counts[f.rule_id] = count
        if count <= 3 or f.severity == "critical":
            penalty += SEVERITY_PENALTY[f.severity]

    score = max(0, min(100, 100 - penalty))
    if score >= 90:
        grade: Literal["A", "B", "C", "D", "F"] = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def _deduplicate_and_sort(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, int, str]] = set()
    unique: list[Finding] = []
    for f in findings:
        key = (f.rule_id, f.line, f.title)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    unique.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.line, f.rule_id))
    return unique


def analyze_code(
    code: str,
    *,
    language: str = "auto",
    filename: str | None = None,
    enable_ai_summary: bool = True,
) -> AnalysisResult:
    """Execute the full static analysis, secret redaction, scoring, and review pipeline."""
    normalized = code.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    detected_lang = detect_language(normalized, language, filename)

    base_metrics = compute_base_metrics(lines, detected_lang)
    redacted_code, secrets_redacted = redact_secrets(normalized)

    findings: list[Finding] = []
    findings.extend(analyze_security(normalized, lines, detected_lang))

    if detected_lang == "python":
        ast_findings, metrics = analyze_python_ast(normalized, lines, base_metrics)
        findings.extend(ast_findings)
    else:
        sql_findings, metrics = analyze_sql(normalized, lines, base_metrics)
        findings.extend(sql_findings)

    findings = _deduplicate_and_sort(findings)

    counts = SeverityCounts(
        critical=sum(1 for f in findings if f.severity == "critical"),
        high=sum(1 for f in findings if f.severity == "high"),
        medium=sum(1 for f in findings if f.severity == "medium"),
        low=sum(1 for f in findings if f.severity == "low"),
    )
    score, grade = compute_score_and_grade(findings)

    provider = get_review_provider(enable_ai_summary)
    summary, ai_note = provider.summarize(
        language=detected_lang,
        score=score,
        grade=grade,
        severity_counts=counts,
        metrics=metrics,
        findings=findings,
        redacted_code=redacted_code,
        secrets_redacted=secrets_redacted,
    )

    preview = "\n".join(redacted_code.split("\n")[:40])
    return AnalysisResult(
        language=detected_lang,
        score=score,
        grade=grade,
        summary=summary,
        reviewer_mode=provider.mode_name,
        secrets_redacted=secrets_redacted,
        redacted_preview=preview,
        severity_counts=counts,
        metrics=metrics,
        findings=findings,
        ai_note=ai_note,
    )
