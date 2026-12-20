"""Pluggable review summary providers (Strategy Pattern + Responsible AI gate)."""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod

import httpx

from app.config import settings
from app.schemas import CodeMetrics, Finding, SeverityCounts

logger = logging.getLogger(__name__)


class ReviewProvider(ABC):
    """Strategy interface for generating human-readable code review summaries."""

    @property
    @abstractmethod
    def mode_name(self) -> str:
        ...

    @abstractmethod
    def summarize(
        self,
        *,
        language: str,
        score: int,
        grade: str,
        severity_counts: SeverityCounts,
        metrics: CodeMetrics,
        findings: list[Finding],
        redacted_code: str,
        secrets_redacted: int,
    ) -> tuple[str, str | None]:
        """Return (summary_text, optional_ai_note)."""


class DeterministicReviewer(ReviewProvider):
    """Default offline engine: grounded solely in verified static/AST findings."""

    @property
    def mode_name(self) -> str:
        return "Deterministic AST + Security Engine (Offline)"

    def summarize(
        self,
        *,
        language: str,
        score: int,
        grade: str,
        severity_counts: SeverityCounts,
        metrics: CodeMetrics,
        findings: list[Finding],
        redacted_code: str,
        secrets_redacted: int,
    ) -> tuple[str, str | None]:
        total = len(findings)
        if total == 0:
            return (
                (
                    f"Clean {language.upper()} review ({score}/100, Grade {grade}). "
                    "No security, bug-risk, performance, or maintainability issues were triggered "
                    "across the analyzed ruleset. Consider pairing this check with unit tests and peer review."
                ),
                None,
            )

        priority_items = sorted(
            findings,
            key=lambda f: ({"critical": 0, "high": 1, "medium": 2, "low": 3}[f.severity], f.line),
        )[:3]
        top_refs = ", ".join(f"{f.rule_id} (L{f.line}: {f.title})" for f in priority_items)
        parts = [
            (
                f"{language.upper()} review scored {score}/100 (Grade {grade}) with {total} finding(s): "
                f"{severity_counts.critical} critical, {severity_counts.high} high, "
                f"{severity_counts.medium} medium, and {severity_counts.low} low."
            ),
            f"Top priorities: {top_refs}.",
        ]
        if secrets_redacted > 0:
            parts.append(
                f"Responsible AI safeguard masked {secrets_redacted} potential secret(s) before storing previews or external handoff."
            )
        if language == "python" and metrics.max_cyclomatic_complexity >= 10:
            parts.append(
                f"Peak cyclomatic complexity is {metrics.max_cyclomatic_complexity}; refactoring complex branches will improve testability."
            )
        return " ".join(parts), None


class OpenAICompatibleReviewer(ReviewProvider):
    """Optional LLM executive reviewer that strictly receives REDACTED code only."""

    def __init__(self, fallback: ReviewProvider | None = None) -> None:
        self._fallback = fallback or DeterministicReviewer()

    @property
    def mode_name(self) -> str:
        return f"Hybrid Static + LLM ({settings.llm_model}, Secret-Redacted)"

    def summarize(
        self,
        *,
        language: str,
        score: int,
        grade: str,
        severity_counts: SeverityCounts,
        metrics: CodeMetrics,
        findings: list[Finding],
        redacted_code: str,
        secrets_redacted: int,
    ) -> tuple[str, str | None]:
        base_summary, _ = self._fallback.summarize(
            language=language,
            score=score,
            grade=grade,
            severity_counts=severity_counts,
            metrics=metrics,
            findings=findings,
            redacted_code=redacted_code,
            secrets_redacted=secrets_redacted,
        )
        findings_digest = "\n".join(
            f"- [{f.severity.upper()}] {f.rule_id} line {f.line}: {f.title}" for f in findings[:12]
        ) or "- No static findings."

        prompt = (
            "You are a senior software engineer writing a concise, factual pull-request summary.\n"
            "Only reference issues supported by the verified findings or redacted code below. "
            "Do NOT invent vulnerabilities.\n"
            f"Language: {language} | Score: {score}/100 (Grade {grade})\n"
            f"Verified Findings:\n{findings_digest}\n\n"
            f"Redacted Code Excerpt:\n{redacted_code[:4000]}\n\n"
            "Write 3 crisp sentences: overall readiness, highest-impact fix, and one testing suggestion."
        )

        url = f"{settings.llm_base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {settings.llm_api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": settings.llm_model,
            "temperature": 0.2,
            "max_tokens": 220,
            "messages": [
                {"role": "system", "content": "Be concise, accurate, and grounded in verified evidence."},
                {"role": "user", "content": prompt},
            ],
        }

        try:
            with httpx.Client(timeout=settings.llm_timeout_seconds) as client:
                response = client.post(url, headers=headers, json=payload)
                response.raise_for_status()
                data = response.json()
                ai_text = data["choices"][0]["message"]["content"].strip()
                if ai_text:
                    return base_summary, ai_text
        except (httpx.HTTPError, KeyError, IndexError, ValueError) as exc:
            logger.warning("Optional LLM summary failed (%s); using deterministic fallback.", type(exc).__name__)

        return base_summary, None


def get_review_provider(enable_ai_summary: bool) -> ReviewProvider:
    if enable_ai_summary and settings.llm_enabled:
        return OpenAICompatibleReviewer()
    return DeterministicReviewer()
