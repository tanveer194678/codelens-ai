"""Runtime configuration for CodeLens AI."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Settings:
    app_name: str = "CodeLens AI"
    app_version: str = "1.0.0"
    db_path: Path = Path(os.getenv("CODELENS_DB_PATH", str(BASE_DIR / "data" / "codelens.db")))
    max_code_chars: int = int(os.getenv("CODELENS_MAX_CODE_CHARS", "100000"))
    # Optional OpenAI-compatible LLM endpoint (disabled unless key + URL/model provided)
    llm_api_key: str = os.getenv("CODELENS_LLM_API_KEY", "").strip()
    llm_base_url: str = os.getenv("CODELENS_LLM_BASE_URL", "https://api.openai.com/v1").strip().rstrip("/")
    llm_model: str = os.getenv("CODELENS_LLM_MODEL", "gpt-4o-mini").strip()
    llm_timeout_seconds: float = float(os.getenv("CODELENS_LLM_TIMEOUT", "15"))

    @property
    def llm_enabled(self) -> bool:
        return bool(self.llm_api_key)


settings = Settings()
