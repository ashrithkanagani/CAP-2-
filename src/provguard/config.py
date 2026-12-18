"""Configuration management for ProvGuard using Pydantic v2 Settings."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from provguard.core.types import DocumentType

DEFAULT_ALLOWED_FILE_TYPES: tuple[DocumentType, ...] = (
    DocumentType.PDF,
    DocumentType.HTML,
    DocumentType.XLSX,
    DocumentType.EML,
    DocumentType.PNG,
    DocumentType.JPEG,
    DocumentType.WEBP,
    DocumentType.TIFF,
    DocumentType.GIF,
    DocumentType.WAV,
    DocumentType.MP3,
    DocumentType.M4A,
    DocumentType.OGG,
    DocumentType.DOCX,
    DocumentType.TEXT,
)


class ProvGuardSettings(BaseSettings):
    """Application configuration loaded from environment variables or constructor args."""

    model_config = SettingsConfigDict(
        env_prefix="PROVGUARD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
    )

    app_name: str = "ProvGuard"
    environment: Literal["dev", "test", "prod"] = "dev"
    database_url: str = "sqlite:///./data/provguard.db"
    storage_dir: Path = Path("./data/uploads")
    webroot_dir: Path = Path("./public")

    max_upload_bytes: int = Field(default=10 * 1024 * 1024, gt=0)
    max_pdf_pages: int = Field(default=100, gt=0)
    parse_timeout_seconds: float = Field(default=25.0, gt=0.0)
    allowed_file_types: tuple[DocumentType, ...] = DEFAULT_ALLOWED_FILE_TYPES

    llm_provider: Literal["scripted", "anthropic", "openai", "ollama"] = "scripted"
    llm_model: str = "scripted-ci"
    anthropic_api_key: SecretStr | None = None
    openai_api_key: SecretStr | None = None
    openai_base_url: str | None = None
    ollama_base_url: str = "http://localhost:11434"

    enable_grounding: bool = False
    enable_influence_accounting: bool = False
    nfkc_warn_on_change: bool = True

    enable_perceivability: bool = False
    strict_perceivability: bool = False
    ocr_similarity_threshold: float = Field(default=0.72, gt=0.0, le=1.0)
    render_dpi: int = Field(default=200, ge=72, le=600)
    render_padding_pt: float = Field(default=6.0, ge=0.0)
    min_perceivable_font_pt: float = Field(default=4.0, gt=0.0)
    tesseract_cmd: str | None = None

    enable_dynamic_html: bool = False
    strict_dynamic_html: bool = False
    dynamic_html_timeout_seconds: float = Field(default=10.0, gt=0.0)
    dynamic_html_max_dom_nodes: int = Field(default=2000, gt=0)

    @model_validator(mode="after")
    def validate_storage_outside_webroot(self) -> ProvGuardSettings:
        """Ensure uploaded files are never stored inside or overlapping the webroot."""
        storage_resolved = self.storage_dir.resolve()
        webroot_resolved = self.webroot_dir.resolve()
        if (
            storage_resolved == webroot_resolved
            or storage_resolved.is_relative_to(webroot_resolved)
            or webroot_resolved.is_relative_to(storage_resolved)
        ):
            raise ValueError(
                f"storage_dir ({storage_resolved}) must be strictly outside "
                f"webroot_dir ({webroot_resolved})"
            )
        return self


def load_settings(env_file: Path | None = None) -> ProvGuardSettings:
    """Create a validated settings instance without module-level global state."""
    if env_file is not None:
        return ProvGuardSettings(_env_file=env_file)
    return ProvGuardSettings()
