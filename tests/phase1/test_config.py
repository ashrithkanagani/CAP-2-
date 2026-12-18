"""Tests for configuration validation and webroot isolation."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from provguard.config import ProvGuardSettings, load_settings


def test_valid_settings_storage_outside_webroot(tmp_path: Path) -> None:
    storage = tmp_path / "storage"
    webroot = tmp_path / "public"
    settings = ProvGuardSettings(storage_dir=storage, webroot_dir=webroot)
    assert settings.storage_dir == storage
    assert settings.webroot_dir == webroot
    assert settings.llm_provider == "scripted"


def test_rejects_storage_equal_to_webroot(tmp_path: Path) -> None:
    shared = tmp_path / "public"
    with pytest.raises(ValidationError, match="strictly outside"):
        ProvGuardSettings(storage_dir=shared, webroot_dir=shared)


def test_rejects_storage_inside_webroot(tmp_path: Path) -> None:
    webroot = tmp_path / "public"
    storage = webroot / "uploads"
    with pytest.raises(ValidationError, match="strictly outside"):
        ProvGuardSettings(storage_dir=storage, webroot_dir=webroot)


def test_rejects_webroot_inside_storage(tmp_path: Path) -> None:
    storage = tmp_path / "storage"
    webroot = storage / "public"
    with pytest.raises(ValidationError, match="strictly outside"):
        ProvGuardSettings(storage_dir=storage, webroot_dir=webroot)


def test_rejects_non_positive_limits(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        ProvGuardSettings(
            storage_dir=tmp_path / "s",
            webroot_dir=tmp_path / "w",
            max_upload_bytes=0,
        )
    with pytest.raises(ValidationError):
        ProvGuardSettings(
            storage_dir=tmp_path / "s",
            webroot_dir=tmp_path / "w",
            max_pdf_pages=0,
        )
    with pytest.raises(ValidationError):
        ProvGuardSettings(
            storage_dir=tmp_path / "s",
            webroot_dir=tmp_path / "w",
            parse_timeout_seconds=-1.0,
        )


def test_load_settings_with_env_file(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    storage = (tmp_path / "s").as_posix()
    webroot = (tmp_path / "w").as_posix()
    env_file.write_text(
        f"PROVGUARD_APP_NAME=ProvGuardCI\n"
        f"PROVGUARD_STORAGE_DIR={storage}\n"
        f"PROVGUARD_WEBROOT_DIR={webroot}\n",
        encoding="utf-8",
    )
    settings = load_settings(env_file=env_file)
    assert settings.app_name == "ProvGuardCI"
