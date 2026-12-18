"""Subprocess sandbox orchestrator for format inspection."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from pydantic import ValidationError

from provguard.core.exceptions import InspectionLimitError, InspectionSandboxError
from provguard.core.types import DocumentType
from provguard.ingest.encryption import KeyProvider, redact_secrets
from provguard.inspectors.models import InspectionReport
from provguard.inspectors.worker import WorkerRequest

_ENV_PASSTHROUGH = (
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "TEMP",
    "TMP",
    "PYTHONPATH",
    "VIRTUAL_ENV",
)


def _build_minimal_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for key in _ENV_PASSTHROUGH:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    # Ensure src/ is discoverable if package isn't installed globally in child interpreter
    src_root = str(Path(__file__).resolve().parents[2])
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_root}{os.pathsep}{existing_pp}" if existing_pp else src_root
    return env


class SandboxedInspectorRunner:
    """Executes format inspectors in an isolated subprocess with resource & timeout limits."""

    def __init__(
        self,
        *,
        timeout_seconds: float = 15.0,
        max_pdf_pages: int = 100,
        max_memory_mb: int = 512,
        cpu_limit_seconds: int = 10,
        key_provider: KeyProvider | None = None,
    ) -> None:
        self._timeout_seconds = timeout_seconds
        self._max_pdf_pages = max_pdf_pages
        self._max_memory_mb = max_memory_mb
        self._cpu_limit_seconds = cpu_limit_seconds
        self._key_provider = key_provider

    def inspect_file(
        self,
        file_path: Path,
        *,
        document_id: str,
        file_type: DocumentType,
        decrypt_passphrase: str | None = None,
        enable_dynamic_html: bool = False,
    ) -> InspectionReport:
        """Spawn an isolated worker subprocess and validate its JSON InspectionReport."""
        effective_pw = decrypt_passphrase
        if effective_pw is None and self._key_provider is not None:
            pw_obj = self._key_provider.get_passphrase(document_id)
            if pw_obj is not None:
                effective_pw = pw_obj.reveal()

        scrub_secrets = [effective_pw] if effective_pw else []
        req = WorkerRequest(
            file_path=file_path.resolve(),
            document_id=document_id,
            file_type=file_type,
            max_pages=self._max_pdf_pages,
            max_memory_mb=self._max_memory_mb,
            cpu_limit_seconds=self._cpu_limit_seconds,
            decrypt_passphrase=effective_pw,
            enable_dynamic_html=enable_dynamic_html,
        )

        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.run(
                [sys.executable, "-m", "provguard.inspectors.worker"],
                input=req.model_dump_json(),
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=self._timeout_seconds,
                env=_build_minimal_env(),
                creationflags=creation_flags,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise InspectionSandboxError(
                f"Sandboxed inspector timed out after {self._timeout_seconds}s"
            ) from exc

        if proc.returncode != 0:
            stderr_msg = redact_secrets(
                proc.stderr.strip() or f"exit code {proc.returncode}", scrub_secrets
            )
            if "InspectionLimitError" in stderr_msg:
                raise InspectionLimitError(stderr_msg)
            raise InspectionSandboxError(f"Sandboxed inspector failed: {stderr_msg}")

        try:
            return InspectionReport.model_validate_json(redact_secrets(proc.stdout, scrub_secrets))
        except ValidationError as exc:
            raise InspectionSandboxError(
                f"Sandboxed inspector returned invalid JSON report: {exc}"
            ) from exc
