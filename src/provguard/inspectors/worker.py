"""Sandboxed subprocess worker for untrusted document inspection.

Reads a JSON job request on stdin, applies OS-level memory/CPU resource limits,
runs the format inspector without executing macros or scripts, and emits ONLY
a serialized InspectionReport JSON object on stdout.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from provguard.core.types import DocumentType
from provguard.ingest.encryption import FakeKeyProvider, redact_secrets
from provguard.inspectors.registry import InspectorRegistry


class WorkerRequest(BaseModel):
    """Input payload passed to the sandboxed worker over stdin."""

    model_config = ConfigDict(frozen=True)

    file_path: Path
    document_id: str
    file_type: DocumentType
    max_pages: int = Field(default=100, gt=0)
    max_memory_mb: int = Field(default=512, gt=0)
    cpu_limit_seconds: int = Field(default=10, gt=0)
    decrypt_passphrase: str | None = None
    enable_dynamic_html: bool = False


def _apply_posix_rlimits(max_memory_mb: int, cpu_limit_seconds: int) -> None:
    import importlib

    resource_mod = importlib.import_module("resource")
    setrlimit = getattr(resource_mod, "setrlimit")  # noqa: B009
    rlimit_cpu = getattr(resource_mod, "RLIMIT_CPU")  # noqa: B009
    rlimit_as = getattr(resource_mod, "RLIMIT_AS")  # noqa: B009
    rlimit_nofile = getattr(resource_mod, "RLIMIT_NOFILE")  # noqa: B009

    mem_bytes = max_memory_mb * 1024 * 1024
    setrlimit(rlimit_cpu, (cpu_limit_seconds, cpu_limit_seconds))
    try:
        setrlimit(rlimit_as, (mem_bytes, mem_bytes))
    except (ValueError, OSError):
        pass
    try:
        setrlimit(rlimit_nofile, (64, 64))
    except (ValueError, OSError):
        pass


def _apply_windows_job_limits(max_memory_mb: int) -> int | None:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class _IoCounters(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JobObjectBasicLimitInformation(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _JobObjectExtendedLimitInformation(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JobObjectBasicLimitInformation),
            ("IoInfo", _IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    job_handle = kernel32.CreateJobObjectW(None, None)
    if not job_handle:
        return None

    limit_process_memory = 0x00000100
    limit_active_process = 0x00000008
    limit_kill_on_close = 0x00002000
    info = _JobObjectExtendedLimitInformation()
    info.BasicLimitInformation.LimitFlags = (
        limit_process_memory | limit_active_process | limit_kill_on_close
    )
    info.BasicLimitInformation.ActiveProcessLimit = 1
    info.ProcessMemoryLimit = max_memory_mb * 1024 * 1024

    extended_info_class = 9
    ok_set = kernel32.SetInformationJobObject(
        job_handle,
        extended_info_class,
        ctypes.byref(info),
        ctypes.sizeof(info),
    )
    if not ok_set:
        kernel32.CloseHandle(job_handle)
        return None

    current_proc = kernel32.GetCurrentProcess()
    ok_assign = kernel32.AssignProcessToJobObject(job_handle, current_proc)
    if not ok_assign:
        kernel32.CloseHandle(job_handle)
        return None
    return int(job_handle)


def apply_resource_limits(max_memory_mb: int, cpu_limit_seconds: int) -> Any:
    """Apply platform-appropriate OS resource limits inside the worker process."""
    if sys.platform != "win32":
        _apply_posix_rlimits(max_memory_mb, cpu_limit_seconds)
        return None
    return _apply_windows_job_limits(max_memory_mb)


def main() -> int:
    """Worker entrypoint reading JSON from stdin and writing InspectionReport JSON to stdout."""
    scrub_secrets: list[str] = []
    try:
        raw_input = sys.stdin.read()
        req = WorkerRequest.model_validate_json(raw_input)
        if req.decrypt_passphrase:
            scrub_secrets.append(req.decrypt_passphrase)
        _job_handle = apply_resource_limits(req.max_memory_mb, req.cpu_limit_seconds)

        data = req.file_path.read_bytes()
        key_provider = (
            FakeKeyProvider({req.document_id: req.decrypt_passphrase})
            if req.decrypt_passphrase
            else None
        )
        registry = InspectorRegistry(
            key_provider=key_provider,
            enable_dynamic_html=req.enable_dynamic_html,
        )
        report = registry.inspect_bytes(
            data,
            document_id=req.document_id,
            file_type=req.file_type,
            max_pages=req.max_pages,
        )
        payload = redact_secrets(report.model_dump_json(), scrub_secrets)
        sys.stdout.write(payload)
        sys.stdout.flush()
        return 0
    except Exception as exc:
        err_payload = {
            "error": type(exc).__name__,
            "detail": redact_secrets(str(exc), scrub_secrets),
        }
        sys.stderr.write(json.dumps(err_payload))
        sys.stderr.flush()
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
