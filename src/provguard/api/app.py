"""FastAPI application factory with clean constructor dependency injection."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from provguard.api.dashboard_service import DashboardService
from provguard.api.routes import AppContainer, router
from provguard.api.schemas import ErrorResponse
from provguard.audit.log import SqlAuditLog
from provguard.config import ProvGuardSettings, load_settings
from provguard.core.clock import SystemClock
from provguard.core.exceptions import (
    ApprovalError,
    DocumentNotFoundError,
    FileTooLargeError,
    InspectionError,
    StorageSecurityError,
    UnsupportedFileTypeError,
)
from provguard.core.protocols import ClockProtocol
from provguard.db.engine import Database
from provguard.ingest.service import IngestService
from provguard.ingest.storage import LocalFileStorage
from provguard.ingest.type_detector import MagicByteFileTypeDetector
from provguard.policy.approval import ApprovalService, StandingApprovalService
from provguard.policy.engine import PolicyEngine
from provguard.policy.manifest import load_tool_manifest


def build_container(
    settings: ProvGuardSettings,
    clock: ClockProtocol | None = None,
) -> AppContainer:
    """Construct and wire all application dependencies without globals."""
    resolved_clock = clock if clock is not None else SystemClock()
    db = Database(settings.database_url)
    db.create_schema()

    detector = MagicByteFileTypeDetector()
    storage = LocalFileStorage(
        storage_dir=settings.storage_dir,
        webroot_dir=settings.webroot_dir,
    )
    audit_log = SqlAuditLog(db=db, clock=resolved_clock)
    ingest_service = IngestService(
        db=db,
        detector=detector,
        storage=storage,
        audit_log=audit_log,
        settings=settings,
        clock=resolved_clock,
    )
    approval_service = ApprovalService(db=db, audit_log=audit_log, clock=resolved_clock)
    standing_approval_service = StandingApprovalService(
        db=db, audit_log=audit_log, clock=resolved_clock
    )
    manifest = load_tool_manifest()
    policy_engine = PolicyEngine(
        manifest,
        audit_log=audit_log,
        approval_verifier=approval_service,
        standing_approval_verifier=standing_approval_service,
        enable_grounding=settings.enable_grounding,
        enable_influence_accounting=settings.enable_influence_accounting,
        strict_perceivability=settings.strict_perceivability,
        strict_dynamic_html=settings.strict_dynamic_html,
    )
    dashboard_service = DashboardService(
        settings=settings,
        db=db,
        audit_log=audit_log,
        approval_service=approval_service,
        policy_engine=policy_engine,
        clock=resolved_clock,
        standing_approval_service=standing_approval_service,
    )

    return AppContainer(
        settings=settings,
        db=db,
        clock=resolved_clock,
        detector=detector,
        storage=storage,
        audit_log=audit_log,
        ingest_service=ingest_service,
        approval_service=approval_service,
        standing_approval_service=standing_approval_service,
        policy_engine=policy_engine,
        dashboard_service=dashboard_service,
    )


def create_app(
    settings: ProvGuardSettings | None = None,
    clock: ClockProtocol | None = None,
) -> FastAPI:
    """Create a configured FastAPI application instance."""
    resolved_settings = settings if settings is not None else load_settings()
    container = build_container(resolved_settings, clock=clock)

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        application.state.container = container
        yield
        container.db.dispose()

    app = FastAPI(
        title=resolved_settings.app_name,
        version="0.1.0",
        lifespan=lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.state.container = container
    app.include_router(router)

    @app.exception_handler(FileTooLargeError)
    async def handle_file_too_large(_request: Request, exc: FileTooLargeError) -> JSONResponse:
        body = ErrorResponse(error="file_too_large", detail=str(exc))
        return JSONResponse(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            content=body.model_dump(),
        )

    @app.exception_handler(UnsupportedFileTypeError)
    async def handle_unsupported_type(
        _request: Request, exc: UnsupportedFileTypeError
    ) -> JSONResponse:
        body = ErrorResponse(error="unsupported_file_type", detail=str(exc))
        return JSONResponse(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            content=body.model_dump(),
        )

    @app.exception_handler(DocumentNotFoundError)
    async def handle_not_found(_request: Request, exc: DocumentNotFoundError) -> JSONResponse:
        body = ErrorResponse(error="document_not_found", detail=str(exc))
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content=body.model_dump(),
        )

    @app.exception_handler(StorageSecurityError)
    async def handle_storage_security(_request: Request, exc: StorageSecurityError) -> JSONResponse:
        body = ErrorResponse(error="storage_security_error", detail=str(exc))
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content=body.model_dump(),
        )

    @app.exception_handler(ApprovalError)
    async def handle_approval_error(_request: Request, exc: ApprovalError) -> JSONResponse:
        body = ErrorResponse(error="approval_error", detail=str(exc))
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content=body.model_dump(),
        )

    @app.exception_handler(InspectionError)
    async def handle_inspection_error(_request: Request, exc: InspectionError) -> JSONResponse:
        body = ErrorResponse(error="inspection_error", detail=str(exc))
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content=body.model_dump(),
        )

    return app
