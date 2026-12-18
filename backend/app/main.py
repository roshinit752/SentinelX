"""Sentinel Rural X FastAPI application entrypoint and factory."""

from __future__ import annotations

from contextlib import asynccontextmanager
import logging
import sys

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse

from app.config import Settings, get_settings
from app.database import init_db
from app.integrations.evidence_adapter import EvidenceBookAdapter
from app.integrations.ml_adapter import MLModelAdapter, PredictFn
from app.integrations.threat_intel_bridge import build_threat_intel_runtime
from app.repositories.repository import Repository
from app.routes import alerts, evidence, modes, reports, scan, stats, threat_intel
from app.schemas import HealthResponse
from app.services.risk_engine import RiskEngine
from app.services.scanner import ScannerService


def configure_logging(level: str) -> None:
    """Configure structured application logging."""
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        stream=sys.stdout,
        force=False,
    )


def create_app(
    settings: Settings | None = None,
    *,
    ml_predict_fn: PredictFn | None = None,
) -> FastAPI:
    """Create and wire the Sentinel Rural X FastAPI application."""
    cfg = settings or get_settings()
    configure_logging(cfg.log_level)
    logger = logging.getLogger("sentinel_rural_x")

    db_path = cfg.resolved_database_path()
    repository = Repository(db_path)
    ti_runtime = (
        build_threat_intel_runtime(
            db_path,
            scheduler_enabled=cfg.threat_intel_scheduler_enabled,
            interval_minutes=cfg.threat_intel_interval_minutes,
            admin_token=cfg.threat_intel_admin_token,
        )
        if cfg.threat_intel_enabled
        else None
    )
    evidence_adapter = EvidenceBookAdapter(
        repository,
        threat_intel_repo=ti_runtime["repository"] if ti_runtime else None,
    )
    ml_adapter = MLModelAdapter(predict_fn=ml_predict_fn, module_path=cfg.ml_module_path)
    risk_engine = RiskEngine()
    scanner_service = ScannerService(
        repository=repository,
        evidence_adapter=evidence_adapter,
        ml_adapter=ml_adapter,
        risk_engine=risk_engine,
        max_url_length=cfg.max_url_length,
    )

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        init_db(
            db_path,
            default_mode=cfg.default_mode,
            periodic_interval_minutes=cfg.periodic_interval_minutes,
            auto_block_threshold=cfg.auto_block_threshold,
            warn_threshold=cfg.warn_threshold,
            seed_demo_evidence=cfg.seed_demo_evidence,
        )
        if ti_runtime is not None:
            ti_runtime["init_db"]()
            ti_runtime["collector"].sync_registered_feeds()
            if cfg.threat_intel_scheduler_enabled:
                ti_runtime["scheduler"].start()
        logger.info(
            "Sentinel Rural X Backend started (env=%s, db=%s, ml_loaded=%s, threat_intel=%s)",
            cfg.environment,
            db_path,
            ml_adapter.is_loaded,
            ti_runtime is not None,
        )
        yield
        if ti_runtime is not None:
            ti_runtime["scheduler"].stop()
        logger.info("Sentinel Rural X Backend shutting down.")

    application = FastAPI(
        title=cfg.app_name,
        version=cfg.app_version,
        description=(
            "Proactive cyber-threat detection and prevention backend for Sentinel Rural X. "
            "Supports 24x7, Periodic, and Manual scanning modes with Evidence Book matching, "
            "ML classification integration, and deterministic risk scoring."
        ),
        lifespan=lifespan,
    )

    # Attach wired services to app.state for clean dependency access and testing
    application.state.settings = cfg
    application.state.repository = repository
    application.state.threat_intel = ti_runtime
    application.state.evidence_adapter = evidence_adapter
    application.state.ml_adapter = ml_adapter
    application.state.risk_engine = risk_engine
    application.state.scanner_service = scanner_service

    # CORS configured from environment settings for Person 1's React frontend
    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Global fallback exception handler (never leaks raw stack traces to clients)
    @application.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error on %s %s", request.method, request.url.path)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "An internal server error occurred while processing the request."},
        )

    # Register API routers
    application.include_router(scan.router)
    application.include_router(evidence.router)
    application.include_router(alerts.router)
    application.include_router(stats.router)
    application.include_router(modes.router)
    application.include_router(reports.router)
    application.include_router(threat_intel.router)

    @application.get("/", include_in_schema=False)
    def root() -> RedirectResponse:
        return RedirectResponse(url="/docs")

    @application.get("/health", response_model=HealthResponse, tags=["System"])
    def health(request: Request) -> HealthResponse:
        mode_cfg = request.app.state.repository.get_mode_config()
        return HealthResponse(
            status="ok",
            service=cfg.app_name,
            version=cfg.app_version,
            database=db_path,
            active_mode=mode_cfg.active_mode,
            ml_model_loaded=request.app.state.ml_adapter.is_loaded,
        )

    return application


app = create_app()
