"""Threat Intelligence management, feed refresh, verification, delisting & export routes (Person 4)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Header, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api/threat-intel", tags=["Threat Intelligence (Person 4)"])


class DelistRequest(BaseModel):
    reason: str = Field(..., min_length=3, max_length=500)
    actor: str = Field(default="admin", min_length=1, max_length=120)


class VerifyRequest(BaseModel):
    actor: str = Field(default="admin", min_length=1, max_length=120)
    notes: str = Field(default="", max_length=500)


def _require_ti_runtime(request: Request) -> dict[str, Any]:
    runtime = getattr(request.app.state, "threat_intel", None)
    if runtime is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Threat Intelligence module is not enabled or unavailable.",
        )
    return runtime


def _enforce_http_admin(runtime: dict[str, Any], x_admin_token: str | None) -> None:
    from threat_intel.trust import UnauthorizedActionError, verify_admin_authorization

    ti_settings = runtime["settings"]
    if not ti_settings.admin_token.strip():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="HTTP verification/delisting is disabled until THREAT_INTEL_ADMIN_TOKEN is configured.",
        )
    try:
        verify_admin_authorization(ti_settings, provided_token=x_admin_token, server_authorized=False)
    except UnauthorizedActionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc


@router.get("/status", summary="Get Threat Intelligence stats, feeds, runs, and scheduler status")
def threat_intel_status(request: Request) -> dict[str, Any]:
    runtime = _require_ti_runtime(request)
    repo = runtime["repository"]
    scheduler = runtime["scheduler"]
    return {
        "summary": repo.get_summary_stats(),
        "feeds": [f.model_dump() for f in repo.list_feed_sources()],
        "recent_runs": [r.model_dump() for r in repo.list_feed_runs(limit=10)],
        "scheduler": scheduler.status(),
    }


@router.get("/indicators", summary="List Threat Intelligence indicators with filters")
def list_threat_indicators(
    request: Request,
    indicator_type: str | None = Query(default=None),
    verification_status: str | None = Query(default=None),
    trust_level: str | None = Query(default=None),
    active_only: bool = Query(default=False),
    search: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    from threat_intel.models import IndicatorType, TrustLevel, VerificationStatus

    runtime = _require_ti_runtime(request)
    repo = runtime["repository"]
    try:
        it = IndicatorType(indicator_type) if indicator_type else None
        vs = VerificationStatus(verification_status) if verification_status else None
        tl = TrustLevel(trust_level) if trust_level else None
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid filter value: {exc}",
        ) from exc

    total, items = repo.list_indicators(
        indicator_type=it,
        verification_status=vs,
        trust_level=tl,
        active_only=active_only,
        search=search,
        limit=limit,
        offset=offset,
    )
    return {"total": total, "items": [item.model_dump() for item in items]}


@router.post("/refresh", summary="Trigger manual threat feed collection")
def trigger_feed_refresh(
    request: Request,
    force: bool = Query(default=False),
    feed: str | None = Query(default=None),
    x_admin_token: str | None = Header(default=None),
) -> dict[str, Any]:
    runtime = _require_ti_runtime(request)
    if runtime["settings"].admin_token.strip():
        _enforce_http_admin(runtime, x_admin_token)
    collector = runtime["collector"]
    summary = collector.collect_all(force=force, only_feed=feed)
    return summary.model_dump()


@router.post("/expire", summary="Run expiry sweep and deactivate stale/expired indicators")
def run_expiry_sweep(
    request: Request,
    x_admin_token: str | None = Header(default=None),
) -> dict[str, int]:
    runtime = _require_ti_runtime(request)
    if runtime["settings"].admin_token.strip():
        _enforce_http_admin(runtime, x_admin_token)
    repo = runtime["repository"]
    expired = repo.expire_stale_indicators()
    synced = repo.sync_all_to_evidence_book()
    return {"expired_count": expired, "synced_evidence_count": synced}


@router.post("/indicators/{indicator_id}/verify", summary="Server-verify a threat indicator")
def verify_indicator(
    indicator_id: int,
    payload: VerifyRequest,
    request: Request,
    x_admin_token: str | None = Header(default=None),
) -> dict[str, Any]:
    runtime = _require_ti_runtime(request)
    _enforce_http_admin(runtime, x_admin_token)
    rec = runtime["repository"].verify_indicator(
        indicator_id,
        actor=payload.actor,
        admin_token=x_admin_token,
        notes=payload.notes,
    )
    if rec is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Indicator not found.")
    return rec.model_dump()


@router.post("/indicators/{indicator_id}/delist", summary="Delist an indicator and remove from active Evidence Book")
def delist_indicator(
    indicator_id: int,
    payload: DelistRequest,
    request: Request,
    x_admin_token: str | None = Header(default=None),
) -> dict[str, Any]:
    runtime = _require_ti_runtime(request)
    _enforce_http_admin(runtime, x_admin_token)
    rec = runtime["repository"].delist_indicator(
        indicator_id,
        reason=payload.reason,
        actor=payload.actor,
        admin_token=x_admin_token,
    )
    if rec is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Indicator not found.")
    return rec.model_dump()


@router.get("/export", summary="Export integration-ready threat intelligence bundle")
def export_threat_intel(
    request: Request,
    active_only: bool = Query(default=True),
    limit: int = Query(default=5000, ge=1, le=20000),
) -> dict[str, Any]:
    runtime = _require_ti_runtime(request)
    bundle = runtime["exporter"].build_export_bundle(active_only=active_only, limit=limit)
    return bundle.model_dump()
