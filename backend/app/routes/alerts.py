"""Security alerts API routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request, status

from app.schemas import (
    AlertItem,
    AlertListResponse,
    AlertStatus,
    AlertUpdateRequest,
    SeverityLevel,
)

router = APIRouter(prefix="/api/alerts", tags=["Alerts"])


@router.get(
    "",
    response_model=AlertListResponse,
    summary="List security alerts",
)
def list_alerts(
    request: Request,
    alert_status: AlertStatus | None = Query(default=None, alias="status"),
    severity: SeverityLevel | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> AlertListResponse:
    repo = request.app.state.repository
    total, items = repo.list_alerts(
        status=alert_status,
        severity=severity,
        limit=limit,
        offset=offset,
    )
    return AlertListResponse(total=total, items=items)


@router.patch(
    "/{alert_id}",
    response_model=AlertItem,
    summary="Acknowledge or resolve a security alert",
)
def update_alert(alert_id: int, payload: AlertUpdateRequest, request: Request) -> AlertItem:
    repo = request.app.state.repository
    updated = repo.update_alert_status(alert_id, payload.status)
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert {alert_id} not found.",
        )
    return updated
