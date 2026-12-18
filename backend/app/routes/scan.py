"""URL scanning and scan history API routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request, status

from app.schemas import (
    OperatingMode,
    ScanHistoryResponse,
    ScanRequest,
    ScanResponse,
    ScanSource,
    ThreatStatus,
)
from app.services.url_analyzer import URLValidationError

router = APIRouter(prefix="/api/scan", tags=["Scanning"])


@router.post(
    "",
    response_model=ScanResponse,
    status_code=status.HTTP_200_OK,
    summary="Scan a URL for phishing, malware, or online threats",
)
def scan_url(payload: ScanRequest, request: Request) -> ScanResponse:
    """Validate, normalize, check Evidence Book, invoke ML if needed, and return security decision."""
    scanner = request.app.state.scanner_service
    try:
        return scanner.scan_url(payload)
    except URLValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc


@router.get(
    "/history",
    response_model=ScanHistoryResponse,
    summary="List historical URL scans",
)
def list_scan_history(
    request: Request,
    scan_status: ThreatStatus | None = Query(default=None, alias="status"),
    mode: OperatingMode | None = Query(default=None),
    source: ScanSource | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> ScanHistoryResponse:
    repo = request.app.state.repository
    total, items = repo.list_scans(
        status=scan_status,
        mode=mode,
        source=source,
        limit=limit,
        offset=offset,
    )
    return ScanHistoryResponse(total=total, items=items)


@router.get(
    "/{scan_id}",
    response_model=ScanResponse,
    summary="Retrieve a specific scan result by ID",
)
def get_scan(scan_id: int, request: Request) -> ScanResponse:
    repo = request.app.state.repository
    record = repo.get_scan(scan_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan record {scan_id} not found.",
        )
    return record
