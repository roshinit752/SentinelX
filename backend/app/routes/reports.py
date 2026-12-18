"""Community / user threat reporting API routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request, status

from app.repositories.repository import DuplicateIndicatorError
from app.schemas import (
    EvidenceCreate,
    IndicatorType,
    ReportCreate,
    ReportItem,
    ReportListResponse,
    ReportReviewRequest,
    ReportStatus,
)
from app.services.url_analyzer import URLValidationError, validate_and_normalize_url

router = APIRouter(prefix="/api/reports", tags=["User Reports"])


@router.post(
    "",
    response_model=ReportItem,
    status_code=status.HTTP_201_CREATED,
    summary="Submit a suspected malicious URL for review",
)
def submit_report(payload: ReportCreate, request: Request) -> ReportItem:
    repo = request.app.state.repository
    settings = request.app.state.settings
    try:
        analyzed = validate_and_normalize_url(payload.url, max_length=settings.max_url_length)
    except URLValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    return repo.create_report(
        url=payload.url,
        normalized_url=analyzed.normalized_url,
        hostname=analyzed.hostname,
        domain=analyzed.domain,
        threat_type=payload.threat_type,
        description=payload.description,
        reporter=payload.reporter,
    )


@router.get(
    "",
    response_model=ReportListResponse,
    summary="List user-submitted threat reports",
)
def list_reports(
    request: Request,
    report_status: ReportStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> ReportListResponse:
    repo = request.app.state.repository
    total, items = repo.list_reports(status=report_status, limit=limit, offset=offset)
    return ReportListResponse(total=total, items=items)


@router.patch(
    "/{report_id}/review",
    response_model=ReportItem,
    summary="Verify or reject a user report (optionally promoting it to the Evidence Book)",
)
def review_report(report_id: int, payload: ReportReviewRequest, request: Request) -> ReportItem:
    repo = request.app.state.repository
    report = repo.get_report(report_id)
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Report {report_id} not found.",
        )

    promoted_id: int | None = None
    if payload.status == ReportStatus.VERIFIED and payload.promote_to_evidence:
        indicator_value = (
            report.normalized_url
            if payload.indicator_type == IndicatorType.URL
            else report.hostname
        )
        evidence_payload = EvidenceCreate(
            indicator_type=payload.indicator_type,
            value=indicator_value,
            threat_type=report.threat_type,
            severity=payload.severity,
            confidence=92,
            verified=True,
            source=f"user_report:{report.id}",
            description=report.description or f"Verified from user report #{report.id}",
        )
        try:
            entry = repo.create_evidence(evidence_payload, indicator_value)
            promoted_id = entry.id
        except DuplicateIndicatorError:
            existing = repo.find_exact_evidence(payload.indicator_type, indicator_value)
            promoted_id = existing.id if existing else None

    updated = repo.update_report_review(
        report_id,
        status=payload.status,
        promoted_evidence_id=promoted_id,
    )
    return updated
