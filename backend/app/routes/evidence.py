"""Evidence Book CRUD API routes (Person 4 threat-intelligence integration)."""

from __future__ import annotations

import re

from fastapi import APIRouter, HTTPException, Query, Request, Response, status

from app.repositories.repository import DuplicateIndicatorError
from app.schemas import (
    EvidenceCreate,
    EvidenceEntry,
    EvidenceListResponse,
    EvidenceUpdate,
    IndicatorType,
)
from app.services.url_analyzer import (
    URLValidationError,
    normalize_domain_indicator,
    validate_and_normalize_url,
)

router = APIRouter(prefix="/api/evidence", tags=["Evidence Book"])


def _normalize_indicator_value(indicator_type: IndicatorType, raw_value: str, max_url_length: int) -> str:
    if indicator_type == IndicatorType.URL:
        return validate_and_normalize_url(raw_value, max_length=max_url_length).normalized_url
    if indicator_type == IndicatorType.DOMAIN:
        return normalize_domain_indicator(raw_value)
    # Pattern indicator: validate regex compiles cleanly
    cleaned = raw_value.strip()
    if not cleaned:
        raise URLValidationError("Pattern indicator cannot be empty.")
    try:
        re.compile(cleaned)
    except re.error as exc:
        raise URLValidationError(f"Invalid regex pattern: {exc}") from exc
    return cleaned


@router.get(
    "",
    response_model=EvidenceListResponse,
    summary="List threat indicators in the Evidence Book",
)
def list_evidence(
    request: Request,
    indicator_type: IndicatorType | None = Query(default=None),
    verified: bool | None = Query(default=None),
    search: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> EvidenceListResponse:
    repo = request.app.state.repository
    total, items = repo.list_evidence(
        indicator_type=indicator_type,
        verified=verified,
        search=search,
        limit=limit,
        offset=offset,
    )
    return EvidenceListResponse(total=total, items=items)


@router.post(
    "",
    response_model=EvidenceEntry,
    status_code=status.HTTP_201_CREATED,
    summary="Add a threat indicator to the Evidence Book",
)
def create_evidence(payload: EvidenceCreate, request: Request) -> EvidenceEntry:
    repo = request.app.state.repository
    settings = request.app.state.settings
    try:
        normalized = _normalize_indicator_value(
            payload.indicator_type,
            payload.value,
            settings.max_url_length,
        )
        return repo.create_evidence(payload, normalized)
    except URLValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
    except DuplicateIndicatorError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc


@router.get(
    "/{entry_id}",
    response_model=EvidenceEntry,
    summary="Get an Evidence Book entry by ID",
)
def get_evidence(entry_id: int, request: Request) -> EvidenceEntry:
    repo = request.app.state.repository
    entry = repo.get_evidence(entry_id)
    if entry is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Evidence entry {entry_id} not found.",
        )
    return entry


@router.patch(
    "/{entry_id}",
    response_model=EvidenceEntry,
    summary="Update an Evidence Book entry",
)
def update_evidence(entry_id: int, payload: EvidenceUpdate, request: Request) -> EvidenceEntry:
    repo = request.app.state.repository
    updated = repo.update_evidence(entry_id, payload)
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Evidence entry {entry_id} not found.",
        )
    return updated


@router.delete(
    "/{entry_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete an Evidence Book entry",
)
def delete_evidence(entry_id: int, request: Request) -> Response:
    repo = request.app.state.repository
    deleted = repo.delete_evidence(entry_id)
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Evidence entry {entry_id} not found.",
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
