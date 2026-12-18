"""Operating mode configuration API routes (24x7, periodic, manual)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, status

from app.schemas import ModeConfig, ModeUpdateRequest

router = APIRouter(prefix="/api/modes", tags=["Operating Modes"])


@router.get(
    "",
    response_model=ModeConfig,
    summary="Get active operating mode and risk thresholds",
)
def get_modes(request: Request) -> ModeConfig:
    repo = request.app.state.repository
    return repo.get_mode_config()


@router.put(
    "",
    response_model=ModeConfig,
    summary="Update active operating mode (24x7, periodic, manual) and thresholds",
)
def update_modes(payload: ModeUpdateRequest, request: Request) -> ModeConfig:
    repo = request.app.state.repository
    try:
        return repo.update_mode_config(payload)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
