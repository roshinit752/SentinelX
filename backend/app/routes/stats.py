"""Dashboard analytics and summary statistics API routes."""

from __future__ import annotations

from fastapi import APIRouter, Request

from app.schemas import StatsSummary

router = APIRouter(prefix="/api/stats", tags=["Statistics"])


@router.get(
    "",
    response_model=StatsSummary,
    summary="Get real-time platform scan, alert, and threat statistics",
)
def get_stats(request: Request) -> StatsSummary:
    repo = request.app.state.repository
    return repo.get_stats_summary()
