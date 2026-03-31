
from __future__ import annotations

from fastapi import APIRouter, Query

from .experiment_metrics import experiments_charts, experiments_summary
from .experiment_store import recent_runs

router = APIRouter(prefix="/api/experiments", tags=["experiments"])


@router.get("/summary")
def get_summary():
    return experiments_summary()


@router.get("/runs")
def get_runs(limit: int = Query(default=100, ge=1, le=1000)):
    return {
        "items": recent_runs(limit=limit),
        "limit": limit,
    }


@router.get("/charts")
def get_charts():
    return experiments_charts()
