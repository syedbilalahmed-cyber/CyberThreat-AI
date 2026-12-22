"""Account-isolated API endpoints for user scan history, dashboard metrics, and reports."""
import asyncio
from datetime import datetime, timezone
import logging
from typing import Optional
from fastapi import APIRouter, Depends, Query, status
from fastapi.responses import JSONResponse

from app.api.dependencies.auth import get_current_user
from app.core.errors import AppException
from app.schemas.auth import UserPublic
from app.services.scan_store import (
    clear_user_scans,
    delete_user_scan,
    get_user_dashboard_stats,
    get_user_reports,
    get_user_scan_by_id,
    list_user_scans,
)

logger = logging.getLogger("cyberthreat.api.scans")

router = APIRouter(tags=["User Scans & Analytics"])


@router.get("/dashboard", summary="Get Real-Time Dashboard Stats for Authenticated User")
async def get_dashboard(current_user: UserPublic = Depends(get_current_user)) -> dict:
    return await asyncio.to_thread(get_user_dashboard_stats, current_user.id)


@router.get("/reports", summary="List Investigation Reports for Authenticated User")
async def list_reports(current_user: UserPublic = Depends(get_current_user)) -> dict:
    reports = await asyncio.to_thread(get_user_reports, current_user.id)
    return {"reports": reports, "total": len(reports)}


@router.get("/export", summary="Export All Scan Data for Authenticated User")
async def export_scans(current_user: UserPublic = Depends(get_current_user)) -> JSONResponse:
    scans = await asyncio.to_thread(list_user_scans, current_user.id, limit=500, include_raw=True)
    payload = {
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "account": {
            "full_name": current_user.full_name,
            "email": current_user.email,
            "organization": current_user.organization,
        },
        "total_scans": len(scans),
        "scans": scans,
    }
    return JSONResponse(
        content=payload,
        headers={
            "Content-Disposition": 'attachment; filename="cyberthreat_ai_account_export.json"'
        },
    )


@router.get("", summary="List Saved Scans for Authenticated User")
async def list_scans(
    type: Optional[str] = Query(default=None, description="Optional indicator type filter"),
    q: Optional[str] = Query(default=None, description="Optional target search query"),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: UserPublic = Depends(get_current_user),
) -> dict:
    scans = await asyncio.to_thread(
        list_user_scans,
        current_user.id,
        target_type=type,
        search=q,
        limit=limit,
        include_raw=True,
    )
    return {"scans": scans, "total": len(scans)}


@router.get("/{scan_id}", summary="Get Single Saved Scan (Owner Only)")
async def get_scan(
    scan_id: str,
    current_user: UserPublic = Depends(get_current_user),
) -> dict:
    scan = await asyncio.to_thread(get_user_scan_by_id, current_user.id, scan_id)
    if not scan:
        raise AppException(
            message="Scan not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="SCAN_NOT_FOUND",
        )
    return {"scan": scan}


@router.delete("/{scan_id}", summary="Delete Single Saved Scan (Owner Only)")
async def delete_scan(
    scan_id: str,
    current_user: UserPublic = Depends(get_current_user),
) -> dict:
    deleted = await asyncio.to_thread(delete_user_scan, current_user.id, scan_id)
    if not deleted:
        raise AppException(
            message="Scan not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="SCAN_NOT_FOUND",
        )
    return {"success": True, "message": "Scan deleted."}


@router.delete("", summary="Clear All Saved Scans for Authenticated User")
async def clear_scans(current_user: UserPublic = Depends(get_current_user)) -> dict:
    deleted_count = await asyncio.to_thread(clear_user_scans, current_user.id)
    return {
        "success": True,
        "deleted_count": deleted_count,
        "message": f"Cleared {deleted_count} scan record{'s' if deleted_count != 1 else ''}.",
    }

