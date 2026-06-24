import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from src.api.dependencies import get_current_user, get_audit_service
from src.domain.enums import AuditEventType
from src.domain.exceptions import ResourceNotFoundError
from src.services.audit.audit_service import AuditService

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("/trail", summary="Get audit trail")
async def get_audit_trail(
    event_type: Optional[AuditEventType] = Query(None, description="Filter by event type"),
    user_id: Optional[str] = Query(None, description="Filter by user"),
    start_time: Optional[datetime] = Query(None, description="Start time (ISO)"),
    end_time: Optional[datetime] = Query(None, description="End time (ISO)"),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    current_user: str = Depends(get_current_user),
    audit: AuditService = Depends(get_audit_service),
):
    entries = await audit.query_entries(
        event_type=event_type,
        user_id=user_id,
        start_time=start_time,
        end_time=end_time,
        limit=limit,
        offset=offset,
    )
    return {
        "total": len(entries),
        "limit": limit,
        "offset": offset,
        "entries": [e.model_dump() for e in entries],
    }


@router.get("/trail/{request_id}", summary="Get audit trail for a specific request")
async def get_request_audit_trail(
    request_id: str,
    current_user: str = Depends(get_current_user),
    audit: AuditService = Depends(get_audit_service),
):
    entries = await audit.get_audit_trail(request_id)
    if not entries:
        raise ResourceNotFoundError("AuditTrail", request_id)
    return {
        "request_id": request_id,
        "total_entries": len(entries),
        "entries": [e.model_dump() for e in entries],
    }


@router.get("/verify", summary="Verify audit chain integrity")
async def verify_audit_integrity(
    current_user: str = Depends(get_current_user),
    audit: AuditService = Depends(get_audit_service),
):
    result = await audit.verify_chain_integrity()
    return result


@router.get("/report", summary="Generate audit report")
async def generate_audit_report(
    days: int = Query(default=7, ge=1, le=365, description="Number of days to report on"),
    current_user: str = Depends(get_current_user),
    audit: AuditService = Depends(get_audit_service),
):
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    report = await audit.generate_audit_report(start, end)
    return report.model_dump()
