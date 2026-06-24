import logging
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from src.api.dependencies import get_current_user, get_human_review_service, get_audit_service
from src.domain.enums import ReviewerAction, DecisionType
from src.domain.exceptions import ResourceNotFoundError
from src.domain.models import HumanReviewCase
from src.services.audit.audit_service import AuditService
from src.services.compliance.human_review_service import HumanReviewService

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/human-review", tags=["human-review"])


@router.get("/cases", summary="List human review cases")
async def list_cases(
    status: Optional[str] = Query(None, description="Filter by status"),
    assigned_to: Optional[str] = Query(None, description="Filter by assignee"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: str = Depends(get_current_user),
    review_service: HumanReviewService = Depends(get_human_review_service),
):
    if status:
        pending = await review_service.get_pending_cases()
        cases = [c for c in pending if c.status.value == status]
    elif assigned_to:
        pending = await review_service.get_pending_cases()
        cases = [c for c in pending if c.assigned_to == assigned_to]
    else:
        cases = await review_service.get_pending_cases()
    return {
        "total": len(cases),
        "limit": limit,
        "offset": offset,
        "cases": [c.model_dump() for c in cases[offset:offset + limit]],
    }


@router.get("/cases/{case_id}", summary="Get a human review case")
async def get_case(
    case_id: str,
    current_user: str = Depends(get_current_user),
    review_service: HumanReviewService = Depends(get_human_review_service),
):
    case = await review_service.get_case(case_id)
    if case is None:
        raise ResourceNotFoundError("HumanReviewCase", case_id)
    return case.model_dump()


@router.post("/cases/{case_id}/assign", summary="Assign a human review case")
async def assign_case(
    case_id: str,
    reviewer: str = Query(..., description="Reviewer to assign"),
    current_user: str = Depends(get_current_user),
    review_service: HumanReviewService = Depends(get_human_review_service),
):
    case = await review_service.assign_case(case_id, reviewer)
    return case.model_dump()


@router.post("/cases/{case_id}/review", summary="Review a case")
async def review_case(
    case_id: str,
    action: ReviewerAction = Query(..., description="Review action"),
    reviewer: str = Query(..., description="Reviewer name"),
    notes: Optional[str] = Query(None, description="Reviewer notes"),
    override_decision: Optional[DecisionType] = Query(None, description="Override decision"),
    current_user: str = Depends(get_current_user),
    review_service: HumanReviewService = Depends(get_human_review_service),
):
    case = await review_service.review_case(
        case_id=case_id,
        action=action,
        reviewer=reviewer,
        notes=notes,
        override_decision=override_decision,
    )
    return case.model_dump()


@router.get("/queue", summary="Get queue status")
async def get_queue_status(
    current_user: str = Depends(get_current_user),
    review_service: HumanReviewService = Depends(get_human_review_service),
):
    pending = await review_service.get_pending_cases()
    timed_out = await review_service.timeout_cases()
    assigned = [c for c in pending if c.assigned_to is not None]
    unassigned = [c for c in pending if c.assigned_to is None]
    return {
        "total_pending": len(pending),
        "assigned": len(assigned),
        "unassigned": len(unassigned),
        "timed_out": len(timed_out),
        "queue_capacity": 100,
    }
