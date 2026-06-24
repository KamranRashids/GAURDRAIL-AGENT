import logging
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from src.api.dependencies import (
    get_current_user,
    get_compliance_agent,
    get_policy_engine,
    get_audit_service,
)
from src.agents.compliance_agent import ComplianceAgent
from src.domain.enums import PolicyType, PolicyStatus
from src.domain.models import FraudRequest, PolicyRule, FraudScore
from src.domain.exceptions import ResourceNotFoundError, ValidationError
from src.services.audit.audit_service import AuditService
from src.services.policy.policy_engine import PolicyEngine

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/compliance", tags=["compliance"])


@router.post("/check", summary="Check compliance for a request")
async def check_compliance(
    request: FraudRequest,
    risk_score: float = Query(default=50.0, ge=0, le=100),
    confidence: float = Query(default=0.85, ge=0, le=1),
    current_user: str = Depends(get_current_user),
    compliance_agent: ComplianceAgent = Depends(get_compliance_agent),
):
    score = FraudScore(
        score=risk_score,
        confidence=confidence,
        risk_level="HIGH" if risk_score >= 70 else "MEDIUM" if risk_score >= 40 else "LOW",
    )
    policies = await compliance_agent.retrieve_policies(request)
    result = await compliance_agent.check_compliance(request, score, policies)
    return {
        "request_id": request.request_id,
        "compliant": result.compliant,
        "decision": result.decision.value,
        "compliance_status": result.compliance_status.value,
        "violations": [v.model_dump() for v in result.violations],
        "triggered_policies": [p.model_dump() for p in result.triggered_policies],
        "requires_human_review": result.requires_human_review,
        "escalation_reason": result.escalation_reason.value if result.escalation_reason else None,
    }


@router.get("/policies", summary="List policies")
async def list_policies(
    policy_type: Optional[PolicyType] = None,
    status: Optional[PolicyStatus] = None,
    active_only: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    current_user: str = Depends(get_current_user),
    policy_engine: PolicyEngine = Depends(get_policy_engine),
):
    policies = await policy_engine.list_policies(
        policy_type=policy_type,
        status=status,
        active_only=active_only,
        limit=limit,
        offset=offset,
    )
    return {
        "total": len(policies),
        "limit": limit,
        "offset": offset,
        "policies": [p.model_dump() for p in policies],
    }


@router.post("/policies", summary="Create policy", status_code=201)
async def create_policy(
    policy: PolicyRule,
    current_user: str = Depends(get_current_user),
    policy_engine: PolicyEngine = Depends(get_policy_engine),
    audit: AuditService = Depends(get_audit_service),
):
    created = await policy_engine.create_policy(policy)
    await audit.log_policy_changed(
        policy_id=created.policy_id,
        change_type="created",
        user_id=current_user,
    )
    return created.model_dump()


@router.get("/policies/{policy_id}", summary="Get policy")
async def get_policy(
    policy_id: str,
    current_user: str = Depends(get_current_user),
    policy_engine: PolicyEngine = Depends(get_policy_engine),
):
    policy = await policy_engine.get_policy_by_id(policy_id)
    if policy is None:
        raise ResourceNotFoundError("Policy", policy_id)
    return policy.model_dump()


@router.put("/policies/{policy_id}", summary="Update policy")
async def update_policy(
    policy_id: str,
    policy: PolicyRule,
    current_user: str = Depends(get_current_user),
    policy_engine: PolicyEngine = Depends(get_policy_engine),
    audit: AuditService = Depends(get_audit_service),
):
    if policy.policy_id != policy_id:
        raise ValidationError("Policy ID in path does not match body")
    updated = await policy_engine.update_policy(policy)
    await audit.log_policy_changed(
        policy_id=policy_id,
        change_type="updated",
        user_id=current_user,
    )
    return updated.model_dump()


@router.delete("/policies/{policy_id}", summary="Delete policy")
async def delete_policy(
    policy_id: str,
    current_user: str = Depends(get_current_user),
    policy_engine: PolicyEngine = Depends(get_policy_engine),
    audit: AuditService = Depends(get_audit_service),
):
    await policy_engine.delete_policy(policy_id)
    await audit.log_policy_changed(
        policy_id=policy_id,
        change_type="deleted",
        user_id=current_user,
    )
    return {"deleted": True, "policy_id": policy_id}
