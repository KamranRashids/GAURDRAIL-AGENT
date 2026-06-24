import logging
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from src.agents.compliance_agent import ComplianceAgent
from src.api.dependencies import (
    get_compliance_agent,
    get_current_user,
    get_audit_service,
    get_explainability_engine,
    get_compliance_engine,
)
from src.domain.models import (
    FraudRequest,
    FraudDecision,
    FraudScore,
    ExplainabilityReport,
    ComplianceResult,
    GovernanceReport,
)
from src.services.audit.audit_service import AuditService
from src.services.compliance.compliance_engine import ComplianceEngine
from src.services.compliance.explainability_engine import ExplainabilityEngine

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/governance", tags=["governance"])


@router.post("/evaluate", summary="Evaluate a decision with compliance")
async def evaluate_governance(
    request: FraudRequest,
    risk_score: float = Query(..., description="Risk score 0-100"),
    confidence: float = Query(default=0.85, description="Confidence 0-1"),
    current_user: str = Depends(get_current_user),
    compliance_agent: ComplianceAgent = Depends(get_compliance_agent),
    audit: AuditService = Depends(get_audit_service),
):
    await audit.log_request_received(
        request_id=request.request_id,
        user_id=request.user_id,
    )
    score = FraudScore(
        score=risk_score,
        confidence=confidence,
        risk_level="HIGH" if risk_score >= 70 else "MEDIUM" if risk_score >= 40 else "LOW",
    )
    policies = await compliance_agent.retrieve_policies(request)
    compliance_result = await compliance_agent.check_compliance(request, score, policies)
    fairness_report = await compliance_agent.check_fairness(
        request,
        FraudDecision(
            decision=compliance_result.decision,
            risk_score=score.score,
            confidence=score.confidence,
        ),
        [],
    )
    decision = await compliance_agent.make_governance_decision(request, score, compliance_result, fairness_report)
    explanation = await compliance_agent.generate_explanation(request, decision, [], policies)
    decision.explanation = explanation
    return {
        "request_id": request.request_id,
        "decision": decision.model_dump(),
        "compliance": compliance_result.model_dump(),
        "fairness": fairness_report.model_dump(),
        "explanation": explanation.model_dump(),
    }


@router.post("/explain", summary="Get explanation for a decision")
async def explain_governance(
    request: FraudRequest,
    risk_score: float = Query(..., description="Risk score 0-100"),
    confidence: float = Query(default=0.85, description="Confidence 0-1"),
    current_user: str = Depends(get_current_user),
    explainer: ExplainabilityEngine = Depends(get_explainability_engine),
):
    score = FraudScore(
        score=risk_score,
        confidence=confidence,
        risk_level="HIGH" if risk_score >= 70 else "MEDIUM" if risk_score >= 40 else "LOW",
    )
    decision = FraudDecision(
        decision="APPROVE" if risk_score < 70 else "HUMAN_REVIEW" if risk_score < 90 else "BLOCK",
        risk_score=score.score,
        confidence=score.confidence,
    )
    report = await explainer.generate_report(
        request=request,
        decision=decision,
        agent_results=[],
        policies=[],
    )
    return {
        "request_id": request.request_id,
        "explanation": report.model_dump(),
        "summary": report.human_readable_summary,
    }


@router.get("/report", summary="Get governance report")
async def get_governance_report(
    days: int = Query(default=7, ge=1, le=365),
    current_user: str = Depends(get_current_user),
    audit: AuditService = Depends(get_audit_service),
):
    from datetime import datetime, timedelta, timezone
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    report = await audit.generate_governance_report(start, end)
    return report.model_dump()
