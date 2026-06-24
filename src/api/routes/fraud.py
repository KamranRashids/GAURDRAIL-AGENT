import logging
import time
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status

from src.agents.compliance_agent import ComplianceAgent
from src.agents.orchestrator_agent import OrchestratorAgent
from src.api.dependencies import (
    get_compliance_agent,
    get_orchestrator_agent,
    get_current_user,
    get_validation_service,
    get_audit_service,
)
from src.domain.enums import DecisionType
from src.domain.exceptions import ResourceNotFoundError
from src.domain.models import FraudRequest, FraudResponse, FraudDecision, ExplainabilityReport, FraudScore
from src.services.audit.audit_service import AuditService
from src.services.validation_service import FraudValidationService

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/fraud", tags=["fraud"])


@router.post(
    "/score",
    response_model=FraudResponse,
    summary="End-to-end fraud scoring pipeline",
)
async def score_fraud_request(
    request: FraudRequest,
    current_user: str = Depends(get_current_user),
    orchestrator: OrchestratorAgent = Depends(get_orchestrator_agent),
    compliance_agent: ComplianceAgent = Depends(get_compliance_agent),
    validation: FraudValidationService = Depends(get_validation_service),
    audit: AuditService = Depends(get_audit_service),
):
    start = time.monotonic()
    validated = await validation.validate_request(request)
    await audit.log_request_received(
        request_id=validated.request_id,
        user_id=validated.user_id,
    )
    context = {"user_id": validated.user_id, "session_id": validated.session_id}
    agent_result = await orchestrator.process(validated, context)
    agent_results = [agent_result]
    risk_score = agent_result.score or FraudScore(score=0.0, confidence=0.0, risk_level="LOW")
    compliance_result = await compliance_agent._process_impl(validated, {
        "agent_results": agent_results,
        "risk_score": risk_score,
        "orchestrator_decision": FraudDecision(
            decision=DecisionType.PENDING,
            risk_score=risk_score.score,
            confidence=risk_score.confidence,
            explanation=ExplainabilityReport(
                decision=DecisionType.PENDING,
                risk_score=risk_score.score,
                confidence=risk_score.confidence,
            ),
        ),
    })
    governance_decision = compliance_result.findings.get("governance_decision", {})
    if isinstance(governance_decision, dict):
        decision = FraudDecision(**governance_decision)
    else:
        decision = governance_decision
    output_guardrail = await compliance_agent.run_output_guardrails(
        FraudResponse(
            request_id=validated.request_id,
            transaction_id=validated.transaction_id,
            user_id=validated.user_id,
            decision=decision,
            processing_time_ms=0,
        )
    )
    elapsed = round((time.monotonic() - start) * 1000, 2)
    return FraudResponse(
        request_id=validated.request_id,
        transaction_id=validated.transaction_id,
        user_id=validated.user_id,
        decision=decision,
        processing_time_ms=elapsed,
        guardrail_results=[compliance_result.findings.get("input_guardrail", {})],
        agent_results=agent_results,
        compliance_result=compliance_result.findings.get("compliance_result"),
        warnings=output_guardrail.violations if not output_guardrail.passed else [],
    )


@router.post("/validate", summary="Just validate a request")
async def validate_fraud_request(
    request: FraudRequest,
    current_user: str = Depends(get_current_user),
    validation: FraudValidationService = Depends(get_validation_service),
    audit: AuditService = Depends(get_audit_service),
):
    validated = await validation.validate_request(request)
    await audit.log_request_received(
        request_id=validated.request_id,
        user_id=validated.user_id,
    )
    return {
        "valid": True,
        "request_id": validated.request_id,
        "user_id": validated.user_id,
        "transaction_id": validated.transaction_id,
    }


@router.get("/status/{request_id}", summary="Get status of a request")
async def get_request_status(
    request_id: str,
    current_user: str = Depends(get_current_user),
    audit: AuditService = Depends(get_audit_service),
):
    trail = await audit.get_audit_trail(request_id)
    if not trail:
        raise ResourceNotFoundError("FraudRequest", request_id)
    entries = [e.model_dump() for e in trail]
    latest = entries[-1] if entries else {}
    return {
        "request_id": request_id,
        "entries_count": len(entries),
        "latest_event": latest.get("event_type"),
        "latest_timestamp": latest.get("timestamp"),
        "audit_trail": entries,
    }
