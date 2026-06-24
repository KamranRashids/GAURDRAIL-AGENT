from __future__ import annotations

import logging
import time
import uuid
from typing import Any, Dict, List, Optional

from src.agents.base_agent import BaseAgent
from src.config import settings
from src.domain.enums import (
    AgentType,
    AuditEventType,
    ComplianceStatus,
    DecisionType,
    EscalationReason,
    GuardrailAction,
    InjectionType,
    PolicyType,
    ReviewStatus,
    RiskLevel,
)
from src.domain.exceptions import (
    ComplianceViolationError,
    GuardrailViolationError,
    PrivacyViolationError,
)
from src.domain.models import (
    AgentResult,
    AuditEntry,
    ComplianceResult,
    ComplianceViolation,
    EscalationRecord,
    ExplainabilityReport,
    FairnessReport,
    FraudDecision,
    FraudRequest,
    FraudResponse,
    FraudScore,
    GuardrailResult,
    HumanReviewCase,
    PolicyRule,
    PrivacyReport,
)
from src.ports.services import (
    AuditService,
    ComplianceService,
    ExplainabilityService,
    FairnessService,
    HumanReviewService,
    MonitoringService,
    PolicyService,
)
from src.services.guardrails.input_guardrail import InputGuardrailServiceImpl
from src.services.guardrails.output_guardrail import OutputGuardrailServiceImpl
from src.services.guardrails.privacy_guardrail import PrivacyGuardrailServiceImpl
from src.services.compliance.compliance_engine import ComplianceEngine
from src.services.compliance.fairness_service import FairnessService
from src.services.compliance.explainability_engine import ExplainabilityEngine
from src.services.compliance.human_review_service import HumanReviewService
from src.services.policy.policy_engine import PolicyEngine
from src.services.policy.policy_rag import PolicyRAGService

logger = logging.getLogger(__name__)


class ComplianceAgent(BaseAgent):
    agent_name: str = "compliance_guardrail"
    agent_type: AgentType = AgentType.COMPLIANCE

    def __init__(
        self,
        input_guardrail: Optional[InputGuardrailServiceImpl] = None,
        output_guardrail: Optional[OutputGuardrailServiceImpl] = None,
        privacy_guardrail: Optional[PrivacyGuardrailServiceImpl] = None,
        compliance_engine: Optional[ComplianceEngine] = None,
        policy_engine: Optional[PolicyEngine] = None,
        policy_rag: Optional[PolicyRAGService] = None,
        fairness_service: Optional[FairnessService] = None,
        explainability_engine: Optional[ExplainabilityEngine] = None,
        human_review_service: Optional[HumanReviewService] = None,
        audit_service: Optional[AuditService] = None,
        metrics_service: Optional[MonitoringService] = None,
        agent_id: Optional[str] = None,
    ):
        super().__init__(agent_id)
        self._input_guardrail = input_guardrail or InputGuardrailServiceImpl()
        self._output_guardrail = output_guardrail or OutputGuardrailServiceImpl()
        self._privacy_guardrail = privacy_guardrail or PrivacyGuardrailServiceImpl()
        self._compliance_engine = compliance_engine
        self._policy_engine = policy_engine
        self._policy_rag = policy_rag
        self._fairness_service = fairness_service
        self._explainability_engine = explainability_engine
        self._human_review_service = human_review_service
        self._audit_service = audit_service
        self._metrics_service = metrics_service

    async def _process_impl(
        self, request: FraudRequest, context: Dict[str, Any]
    ) -> AgentResult:
        start_time = time.monotonic()
        findings: Dict[str, Any] = {}
        anomalies: List[str] = []
        guardrail_results: List[GuardrailResult] = []
        agent_results: List[AgentResult] = context.get("agent_results", [])
        risk_score: Optional[FraudScore] = context.get("risk_score")
        orchestrator_decision: Optional[FraudDecision] = context.get("orchestrator_decision")

        input_result = await self.run_input_guardrails(request)
        guardrail_results.append(input_result)
        findings["input_guardrail"] = input_result.model_dump()

        if input_result.action in (GuardrailAction.REJECT, GuardrailAction.QUARANTINE):
            decision = FraudDecision(
                decision=DecisionType.REJECT,
                risk_score=0.0,
                confidence=1.0,
                explanation=ExplainabilityReport(
                    decision=DecisionType.REJECT,
                    risk_score=0.0,
                    confidence=1.0,
                    reasons=input_result.violations,
                    human_readable_summary="Request rejected by input guardrail",
                ),
            )
            if input_result.injection_type != InjectionType.NONE:
                anomalies.append(f"Input guardrail blocked: {input_result.injection_type.value}")
            elapsed = round((time.monotonic() - start_time) * 1000, 2)
            return AgentResult(
                agent_type=self.agent_type,
                agent_id=self._agent_id,
                score=FraudScore(
                    score=0.0, confidence=1.0, risk_level=RiskLevel.LOW
                ),
                findings={"decision": decision.decision.value, "guardrail_results": [r.model_dump() for r in guardrail_results]},
                anomalies=anomalies,
                execution_time_ms=elapsed,
            )

        privacy_report = await self._privacy_guardrail.process(
            request.raw_input, GuardrailAction.MODIFY
        )
        findings["privacy_report"] = privacy_report.model_dump()
        if privacy_report.total_pii_found > 0:
            anomalies.append(f"PII detected: {privacy_report.total_pii_found} entities")

        policies = await self.retrieve_policies(request)
        findings["policies_retrieved"] = len(policies)
        findings["policy_ids"] = [p.policy_id for p in policies]

        compliance_result = None
        if self._compliance_engine and risk_score:
            compliance_result = await self._compliance_engine.check_compliance(
                request, risk_score, policies
            )
            findings["compliance_result"] = compliance_result.model_dump()

            if compliance_result.violations:
                for v in compliance_result.violations:
                    anomalies.append(f"Policy violation: {v.policy_name} ({v.violation_type})")

        fairness_report = None
        if self._fairness_service:
            temp_decision = FraudDecision(
                decision=compliance_result.decision if compliance_result else DecisionType.PENDING,
                risk_score=risk_score.score if risk_score else 0.0,
                confidence=risk_score.confidence if risk_score else 0.0,
                explanation=ExplainabilityReport(
                    decision=compliance_result.decision if compliance_result else DecisionType.PENDING,
                    risk_score=risk_score.score if risk_score else 0.0,
                    confidence=risk_score.confidence if risk_score else 0.0,
                ),
            )
            fairness_report = await self._fairness_service.evaluate_bias(
                request, temp_decision, agent_results
            )
            findings["fairness_report"] = fairness_report.model_dump()
            if fairness_report.bias_detected:
                anomalies.append(f"Bias detected: score={fairness_report.bias_score:.4f}")
            if fairness_report.escalated:
                anomalies.append("Fairness issue escalated")

        governance_decision = await self.make_governance_decision(
            request,
            risk_score or FraudScore(score=0.0, confidence=0.0, risk_level=RiskLevel.LOW),
            compliance_result or ComplianceResult(
                compliant=True,
                decision=DecisionType.APPROVE,
                compliance_status=ComplianceStatus.COMPLIANT,
                risk_score=risk_score or FraudScore(score=0.0, confidence=0.0, risk_level=RiskLevel.LOW),
            ),
            fairness_report or FairnessReport(request_id=request.request_id),
        )
        findings["governance_decision"] = governance_decision.model_dump()

        review_case_id = None
        if governance_decision.requires_human_review and self._human_review_service:
            case = await self._human_review_service.create_case(
                request=request,
                reason=(
                    compliance_result.escalation_reason.value
                    if compliance_result and compliance_result.escalation_reason
                    else EscalationReason.HIGH_RISK.value
                ),
                details={
                    "risk_score": risk_score.score if risk_score else 0.0,
                    "confidence": risk_score.confidence if risk_score else 0.0,
                    "governance_decision": governance_decision.decision.value,
                    "triggered_policies": [p.policy_id for p in (compliance_result.triggered_policies if compliance_result else [])],
                    "violations": [v.model_dump() for v in (compliance_result.violations if compliance_result else [])],
                },
            )
            review_case_id = case.case_id
            findings["review_case_id"] = review_case_id
            anomalies.append(f"Human review required: case {review_case_id}")

        explanation = None
        if self._explainability_engine:
            explanation = await self._explainability_engine.generate_report(
                request=request,
                decision=governance_decision,
                agent_results=agent_results,
                policies=policies,
                compliance_result=compliance_result,
            )
            findings["explanation"] = explanation.model_dump()

        governance_decision.explanation = explanation or ExplainabilityReport(
            decision=governance_decision.decision,
            risk_score=governance_decision.risk_score,
            confidence=governance_decision.confidence,
            reasons=anomalies,
        )
        governance_decision.review_case_id = review_case_id

        if self._audit_service:
            await self._audit_service.log_decision_made(
                request_id=request.request_id,
                decision=governance_decision.decision,
                risk_score=governance_decision.risk_score,
                details={
                    "governance": governance_decision.model_dump(),
                    "agent": self._agent_id,
                },
            )
            if review_case_id:
                await self._audit_service.log_human_review_created(
                    request_id=request.request_id,
                    case_id=review_case_id,
                )

        if self._metrics_service:
            await self._metrics_service.record_decision(governance_decision)
            if input_result.action != GuardrailAction.ALLOW:
                await self._metrics_service.record_guardrail_event(input_result)
            if fairness_report and fairness_report.bias_detected:
                await self._metrics_service.record_error(
                    "fairness_bias", f"Bias detected: {fairness_report.bias_score}"
                )

        elapsed = round((time.monotonic() - start_time) * 1000, 2)
        return AgentResult(
            agent_type=self.agent_type,
            agent_id=self._agent_id,
            score=FraudScore(
                score=governance_decision.risk_score,
                confidence=governance_decision.confidence,
                risk_level=RiskLevel.HIGH if governance_decision.risk_score >= 70 else RiskLevel.MEDIUM if governance_decision.risk_score >= 40 else RiskLevel.LOW,
            ),
            findings=findings,
            anomalies=anomalies,
            confidence=governance_decision.confidence,
            execution_time_ms=elapsed,
        )

    async def run_input_guardrails(self, request: FraudRequest) -> GuardrailResult:
        combined = await self._input_guardrail.check_all(request.raw_input)
        if self._audit_service:
            await self._audit_service.log_guardrail_triggered(
                request_id=request.request_id,
                guardrail_type="input",
                violations=combined.violations,
                risk_score=combined.risk_score,
                details={
                    "action": combined.action.value,
                    "injection_type": combined.injection_type.value,
                },
            )
        return combined

    async def retrieve_policies(self, request: FraudRequest) -> List[PolicyRule]:
        context = {
            "user_id": request.user_id,
            "transaction_id": request.transaction_id,
            "amount": request.amount,
            "currency": request.currency,
            "transaction_type": request.transaction_type,
            "payment_method": request.payment_method,
            "merchant_id": request.merchant_id,
            "device_id": request.device_id,
            "ip_address": request.ip_address,
            "source": request.source,
            "risk_level": "unknown",
        }

        all_policies: List[PolicyRule] = []

        if self._policy_rag:
            try:
                rag_policies = await self._policy_rag.search_policies(context, top_k=settings.policy_rag_top_k)
                all_policies.extend(rag_policies)
            except Exception as e:
                logger.warning("RAG policy search failed, falling back: %s", e)

        if self._policy_engine:
            try:
                engine_policies = await self._policy_engine.get_relevant_policies(context)
                existing_ids = {p.policy_id for p in all_policies}
                for p in engine_policies:
                    if p.policy_id not in existing_ids:
                        all_policies.append(p)
                        existing_ids.add(p.policy_id)
            except Exception as e:
                logger.warning("Policy engine retrieval failed: %s", e)

        if self._audit_service:
            await self._audit_service.log_policy_retrieved(
                request_id=request.request_id,
                policies=[p.policy_id for p in all_policies],
                details={"count": len(all_policies), "sources": ["rag", "engine"]},
            )

        return all_policies

    async def check_compliance(
        self,
        request: FraudRequest,
        risk_score: FraudScore,
        policies: List[PolicyRule],
    ) -> ComplianceResult:
        if self._compliance_engine:
            return await self._compliance_engine.check_compliance(request, risk_score, policies)
        return ComplianceResult(
            compliant=True,
            decision=DecisionType.APPROVE,
            compliance_status=ComplianceStatus.COMPLIANT,
            risk_score=risk_score,
        )

    async def check_fairness(
        self,
        request: FraudRequest,
        decision: FraudDecision,
        agent_results: List[AgentResult],
    ) -> FairnessReport:
        if self._fairness_service:
            return await self._fairness_service.evaluate_bias(request, decision, agent_results)
        return FairnessReport(request_id=request.request_id)

    async def generate_explanation(
        self,
        request: FraudRequest,
        decision: FraudDecision,
        agent_results: List[AgentResult],
        policies: List[PolicyRule],
    ) -> ExplainabilityReport:
        if self._explainability_engine:
            return await self._explainability_engine.generate_report(
                request=request,
                decision=decision,
                agent_results=agent_results,
                policies=policies,
            )
        return ExplainabilityReport(
            decision=decision.decision,
            risk_score=decision.risk_score,
            confidence=decision.confidence,
            reasons=["No explainability engine configured"],
        )

    async def run_output_guardrails(self, response: FraudResponse) -> GuardrailResult:
        output_text = response.model_dump_json()
        result = await self._output_guardrail.validate_all(output_text)
        if self._audit_service:
            await self._audit_service.log_guardrail_triggered(
                request_id=response.request_id,
                guardrail_type="output",
                violations=result.violations,
                risk_score=result.risk_score,
                details={"action": result.action.value},
            )
        return result

    async def make_governance_decision(
        self,
        request: FraudRequest,
        risk_score: FraudScore,
        compliance_result: ComplianceResult,
        fairness_report: FairnessReport,
    ) -> FraudDecision:
        reasons: List[str] = []
        decision = DecisionType.APPROVE
        requires_review = False

        if compliance_result.decision == DecisionType.BLOCK:
            decision = DecisionType.BLOCK
            reasons.append(f"Risk score {risk_score.score} exceeds block threshold")
        elif compliance_result.decision == DecisionType.REJECT:
            decision = DecisionType.REJECT
            reasons.append("Compliance check rejected the request")
        elif compliance_result.decision == DecisionType.HUMAN_REVIEW:
            requires_review = True
            decision = DecisionType.HUMAN_REVIEW
            reasons.append("Compliance check requires human review")
        elif risk_score.score >= settings.compliance_risk_threshold_block:
            decision = DecisionType.BLOCK
            reasons.append(f"Risk score {risk_score.score} >= block threshold {settings.compliance_risk_threshold_block}")
        elif risk_score.score > settings.compliance_risk_threshold_review:
            requires_review = True
            decision = DecisionType.HUMAN_REVIEW
            reasons.append(f"Risk score {risk_score.score} in review range")
        elif risk_score.score >= settings.compliance_risk_threshold_approve:
            requires_review = True
            decision = DecisionType.HUMAN_REVIEW
            reasons.append(f"Risk score {risk_score.score} >= approve threshold, requiring review")
        elif risk_score.confidence < settings.compliance_confidence_threshold:
            requires_review = True
            decision = DecisionType.HUMAN_REVIEW
            reasons.append(f"Confidence {risk_score.confidence} below threshold {settings.compliance_confidence_threshold}")
        else:
            decision = DecisionType.APPROVE
            reasons.append(f"Risk score {risk_score.score} below all thresholds")

        if fairness_report.bias_detected and not requires_review:
            if fairness_report.bias_score > settings.fairness_bias_threshold * 2:
                requires_review = True
                decision = DecisionType.HUMAN_REVIEW
                reasons.append(f"High bias detected: {fairness_report.bias_score:.4f}")

        if fairness_report.escalated and decision != DecisionType.BLOCK:
            requires_review = True
            decision = DecisionType.ESCALATE
            reasons.append("Fairness issue escalated for review")

        for violation in compliance_result.violations:
            if violation.severity in (RiskLevel.HIGH, RiskLevel.CRITICAL):
                reasons.append(f"Severe violation: {violation.violation_type} ({violation.policy_name})")

        return FraudDecision(
            decision=decision,
            risk_score=risk_score.score,
            confidence=risk_score.confidence,
            requires_human_review=requires_review,
            explanation=ExplainabilityReport(
                decision=decision,
                risk_score=risk_score.score,
                confidence=risk_score.confidence,
                reasons=reasons,
                human_readable_summary=f"Decision: {decision.value}. " + " ".join(reasons[:3]),
            ),
        )
