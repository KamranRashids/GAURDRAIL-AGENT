from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.config import settings
from src.domain.enums import (
    AuditEventType,
    ComplianceStatus,
    DecisionType,
    EscalationReason,
    PolicyType,
    RiskLevel,
)
from src.domain.exceptions import ComplianceViolationError
from src.domain.models import (
    ComplianceResult,
    ComplianceViolation,
    FraudRequest,
    FraudScore,
    PolicyRule,
)
from src.ports.services import ComplianceService, AuditService

logger = logging.getLogger(__name__)


class ComplianceEngine(ComplianceService):
    def __init__(
        self,
        audit_service: Optional[AuditService] = None,
        approve_threshold: Optional[float] = None,
        review_threshold: Optional[float] = None,
        block_threshold: Optional[float] = None,
        min_confidence_for_auto: Optional[float] = None,
        confidence_threshold: Optional[float] = None,
    ):
        self._audit_service = audit_service
        self._approve_threshold = approve_threshold or settings.compliance_risk_threshold_approve
        self._review_threshold = review_threshold or settings.compliance_risk_threshold_review
        self._block_threshold = block_threshold or settings.compliance_risk_threshold_block
        self._min_confidence_for_auto = min_confidence_for_auto or settings.compliance_min_confidence_for_auto
        self._confidence_threshold = confidence_threshold or settings.compliance_confidence_threshold

    async def check_compliance(
        self,
        request: FraudRequest,
        risk_score: FraudScore,
        policies: List[PolicyRule],
    ) -> ComplianceResult:
        triggered_policies: List[PolicyRule] = []
        violations: List[ComplianceViolation] = []

        active_policies = [p for p in policies if p.is_active]
        sorted_policies = sorted(active_policies, key=lambda p: p.priority, reverse=True)

        context = self._build_context(request, risk_score)

        for policy in sorted_policies:
            try:
                triggered = await self._evaluate_single_policy(policy, context)
                if triggered:
                    triggered_policies.append(policy)
                    if policy.actions.get("violation_type"):
                        violations.append(
                            ComplianceViolation(
                                policy_id=policy.policy_id,
                                policy_name=policy.name,
                                violation_type=policy.actions["violation_type"],
                                severity=policy.actions.get("severity", RiskLevel.MEDIUM),
                                description=policy.description,
                                remediation=policy.actions.get("remediation"),
                            )
                        )
            except Exception:
                logger.exception("Policy evaluation failed for %s", policy.policy_id)

        conflicts = self._detect_policy_conflicts(triggered_policies)
        if conflicts:
            logger.warning("Policy conflicts detected: %s", conflicts)
            resolution = self._resolve_conflicts(triggered_policies, violations)
            triggered_policies = resolution["policies"]
            violations = resolution["violations"]

        decision = self._make_governance_decision(risk_score, violations, triggered_policies)

        is_compliant = decision in (DecisionType.APPROVE, DecisionType.MODIFY)
        compliance_status = (
            ComplianceStatus.COMPLIANT
            if is_compliant
            else ComplianceStatus.VIOLATION if decision == DecisionType.BLOCK
            else ComplianceStatus.PENDING_REVIEW
        )

        result = ComplianceResult(
            compliant=is_compliant,
            decision=decision,
            compliance_status=compliance_status,
            triggered_policies=triggered_policies,
            violations=violations,
            risk_score=risk_score,
            confidence=risk_score.confidence,
            requires_human_review=decision == DecisionType.HUMAN_REVIEW,
            escalation_reason=self._determine_escalation_reason(decision, risk_score, violations),
        )

        if self._audit_service:
            from src.domain.models import AuditEntry
            await self._audit_service.log(
                AuditEntry(
                    event_type=AuditEventType.COMPLIANCE_CHECKED,
                    request_id=request.request_id,
                    user_id=request.user_id,
                    action=f"Compliance check: {decision.value}",
                    details={
                        "risk_score": risk_score.score,
                        "confidence": risk_score.confidence,
                        "violations": [v.violation_type for v in violations],
                        "triggered_policies": [p.policy_id for p in triggered_policies],
                        "decision": decision.value,
                    },
                    decision=decision,
                    risk_score=risk_score.score,
                    compliance_status=compliance_status,
                )
            )

        return result

    async def evaluate_decision(
        self,
        request: FraudRequest,
        risk_score: FraudScore,
        agent_results: List,
    ) -> FraudDecision:
        from src.domain.models import FraudDecision

        decision = self._make_governance_decision(risk_score, [], [])
        requires_review = decision == DecisionType.HUMAN_REVIEW

        return FraudDecision(
            decision=decision,
            risk_score=risk_score.score,
            confidence=risk_score.confidence,
            requires_human_review=requires_review,
        )

    async def validate_output(self, response: FraudResponse) -> ComplianceResult:
        from src.domain.models import FraudResponse, FraudScore

        if response.compliance_result:
            return response.compliance_result

        return ComplianceResult(
            compliant=True,
            decision=response.decision.decision,
            compliance_status=ComplianceStatus.COMPLIANT,
            risk_score=FraudScore(
                score=response.decision.risk_score,
                confidence=response.decision.confidence,
                risk_level=RiskLevel.LOW,
            ),
        )

    def _build_context(
        self, request: FraudRequest, risk_score: FraudScore
    ) -> Dict[str, Any]:
        return {
            "request_id": request.request_id,
            "user_id": request.user_id,
            "session_id": request.session_id,
            "transaction_id": request.transaction_id,
            "amount": request.amount,
            "currency": request.currency,
            "ip_address": request.ip_address,
            "device_id": request.device_id,
            "transaction_type": request.transaction_type,
            "merchant_id": request.merchant_id,
            "payment_method": request.payment_method,
            "risk_score": risk_score.score,
            "risk_level": risk_score.risk_level.value,
            "confidence": risk_score.confidence,
            "risk_factors": risk_score.factors,
            "metadata": request.metadata,
            "source": request.source,
        }

    async def _evaluate_single_policy(
        self, policy: PolicyRule, context: Dict[str, Any]
    ) -> bool:
        conditions = policy.conditions
        if not conditions:
            return False

        results: List[bool] = []
        condition_logic = conditions.get("logic", "AND")

        for key, expected in conditions.get("rules", {}).items():
            actual = context.get(key)
            if isinstance(expected, dict):
                if "min" in expected and "max" in expected:
                    op = "range"
                elif "min" in expected:
                    op = "gte"
                elif "max" in expected:
                    op = "lte"
                elif "in" in expected:
                    op = "in"
                elif "not_in" in expected:
                    op = "not_in"
                elif "eq" in expected:
                    op = "eq"
                elif "neq" in expected:
                    op = "neq"
                else:
                    op = "eq"
                    expected = expected.get("eq", expected)
            else:
                op = "eq"

            matched = self._match_condition(key, actual, op, expected)
            results.append(matched)

        if not results:
            return False

        if condition_logic == "OR":
            return any(results)
        return all(results)

    def _match_condition(
        self,
        key: str,
        actual: Any,
        operator: str,
        expected: Any,
    ) -> bool:
        if actual is None:
            return False

        if operator == "eq":
            return actual == expected
        elif operator == "neq":
            return actual != expected
        elif operator == "gte":
            if isinstance(expected, dict):
                return actual >= expected.get("min", 0)
            return actual >= expected
        elif operator == "lte":
            if isinstance(expected, dict):
                return actual <= expected.get("max", float("inf"))
            return actual <= expected
        elif operator == "range":
            return expected.get("min", 0) <= actual <= expected.get("max", float("inf"))
        elif operator == "in":
            return actual in expected
        elif operator == "not_in":
            return actual not in expected
        elif operator == "contains":
            return str(expected).lower() in str(actual).lower()
        return False

    def _make_governance_decision(
        self,
        risk_score: FraudScore,
        violations: List[ComplianceViolation],
        triggered_policies: List[PolicyRule],
    ) -> DecisionType:
        if risk_score.score >= self._block_threshold:
            return DecisionType.BLOCK

        if risk_score.score >= self._approve_threshold:
            if risk_score.score > self._review_threshold:
                return DecisionType.HUMAN_REVIEW
            return DecisionType.HUMAN_REVIEW

        if risk_score.confidence < self._confidence_threshold:
            return DecisionType.HUMAN_REVIEW

        for violation in violations:
            if violation.severity in (RiskLevel.HIGH, RiskLevel.CRITICAL):
                if risk_score.score >= self._approve_threshold * 0.8:
                    return DecisionType.BLOCK

        has_block_policies = any(
            p.actions.get("decision") == DecisionType.BLOCK.value
            for p in triggered_policies
        )
        if has_block_policies:
            return DecisionType.BLOCK

        return DecisionType.APPROVE

    def _determine_escalation_reason(
        self,
        decision: DecisionType,
        risk_score: FraudScore,
        violations: List[ComplianceViolation],
    ) -> Optional[EscalationReason]:
        if risk_score.score >= self._block_threshold:
            return EscalationReason.HIGH_RISK
        if risk_score.confidence < self._confidence_threshold:
            return EscalationReason.LOW_CONFIDENCE
        if violations:
            return EscalationReason.POLICY_CONFLICT
        if decision == DecisionType.HUMAN_REVIEW:
            return EscalationReason.HUMAN_REVIEW_REQUIRED
        return None

    def _detect_policy_conflicts(
        self, policies: List[PolicyRule]
    ) -> List[Dict[str, Any]]:
        conflicts: List[Dict[str, Any]] = []
        for i, p1 in enumerate(policies):
            for p2 in policies[i + 1:]:
                d1 = p1.actions.get("decision")
                d2 = p2.actions.get("decision")
                if d1 and d2 and d1 != d2:
                    conflicts.append({
                        "policy_a": p1.policy_id,
                        "policy_b": p2.policy_id,
                        "decision_a": d1,
                        "decision_b": d2,
                        "type": "DECISION_CONFLICT",
                    })
                if p1.jurisdiction and p2.jurisdiction and p1.jurisdiction != p2.jurisdiction:
                    if self._has_overlapping_scope(p1, p2):
                        conflicts.append({
                            "policy_a": p1.policy_id,
                            "policy_b": p2.policy_id,
                            "type": "JURISDICTION_CONFLICT",
                        })
        return conflicts

    def _has_overlapping_scope(self, p1: PolicyRule, p2: PolicyRule) -> bool:
        p1_type = p1.policy_type
        p2_type = p2.policy_type
        if p1_type == p2_type:
            return True
        overlapping = {PolicyType.REGULATORY, PolicyType.COMPLIANCE, PolicyType.GOVERNANCE}
        return p1_type in overlapping and p2_type in overlapping

    def _resolve_conflicts(
        self,
        policies: List[PolicyRule],
        violations: List[ComplianceViolation],
    ) -> Dict[str, Any]:
        sorted_policies = sorted(policies, key=lambda p: (p.priority, p.version), reverse=True)

        seen_ids = set()
        deduped = []
        for p in sorted_policies:
            if p.policy_id not in seen_ids:
                seen_ids.add(p.policy_id)
                deduped.append(p)

        return {"policies": deduped, "violations": violations}
