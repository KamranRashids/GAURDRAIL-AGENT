from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Dict, List, Optional

from src.config import settings
from src.domain.enums import AgentType, AuditEventType, DecisionType, PolicyType
from src.domain.models import (
    ExplainabilityReport,
    FraudRequest,
    FraudDecision,
    PolicyRule,
    ComplianceResult,
    AgentResult,
)
from src.ports.services import ExplainabilityService, AuditService

logger = logging.getLogger(__name__)

ExplanationDepth = int

SHALLOW: ExplanationDepth = 1
NORMAL: ExplanationDepth = 2
DEEP: ExplanationDepth = 3

CONTRIBUTING_FACTOR_WEIGHTS: Dict[str, float] = {
    "risk_score": 0.35,
    "confidence": 0.20,
    "policy_violations": 0.20,
    "anomalies": 0.15,
    "historical_pattern": 0.10,
}

AGENT_CONTRIBUTION_WEIGHTS: Dict[AgentType, float] = {
    AgentType.DEVICE: 0.15,
    AgentType.BEHAVIOR: 0.20,
    AgentType.BEHAVIORAL: 0.20,
    AgentType.NETWORK: 0.15,
    AgentType.TRANSACTION: 0.20,
    AgentType.COMPLIANCE: 0.10,
}


class ExplainabilityEngine(ExplainabilityService):
    def __init__(
        self,
        audit_service: Optional[AuditService] = None,
        explanation_depth: ExplanationDepth = NORMAL,
    ):
        self._audit_service = audit_service
        self._explanation_depth = explanation_depth

    async def generate_report(
        self,
        request: FraudRequest,
        decision: FraudDecision,
        agent_results: List[AgentResult],
        policies: List[PolicyRule],
        compliance_result: Optional[ComplianceResult] = None,
    ) -> ExplainabilityReport:
        reasons = await self._build_reasons(decision, agent_results, compliance_result)

        contributing_factors = await self._compute_contributing_factors(
            decision, agent_results, compliance_result
        )

        agent_contributions = await self._compute_agent_contributions(agent_results)

        policies_applied = await self._build_policies_applied(policies, compliance_result)

        technical_details = await self._build_technical_details(
            request, decision, agent_results, compliance_result
        )

        human_readable_summary = self._generate_human_readable_summary(
            decision, reasons, contributing_factors, agent_contributions
        )

        report = ExplainabilityReport(
            decision=decision.decision,
            risk_score=decision.risk_score,
            confidence=decision.confidence,
            reasons=reasons,
            contributing_factors=contributing_factors,
            policies_applied=policies_applied,
            agent_contributions={
                k: v for k, v in agent_contributions.items()
            },
            human_readable_summary=human_readable_summary,
            technical_details=technical_details,
        )

        if self._audit_service:
            from src.domain.models import AuditEntry
            await self._audit_service.log(
                AuditEntry(
                    event_type=AuditEventType.EXPLANATION_GENERATED,
                    request_id=request.request_id,
                    user_id=request.user_id,
                    action=f"Explanation generated: {decision.decision.value}",
                    details={
                        "decision": decision.decision.value,
                        "risk_score": decision.risk_score,
                        "confidence": decision.confidence,
                        "reasons_count": len(reasons),
                        "explanation_depth": self._explanation_depth,
                    },
                    decision=decision.decision,
                    risk_score=decision.risk_score,
                )
            )

        return report

    def summarize_decision(self, report: ExplainabilityReport) -> str:
        return report.human_readable_summary

    async def _build_reasons(
        self,
        decision: FraudDecision,
        agent_results: List[AgentResult],
        compliance_result: Optional[ComplianceResult] = None,
    ) -> List[str]:
        reasons: List[str] = []

        reasons.append(
            f"Decision: {decision.decision.value} | "
            f"Risk Score: {decision.risk_score:.2f} | "
            f"Confidence: {decision.confidence:.4f}"
        )

        if decision.decision == DecisionType.APPROVE:
            reasons.append("Risk score within acceptable threshold")
        elif decision.decision == DecisionType.BLOCK:
            reasons.append("Risk score exceeded block threshold")
        elif decision.decision == DecisionType.HUMAN_REVIEW:
            reasons.append("Risk score or confidence triggered human review requirement")
        elif decision.decision == DecisionType.REJECT:
            reasons.append("Request was rejected by governance policy")
        elif decision.decision == DecisionType.ESCALATE:
            reasons.append("Request was escalated for further investigation")

        if decision.confidence < settings.compliance_confidence_threshold:
            reasons.append(
                f"Low confidence ({decision.confidence:.4f}) triggered additional scrutiny"
            )

        if self._explanation_depth >= NORMAL:
            for result in agent_results:
                if result.anomalies:
                    reasons.extend(result.anomalies[:3])

            if decision.risk_score > 50:
                reasons.append(f"Elevated risk score of {decision.risk_score:.2f}")

        if self._explanation_depth >= DEEP:
            if compliance_result and compliance_result.violations:
                for v in compliance_result.violations:
                    reasons.append(
                        f"Policy violation: {v.policy_name} ({v.violation_type})"
                    )

            for result in agent_results:
                if result.error:
                    reasons.append(f"Agent error ({result.agent_type.value}): {result.error}")

        return reasons

    async def _compute_contributing_factors(
        self,
        decision: FraudDecision,
        agent_results: List[AgentResult],
        compliance_result: Optional[ComplianceResult] = None,
    ) -> Dict[str, float]:
        factors: Dict[str, float] = {}

        factors["risk_score_factor"] = round(
            (decision.risk_score / 100.0) * CONTRIBUTING_FACTOR_WEIGHTS["risk_score"], 4
        )

        factors["confidence_factor"] = round(
            decision.confidence * CONTRIBUTING_FACTOR_WEIGHTS["confidence"], 4
        )

        if compliance_result and compliance_result.violations:
            violation_impact = min(
                len(compliance_result.violations) * 0.05,
                CONTRIBUTING_FACTOR_WEIGHTS["policy_violations"],
            )
            factors["policy_violation_factor"] = round(violation_impact, 4)

        anomaly_count = sum(len(r.anomalies) for r in agent_results)
        if anomaly_count > 0:
            anomaly_impact = min(
                anomaly_count * 0.03,
                CONTRIBUTING_FACTOR_WEIGHTS["anomalies"],
            )
            factors["anomaly_factor"] = round(anomaly_impact, 4)

        total = sum(factors.values())
        if total > 0:
            factors["_total"] = round(total, 4)

        return factors

    async def _compute_agent_contributions(
        self,
        agent_results: List[AgentResult],
    ) -> Dict[AgentType, float]:
        contributions: Dict[AgentType, float] = {}

        for result in agent_results:
            weight = AGENT_CONTRIBUTION_WEIGHTS.get(result.agent_type, 0.1)
            if result.score is not None:
                contribution = weight * (result.score.score / 100.0)
            else:
                contribution = weight * 0.5

            if result.error:
                contribution *= 0.5
            if result.confidence < 0.5:
                contribution *= result.confidence

            contributions[result.agent_type] = round(contribution, 4)

        total = sum(contributions.values())
        if total > 0:
            for agent_type in contributions:
                contributions[agent_type] = round(contributions[agent_type] / total, 4)

        return contributions

    async def _build_policies_applied(
        self,
        policies: List[PolicyRule],
        compliance_result: Optional[ComplianceResult] = None,
    ) -> List[Dict[str, Any]]:
        applied: List[Dict[str, Any]] = []

        for policy in policies:
            entry: Dict[str, Any] = {
                "policy_id": policy.policy_id,
                "name": policy.name,
                "description": policy.description,
                "type": policy.policy_type.value,
                "version": policy.version,
                "jurisdiction": policy.jurisdiction,
                "regulation": policy.regulation,
                "priority": policy.priority,
                "status": policy.status.value,
            }

            if compliance_result:
                entry["triggered"] = any(
                    v.policy_id == policy.policy_id
                    for v in compliance_result.violations
                )
                triggered_violations = [
                    v for v in compliance_result.violations
                    if v.policy_id == policy.policy_id
                ]
                if triggered_violations:
                    entry["violations"] = [
                        {
                            "type": v.violation_type,
                            "severity": v.severity.value,
                            "description": v.description,
                            "remediation": v.remediation,
                        }
                        for v in triggered_violations
                    ]
            else:
                entry["triggered"] = False

            applied.append(entry)

        return applied

    async def _build_technical_details(
        self,
        request: FraudRequest,
        decision: FraudDecision,
        agent_results: List[AgentResult],
        compliance_result: Optional[ComplianceResult] = None,
    ) -> Dict[str, Any]:
        details: Dict[str, Any] = {
            "request_id": request.request_id,
            "user_id": request.user_id,
            "explanation_depth": self._explanation_depth,
            "generated_at": datetime.utcnow().isoformat(),
        }

        if self._explanation_depth >= NORMAL:
            details["agent_details"] = [
                {
                    "agent_type": r.agent_type.value,
                    "agent_id": r.agent_id,
                    "score": r.score.score if r.score else None,
                    "confidence": r.confidence,
                    "anomalies": r.anomalies[:5],
                    "error": r.error,
                }
                for r in agent_results
            ]

        if self._explanation_depth >= DEEP and compliance_result:
            details["compliance_details"] = {
                "compliant": compliance_result.compliant,
                "status": compliance_result.compliance_status.value,
                "requires_human_review": compliance_result.requires_human_review,
                "escalation_reason": (
                    compliance_result.escalation_reason.value
                    if compliance_result.escalation_reason
                    else None
                ),
            }

        if decision.decision in (DecisionType.BLOCK, DecisionType.REJECT):
            details["rejection_details"] = {
                "reason": f"Decision: {decision.decision.value}",
                "risk_score": decision.risk_score,
                "confidence": decision.confidence,
            }

        return details

    def _generate_human_readable_summary(
        self,
        decision: FraudDecision,
        reasons: List[str],
        contributing_factors: Dict[str, float],
        agent_contributions: Dict[AgentType, float],
    ) -> str:
        lines: List[str] = []

        decision_label = {
            DecisionType.APPROVE: "approved",
            DecisionType.REJECT: "rejected",
            DecisionType.BLOCK: "blocked",
            DecisionType.ESCALATE: "escalated",
            DecisionType.MODIFY: "modified",
            DecisionType.REDACT: "redacted",
            DecisionType.HUMAN_REVIEW: "sent for human review",
            DecisionType.PENDING: "pending",
        }

        action = decision_label.get(decision.decision, decision.decision.value.lower())
        lines.append(
            f"This transaction was {action} with a risk score of "
            f"{decision.risk_score:.1f} and confidence of {decision.confidence:.1%}."
        )

        if reasons:
            top_reason = next(
                (r for r in reasons if not r.startswith("Decision:")),
                reasons[0],
            )
            lines.append(f"Key reason: {top_reason}")

        if agent_contributions:
            top_agent = max(agent_contributions, key=agent_contributions.get)
            top_val = agent_contributions[top_agent]
            lines.append(
                f"The {top_agent.value.lower()} agent had the highest "
                f"contribution ({top_val:.1%}) to the overall assessment."
            )

        if decision.requires_human_review:
            lines.append(
                "This case requires manual review by a human analyst before "
                "a final decision can be made."
            )

        return " ".join(lines)
