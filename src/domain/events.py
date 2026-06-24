from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from src.domain.enums import (
    AgentType,
    DecisionType,
    GuardrailAction,
    AuditEventType,
    EscalationReason,
    RiskLevel,
)


class DomainEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    event_type: str
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    correlation_id: Optional[str] = None
    source: str = "system"
    data: Dict[str, Any] = Field(default_factory=dict)


class FraudRequestReceived(DomainEvent):
    event_type: str = "fraud.request.received"
    request_id: str = ""
    user_id: str = ""


class AgentDecisionMade(DomainEvent):
    event_type: str = "agent.decision.made"
    request_id: str = ""
    agent_type: AgentType = AgentType.ORCHESTRATOR
    decision: Optional[DecisionType] = None
    risk_score: Optional[float] = None


class GuardrailTriggered(DomainEvent):
    event_type: str = "guardrail.triggered"
    request_id: str = ""
    guardrail_type: str = ""
    action: GuardrailAction = GuardrailAction.ALLOW
    violations: List[str] = Field(default_factory=list)


class ComplianceDecisionMade(DomainEvent):
    event_type: str = "compliance.decision.made"
    request_id: str = ""
    decision: DecisionType = DecisionType.PENDING
    compliant: bool = True
    risk_score: float = 0.0


class HumanReviewRequired(DomainEvent):
    event_type: str = "human.review.required"
    request_id: str = ""
    case_id: str = ""
    reason: EscalationReason = EscalationReason.HIGH_RISK


class EscalationRaised(DomainEvent):
    event_type: str = "escalation.raised"
    request_id: str = ""
    escalation_id: str = ""
    reason: EscalationReason = EscalationReason.HIGH_RISK
    severity: RiskLevel = RiskLevel.HIGH


class PolicyViolationDetected(DomainEvent):
    event_type: str = "policy.violation.detected"
    request_id: str = ""
    policy_id: str = ""
    policy_name: str = ""
    severity: RiskLevel = RiskLevel.MEDIUM


class FairnessIssueDetected(DomainEvent):
    event_type: str = "fairness.issue.detected"
    request_id: str = ""
    bias_score: float = 0.0
    protected_attribute: str = ""


class AuditLogged(DomainEvent):
    event_type: str = "audit.logged"
    entry_id: str = ""
    audit_event_type: AuditEventType = AuditEventType.REQUEST_RECEIVED
