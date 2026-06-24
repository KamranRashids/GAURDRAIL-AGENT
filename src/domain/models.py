from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, field_validator, model_validator

from src.domain.enums import (
    RiskLevel,
    DecisionType,
    GuardrailAction,
    AgentType,
    ReviewStatus,
    ReviewerAction,
    PolicyType,
    PolicyStatus,
    AuditEventType,
    EscalationReason,
    ComplianceStatus,
    PrivacyClassification,
    InjectionType,
)


class FraudScore(BaseModel):
    score: float = Field(ge=0.0, le=100.0)
    confidence: float = Field(ge=0.0, le=1.0)
    risk_level: RiskLevel
    factors: Dict[str, float] = Field(default_factory=dict)
    explanations: List[str] = Field(default_factory=list)

    @field_validator("score")
    @classmethod
    def validate_score(cls, v: float) -> float:
        return round(v, 2)

    @field_validator("confidence")
    @classmethod
    def validate_confidence(cls, v: float) -> float:
        return round(v, 4)


class FraudRequest(BaseModel):
    request_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    user_id: str
    session_id: str
    transaction_id: Optional[str] = None
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    device_id: Optional[str] = None
    amount: Optional[float] = None
    currency: Optional[str] = None
    transaction_type: Optional[str] = None
    merchant_id: Optional[str] = None
    payment_method: Optional[str] = None
    billing_address: Optional[str] = None
    shipping_address: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
    raw_input: str = ""
    source: str = "api"

    @field_validator("amount")
    @classmethod
    def validate_amount(cls, v: Optional[float]) -> Optional[float]:
        if v is not None and v < 0:
            raise ValueError("Amount cannot be negative")
        return v


class AgentResult(BaseModel):
    agent_type: AgentType
    agent_id: str
    score: Optional[FraudScore] = None
    findings: Dict[str, Any] = Field(default_factory=dict)
    anomalies: List[str] = Field(default_factory=list)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    execution_time_ms: float = Field(default=0.0, ge=0.0)
    raw_output: str = ""
    metadata: Dict[str, Any] = Field(default_factory=dict)
    error: Optional[str] = None


class GuardrailResult(BaseModel):
    action: GuardrailAction
    passed: bool
    violations: List[str] = Field(default_factory=list)
    injection_type: InjectionType = InjectionType.NONE
    risk_score: float = Field(default=0.0, ge=0.0, le=1.0)
    modified_input: Optional[str] = None
    redacted_fields: List[str] = Field(default_factory=list)
    detected_secrets: List[str] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class PrivacyReport(BaseModel):
    classified_entities: Dict[PrivacyClassification, List[str]] = Field(default_factory=dict)
    total_pii_found: int = 0
    redacted_fields: List[str] = Field(default_factory=list)
    masked_fields: List[str] = Field(default_factory=list)
    hashed_fields: List[str] = Field(default_factory=list)
    action_taken: GuardrailAction = GuardrailAction.ALLOW
    pii_risk_score: float = Field(default=0.0, ge=0.0, le=1.0)


class PolicyRule(BaseModel):
    policy_id: str
    policy_type: PolicyType
    name: str
    description: str
    version: str = "1.0.0"
    status: PolicyStatus = PolicyStatus.ACTIVE
    conditions: Dict[str, Any] = Field(default_factory=dict)
    actions: Dict[str, Any] = Field(default_factory=dict)
    priority: int = Field(default=0, ge=0)
    jurisdiction: Optional[str] = None
    regulation: Optional[str] = None
    effective_date: Optional[datetime] = None
    expiry_date: Optional[datetime] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
    content: str = ""

    @property
    def is_active(self) -> bool:
        now = datetime.utcnow()
        if self.status != PolicyStatus.ACTIVE:
            return False
        if self.effective_date and now < self.effective_date:
            return False
        if self.expiry_date and now > self.expiry_date:
            return False
        return True


class PolicyDocument(BaseModel):
    doc_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    policy_type: PolicyType
    title: str
    content: str
    version: str = "1.0.0"
    jurisdiction: Optional[str] = None
    regulation: Optional[str] = None
    tags: List[str] = Field(default_factory=list)
    embedding: Optional[List[float]] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class ComplianceResult(BaseModel):
    compliant: bool
    decision: DecisionType
    compliance_status: ComplianceStatus
    triggered_policies: List[PolicyRule] = Field(default_factory=list)
    violations: List[ComplianceViolation] = Field(default_factory=list)
    risk_score: FraudScore
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    requires_human_review: bool = False
    escalation_reason: Optional[EscalationReason] = None


class ComplianceViolation(BaseModel):
    policy_id: str
    policy_name: str
    violation_type: str
    severity: RiskLevel
    description: str
    remediation: Optional[str] = None


class RiskAssessment(BaseModel):
    overall_score: FraudScore
    agent_scores: Dict[AgentType, FraudScore] = Field(default_factory=dict)
    anomaly_count: int = 0
    anomaly_details: List[str] = Field(default_factory=list)
    velocity_checks: Dict[str, Any] = Field(default_factory=dict)


class ExplainabilityReport(BaseModel):
    decision: DecisionType
    risk_score: float
    confidence: float
    reasons: List[str] = Field(default_factory=list)
    contributing_factors: Dict[str, float] = Field(default_factory=dict)
    policies_applied: List[Dict[str, Any]] = Field(default_factory=list)
    agent_contributions: Dict[AgentType, float] = Field(default_factory=dict)
    human_readable_summary: str = ""
    technical_details: Dict[str, Any] = Field(default_factory=dict)
    generated_at: datetime = Field(default_factory=datetime.utcnow)
    generated_by: str = "ComplianceGuardrailAgent"


class FraudDecision(BaseModel):
    decision: DecisionType
    risk_score: float
    confidence: float
    explanation: ExplainabilityReport = Field(default_factory=lambda: ExplainabilityReport(decision=DecisionType.PENDING, risk_score=0.0, confidence=0.0, reasons=[]))
    requires_human_review: bool = False
    review_case_id: Optional[str] = None
    approved_by: Optional[str] = None
    reviewed_at: Optional[datetime] = None
    reviewer_notes: Optional[str] = None


class FraudResponse(BaseModel):
    request_id: str
    transaction_id: Optional[str]
    user_id: str
    decision: FraudDecision
    processing_time_ms: float
    guardrail_results: List[GuardrailResult] = Field(default_factory=list)
    agent_results: List[AgentResult] = Field(default_factory=list)
    compliance_result: Optional[ComplianceResult] = None
    privacy_report: Optional[PrivacyReport] = None
    fairness_report: Optional[FairnessReport] = None
    audit_id: Optional[str] = None
    warnings: List[str] = Field(default_factory=list)
    errors: List[str] = Field(default_factory=list)


class EscalationRecord(BaseModel):
    escalation_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    request_id: str
    reason: EscalationReason
    triggered_by: AgentType
    details: Dict[str, Any] = Field(default_factory=dict)
    severity: RiskLevel
    created_at: datetime = Field(default_factory=datetime.utcnow)
    resolved_at: Optional[datetime] = None
    resolved_by: Optional[str] = None
    resolution: Optional[str] = None


class HumanReviewCase(BaseModel):
    case_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    request_id: str
    status: ReviewStatus = ReviewStatus.PENDING
    priority: RiskLevel = RiskLevel.MEDIUM
    reason: EscalationReason
    assigned_to: Optional[str] = None
    assigned_at: Optional[datetime] = None
    reviewed_by: Optional[str] = None
    reviewed_at: Optional[datetime] = None
    reviewer_action: Optional[ReviewerAction] = None
    reviewer_notes: Optional[str] = None
    override_decision: Optional[DecisionType] = None
    escalation_level: int = Field(default=1, ge=1, le=10)
    case_data: Dict[str, Any] = Field(default_factory=dict)
    agent_results: List[AgentResult] = Field(default_factory=list)
    compliance_result: Optional[ComplianceResult] = None
    explanation: Optional[ExplainabilityReport] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)
    resolved_at: Optional[datetime] = None
    timeout_at: Optional[datetime] = None


class FairnessReport(BaseModel):
    report_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    request_id: str
    bias_detected: bool = False
    bias_score: float = Field(default=0.0, ge=0.0, le=1.0)
    protected_attributes_analyzed: List[str] = Field(default_factory=list)
    decision_bias: Dict[str, float] = Field(default_factory=dict)
    feature_bias: Dict[str, float] = Field(default_factory=dict)
    confidence_bias: Dict[str, float] = Field(default_factory=dict)
    recommendations: List[str] = Field(default_factory=list)
    escalated: bool = False
    analyzed_at: datetime = Field(default_factory=datetime.utcnow)


class AuditEntry(BaseModel):
    entry_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    event_type: AuditEventType
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    request_id: Optional[str] = None
    user_id: Optional[str] = None
    agent_type: Optional[AgentType] = None
    action: str = ""
    details: Dict[str, Any] = Field(default_factory=dict)
    risk_score: Optional[float] = None
    decision: Optional[DecisionType] = None
    triggered_policies: List[str] = Field(default_factory=list)
    compliance_status: Optional[ComplianceStatus] = None
    review_case_id: Optional[str] = None
    escalation_id: Optional[str] = None
    severity: Optional[RiskLevel] = None
    source_ip: Optional[str] = None
    user_agent: Optional[str] = None
    correlation_id: Optional[str] = None
    immutable_hash: Optional[str] = None
    previous_hash: Optional[str] = None

    class Config:
        frozen = True


class GovernanceReport(BaseModel):
    report_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    period_start: datetime
    period_end: datetime
    total_requests: int = 0
    approved_count: int = 0
    rejected_count: int = 0
    blocked_count: int = 0
    escalated_count: int = 0
    human_review_count: int = 0
    policy_violations: int = 0
    guardrail_triggers: int = 0
    fairness_issues: int = 0
    average_risk_score: float = 0.0
    average_processing_time_ms: float = 0.0
    compliance_rate: float = 0.0
    top_violations: List[Dict[str, Any]] = Field(default_factory=list)
    agent_performance: Dict[str, Any] = Field(default_factory=dict)
    generated_at: datetime = Field(default_factory=datetime.utcnow)
