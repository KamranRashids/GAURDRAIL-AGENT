from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    JSON,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import Uuid

from src.domain.enums import (
    AgentType,
    AuditEventType,
    ComplianceStatus,
    DecisionType,
    EscalationReason,
    PolicyStatus,
    PolicyType,
    ReviewStatus,
    ReviewerAction,
    RiskLevel,
)
from src.domain.models import (
    AgentResult,
    AuditEntry,
    ComplianceResult,
    ExplainabilityReport,
    FraudDecision,
    FraudRequest,
    FraudResponse,
    HumanReviewCase,
    PolicyRule,
)


class Base(DeclarativeBase):
    pass


class SQLAuditEntry(Base):
    __tablename__ = "audit_entries"

    entry_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    event_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=datetime.utcnow, nullable=False
    )
    request_id: Mapped[Optional[str]] = mapped_column(
        String(255), nullable=True, index=True
    )
    user_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    agent_type: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    action: Mapped[str] = mapped_column(Text, default="", nullable=False)
    details: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    risk_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    decision: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    triggered_policies: Mapped[Optional[List[str]]] = mapped_column(JSON, nullable=True)
    compliance_status: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    review_case_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    escalation_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    severity: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    source_ip: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    correlation_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    immutable_hash: Mapped[Optional[str]] = mapped_column(
        String(64), nullable=True, unique=True
    )
    previous_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), default=datetime.utcnow
    )

    def to_domain(self) -> AuditEntry:
        return AuditEntry(
            entry_id=str(self.entry_id),
            event_type=AuditEventType(self.event_type),
            timestamp=self.timestamp.replace(tzinfo=None),
            request_id=self.request_id,
            user_id=self.user_id,
            agent_type=AgentType(self.agent_type) if self.agent_type else None,
            action=self.action,
            details=self.details or {},
            risk_score=self.risk_score,
            decision=DecisionType(self.decision) if self.decision else None,
            triggered_policies=self.triggered_policies or [],
            compliance_status=ComplianceStatus(self.compliance_status)
            if self.compliance_status
            else None,
            review_case_id=self.review_case_id,
            escalation_id=self.escalation_id,
            severity=RiskLevel(self.severity) if self.severity else None,
            source_ip=self.source_ip,
            user_agent=self.user_agent,
            correlation_id=self.correlation_id,
            immutable_hash=self.immutable_hash,
            previous_hash=self.previous_hash,
        )

    @classmethod
    def from_domain(cls, entry: AuditEntry) -> SQLAuditEntry:
        return cls(
            entry_id=(
                uuid.UUID(entry.entry_id)
                if isinstance(entry.entry_id, str)
                else entry.entry_id
            ),
            event_type=entry.event_type.value,
            timestamp=entry.timestamp,
            request_id=entry.request_id,
            user_id=entry.user_id,
            agent_type=entry.agent_type.value if entry.agent_type else None,
            action=entry.action,
            details=entry.details or None,
            risk_score=entry.risk_score,
            decision=entry.decision.value if entry.decision else None,
            triggered_policies=entry.triggered_policies or None,
            compliance_status=entry.compliance_status.value
            if entry.compliance_status
            else None,
            review_case_id=entry.review_case_id,
            escalation_id=entry.escalation_id,
            severity=entry.severity.value if entry.severity else None,
            source_ip=entry.source_ip,
            user_agent=entry.user_agent,
            correlation_id=entry.correlation_id,
            immutable_hash=entry.immutable_hash,
            previous_hash=entry.previous_hash,
        )


class SQLPolicyRule(Base):
    __tablename__ = "policy_rules"

    policy_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    policy_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    version: Mapped[str] = mapped_column(String(20), default="1.0.0", nullable=False)
    status: Mapped[str] = mapped_column(
        String(20), default="ACTIVE", nullable=False, index=True
    )
    conditions: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    actions: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    priority: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    jurisdiction: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    regulation: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    effective_date: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    expiry_date: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    metadata: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    content: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), default=datetime.utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        default=datetime.utcnow,
        onupdate=datetime.utcnow,
    )

    def to_domain(self) -> PolicyRule:
        return PolicyRule(
            policy_id=str(self.policy_id),
            policy_type=PolicyType(self.policy_type),
            name=self.name,
            description=self.description,
            version=self.version,
            status=PolicyStatus(self.status),
            conditions=self.conditions or {},
            actions=self.actions or {},
            priority=self.priority,
            jurisdiction=self.jurisdiction,
            regulation=self.regulation,
            effective_date=self.effective_date.replace(tzinfo=None)
            if self.effective_date
            else None,
            expiry_date=self.expiry_date.replace(tzinfo=None)
            if self.expiry_date
            else None,
            metadata=self.metadata or {},
            content=self.content,
        )

    @classmethod
    def from_domain(cls, policy: PolicyRule) -> SQLPolicyRule:
        return cls(
            policy_id=(
                uuid.UUID(policy.policy_id)
                if isinstance(policy.policy_id, str)
                else policy.policy_id
            ),
            policy_type=policy.policy_type.value,
            name=policy.name,
            description=policy.description,
            version=policy.version,
            status=policy.status.value,
            conditions=policy.conditions or None,
            actions=policy.actions or None,
            priority=policy.priority,
            jurisdiction=policy.jurisdiction,
            regulation=policy.regulation,
            effective_date=policy.effective_date,
            expiry_date=policy.expiry_date,
            metadata=policy.metadata or None,
            content=policy.content,
        )


class SQLHumanReviewCase(Base):
    __tablename__ = "human_review_cases"

    case_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    request_id: Mapped[str] = mapped_column(
        String(255), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(
        String(20), default="PENDING", nullable=False, index=True
    )
    priority: Mapped[str] = mapped_column(
        String(20), default="MEDIUM", nullable=False
    )
    reason: Mapped[str] = mapped_column(String(50), nullable=False)
    assigned_to: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    assigned_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    reviewed_by: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    reviewed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    reviewer_action: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    reviewer_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    override_decision: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    escalation_level: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    case_data: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    agent_results: Mapped[Optional[List[Dict[str, Any]]]] = mapped_column(
        JSON, nullable=True
    )
    compliance_result: Mapped[Optional[Dict[str, Any]]] = mapped_column(
        JSON, nullable=True
    )
    explanation: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), default=datetime.utcnow
    )
    resolved_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    timeout_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    def to_domain(self) -> HumanReviewCase:
        return HumanReviewCase(
            case_id=str(self.case_id),
            request_id=self.request_id,
            status=ReviewStatus(self.status),
            priority=RiskLevel(self.priority),
            reason=EscalationReason(self.reason),
            assigned_to=self.assigned_to,
            assigned_at=self.assigned_at.replace(tzinfo=None)
            if self.assigned_at
            else None,
            reviewed_by=self.reviewed_by,
            reviewed_at=self.reviewed_at.replace(tzinfo=None)
            if self.reviewed_at
            else None,
            reviewer_action=ReviewerAction(self.reviewer_action)
            if self.reviewer_action
            else None,
            reviewer_notes=self.reviewer_notes,
            override_decision=DecisionType(self.override_decision)
            if self.override_decision
            else None,
            escalation_level=self.escalation_level,
            case_data=self.case_data or {},
            agent_results=[AgentResult(**r) for r in (self.agent_results or [])],
            compliance_result=ComplianceResult(**self.compliance_result)
            if self.compliance_result
            else None,
            explanation=ExplainabilityReport(**self.explanation)
            if self.explanation
            else None,
            created_at=self.created_at.replace(tzinfo=None),
            resolved_at=self.resolved_at.replace(tzinfo=None)
            if self.resolved_at
            else None,
            timeout_at=self.timeout_at.replace(tzinfo=None)
            if self.timeout_at
            else None,
        )

    @classmethod
    def from_domain(cls, case: HumanReviewCase) -> SQLHumanReviewCase:
        return cls(
            case_id=(
                uuid.UUID(case.case_id)
                if isinstance(case.case_id, str)
                else case.case_id
            ),
            request_id=case.request_id,
            status=case.status.value,
            priority=case.priority.value,
            reason=case.reason.value,
            assigned_to=case.assigned_to,
            assigned_at=case.assigned_at,
            reviewed_by=case.reviewed_by,
            reviewed_at=case.reviewed_at,
            reviewer_action=case.reviewer_action.value
            if case.reviewer_action
            else None,
            reviewer_notes=case.reviewer_notes,
            override_decision=case.override_decision.value
            if case.override_decision
            else None,
            escalation_level=case.escalation_level,
            case_data=case.case_data or None,
            agent_results=(
                [r.model_dump() for r in case.agent_results]
                if case.agent_results
                else None
            ),
            compliance_result=case.compliance_result.model_dump()
            if case.compliance_result
            else None,
            explanation=case.explanation.model_dump()
            if case.explanation
            else None,
            created_at=case.created_at,
            resolved_at=case.resolved_at,
            timeout_at=case.timeout_at,
        )


class SQLFraudRequest(Base):
    __tablename__ = "fraud_requests"

    request_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, primary_key=True, default=uuid.uuid4
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=datetime.utcnow, nullable=False
    )
    user_id: Mapped[str] = mapped_column(
        String(255), nullable=False, index=True
    )
    session_id: Mapped[str] = mapped_column(String(255), nullable=False)
    transaction_id: Mapped[Optional[str]] = mapped_column(
        String(255), nullable=True
    )
    ip_address: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    device_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    amount: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    currency: Mapped[Optional[str]] = mapped_column(String(10), nullable=True)
    transaction_type: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    merchant_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    payment_method: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    billing_address: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    shipping_address: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    metadata: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    raw_input: Mapped[str] = mapped_column(Text, default="", nullable=False)
    source: Mapped[str] = mapped_column(String(20), default="api", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), default=datetime.utcnow
    )

    def to_domain(self) -> FraudRequest:
        return FraudRequest(
            request_id=str(self.request_id),
            timestamp=self.timestamp.replace(tzinfo=None),
            user_id=self.user_id,
            session_id=self.session_id,
            transaction_id=self.transaction_id,
            ip_address=self.ip_address,
            user_agent=self.user_agent,
            device_id=self.device_id,
            amount=self.amount,
            currency=self.currency,
            transaction_type=self.transaction_type,
            merchant_id=self.merchant_id,
            payment_method=self.payment_method,
            billing_address=self.billing_address,
            shipping_address=self.shipping_address,
            metadata=self.metadata or {},
            raw_input=self.raw_input,
            source=self.source,
        )

    @classmethod
    def from_domain(cls, request: FraudRequest) -> SQLFraudRequest:
        return cls(
            request_id=(
                uuid.UUID(request.request_id)
                if isinstance(request.request_id, str)
                else request.request_id
            ),
            timestamp=request.timestamp,
            user_id=request.user_id,
            session_id=request.session_id,
            transaction_id=request.transaction_id,
            ip_address=request.ip_address,
            user_agent=request.user_agent,
            device_id=request.device_id,
            amount=request.amount,
            currency=request.currency,
            transaction_type=request.transaction_type,
            merchant_id=request.merchant_id,
            payment_method=request.payment_method,
            billing_address=request.billing_address,
            shipping_address=request.shipping_address,
            metadata=request.metadata or None,
            raw_input=request.raw_input,
            source=request.source,
        )


class SQLFraudResponse(Base):
    __tablename__ = "fraud_responses"

    request_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("fraud_requests.request_id"),
        primary_key=True,
    )
    transaction_id: Mapped[Optional[str]] = mapped_column(
        String(255), nullable=True
    )
    user_id: Mapped[str] = mapped_column(String(255), nullable=False)
    decision: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False)
    processing_time_ms: Mapped[float] = mapped_column(Float, nullable=False)
    guardrail_results: Mapped[Optional[List[Dict[str, Any]]]] = mapped_column(
        JSON, nullable=True
    )
    agent_results: Mapped[Optional[List[Dict[str, Any]]]] = mapped_column(
        JSON, nullable=True
    )
    compliance_result: Mapped[Optional[Dict[str, Any]]] = mapped_column(
        JSON, nullable=True
    )
    privacy_report: Mapped[Optional[Dict[str, Any]]] = mapped_column(
        JSON, nullable=True
    )
    fairness_report: Mapped[Optional[Dict[str, Any]]] = mapped_column(
        JSON, nullable=True
    )
    audit_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    warnings: Mapped[Optional[List[str]]] = mapped_column(JSON, nullable=True)
    errors: Mapped[Optional[List[str]]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), default=datetime.utcnow
    )

    def to_domain(self) -> FraudResponse:
        return FraudResponse(
            request_id=str(self.request_id),
            transaction_id=self.transaction_id,
            user_id=self.user_id,
            decision=FraudDecision(**self.decision),
            processing_time_ms=self.processing_time_ms,
            guardrail_results=self.guardrail_results or [],
            agent_results=self.agent_results or [],
            compliance_result=ComplianceResult(**self.compliance_result)
            if self.compliance_result
            else None,
            warnings=self.warnings or [],
            errors=self.errors or [],
            audit_id=self.audit_id,
        )

    @classmethod
    def from_domain(cls, response: FraudResponse) -> SQLFraudResponse:
        return cls(
            request_id=(
                uuid.UUID(response.request_id)
                if isinstance(response.request_id, str)
                else response.request_id
            ),
            transaction_id=response.transaction_id,
            user_id=response.user_id,
            decision=response.decision.model_dump(),
            processing_time_ms=response.processing_time_ms,
            guardrail_results=(
                [r.model_dump() for r in response.guardrail_results]
                if response.guardrail_results
                else None
            ),
            agent_results=(
                [r.model_dump() for r in response.agent_results]
                if response.agent_results
                else None
            ),
            compliance_result=response.compliance_result.model_dump()
            if response.compliance_result
            else None,
            privacy_report=response.privacy_report.model_dump()
            if response.privacy_report
            else None,
            fairness_report=response.fairness_report.model_dump()
            if response.fairness_report
            else None,
            audit_id=response.audit_id,
            warnings=response.warnings or None,
            errors=response.errors or None,
        )
