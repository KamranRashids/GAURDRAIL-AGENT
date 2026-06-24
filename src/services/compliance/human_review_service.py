from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from src.config import settings
from src.domain.enums import (
    DecisionType,
    EscalationReason,
    ReviewStatus,
    ReviewerAction,
    RiskLevel,
    AuditEventType,
)
from src.domain.exceptions import (
    HumanReviewTimeoutError,
    ResourceNotFoundError,
)
from src.domain.models import (
    HumanReviewCase,
    FraudRequest,
    AuditEntry,
)
from src.ports.services import HumanReviewService, AuditService

logger = logging.getLogger(__name__)


class HumanReviewService(HumanReviewService):
    def __init__(
        self,
        audit_service: Optional[AuditService] = None,
        timeout_minutes: Optional[int] = None,
        max_escalation_levels: Optional[int] = None,
    ):
        self._audit_service = audit_service
        self._timeout_minutes = timeout_minutes or settings.human_review_timeout_minutes
        self._max_escalation_levels = min(
            max_escalation_levels or settings.human_review_escalation_levels,
            10,
        )
        self._cases: Dict[str, HumanReviewCase] = {}

    async def create_case(
        self,
        request: FraudRequest,
        reason: str,
        details: Dict[str, Any],
    ) -> HumanReviewCase:
        escalation_reason = self._parse_escalation_reason(reason)

        case = HumanReviewCase(
            request_id=request.request_id,
            priority=self._determine_priority(details),
            reason=escalation_reason,
            case_data={
                "reason": reason,
                "details": details,
                "user_id": request.user_id,
                "session_id": request.session_id,
                "transaction_id": request.transaction_id,
                "amount": request.amount,
                "currency": request.currency,
                "risk_score": details.get("risk_score"),
                "confidence": details.get("confidence"),
            },
            timeout_at=datetime.utcnow() + timedelta(minutes=self._timeout_minutes),
        )

        self._cases[case.case_id] = case

        if self._audit_service:
            await self._audit_service.log(
                AuditEntry(
                    event_type=AuditEventType.HUMAN_REVIEW_CREATED,
                    request_id=request.request_id,
                    user_id=request.user_id,
                    action=f"Human review case created: {case.case_id}",
                    details={
                        "case_id": case.case_id,
                        "reason": reason,
                        "priority": case.priority.value,
                        "escalation_reason": case.reason.value,
                        "timeout_at": case.timeout_at.isoformat(),
                    },
                    review_case_id=case.case_id,
                    severity=case.priority,
                )
            )

        logger.info(
            "Created human review case %s for request %s (priority: %s)",
            case.case_id,
            request.request_id,
            case.priority.value,
        )

        return case

    async def get_case(self, case_id: str) -> Optional[HumanReviewCase]:
        case = self._cases.get(case_id)
        if case is None:
            return None
        await self._check_timeout(case)
        return self._cases.get(case_id)

    async def assign_case(
        self,
        case_id: str,
        reviewer: str,
    ) -> HumanReviewCase:
        case = await self._get_case_or_raise(case_id)
        await self._check_timeout(case)

        case.assigned_to = reviewer
        case.assigned_at = datetime.utcnow()
        case.status = ReviewStatus.ASSIGNED

        self._cases[case_id] = case

        if self._audit_service:
            await self._audit_service.log(
                AuditEntry(
                    event_type=AuditEventType.HUMAN_REVIEW_CREATED,
                    request_id=case.request_id,
                    action=f"Case {case_id} assigned to {reviewer}",
                    details={
                        "case_id": case_id,
                        "reviewer": reviewer,
                    },
                    review_case_id=case_id,
                )
            )

        logger.info("Assigned case %s to reviewer %s", case_id, reviewer)
        return case

    async def review_case(
        self,
        case_id: str,
        action: ReviewerAction,
        reviewer: str,
        notes: Optional[str] = None,
        override_decision: Optional[DecisionType] = None,
    ) -> HumanReviewCase:
        case = await self._get_case_or_raise(case_id)
        await self._check_timeout(case)

        if case.reviewed_at is not None and case.status in (
            ReviewStatus.APPROVED,
            ReviewStatus.REJECTED,
            ReviewStatus.CANCELLED,
        ):
            raise ValueError(
                f"Case {case_id} has already been resolved with status {case.status.value}"
            )

        case.reviewed_by = reviewer
        case.reviewed_at = datetime.utcnow()
        case.reviewer_action = action
        case.reviewer_notes = notes

        if action == ReviewerAction.APPROVE:
            case.status = ReviewStatus.APPROVED
            case.override_decision = override_decision or DecisionType.APPROVE
        elif action == ReviewerAction.REJECT:
            case.status = ReviewStatus.REJECTED
            case.override_decision = override_decision or DecisionType.REJECT
        elif action == ReviewerAction.MODIFY:
            if override_decision is None:
                raise ValueError("override_decision is required for MODIFY action")
            case.status = ReviewStatus.APPROVED
            case.override_decision = override_decision
        elif action == ReviewerAction.ESCALATE:
            if case.escalation_level >= self._max_escalation_levels:
                raise ValueError(
                    f"Case {case_id} already at maximum escalation level "
                    f"({self._max_escalation_levels})"
                )
            case.status = ReviewStatus.ESCALATED
            case.escalation_level += 1
            case.reviewed_at = None
            case.reviewed_by = None
        elif action == ReviewerAction.REQUEST_INFO:
            case.status = ReviewStatus.IN_REVIEW
        elif action == ReviewerAction.OVERRIDE:
            if override_decision is None:
                raise ValueError("override_decision is required for OVERRIDE action")
            case.status = ReviewStatus.APPROVED
            case.override_decision = override_decision
        elif action == ReviewerAction.DISMISS:
            case.status = ReviewStatus.CANCELLED
        else:
            raise ValueError(f"Unknown reviewer action: {action}")

        if case.status in (
            ReviewStatus.APPROVED,
            ReviewStatus.REJECTED,
            ReviewStatus.CANCELLED,
        ):
            case.resolved_at = datetime.utcnow()

        self._cases[case_id] = case

        if self._audit_service:
            event_type = AuditEventType.HUMAN_REVIEW_RESOLVED
            if action == ReviewerAction.ESCALATE:
                event_type = AuditEventType.ESCALATION_RAISED

            await self._audit_service.log(
                AuditEntry(
                    event_type=event_type,
                    request_id=case.request_id,
                    action=f"Case {case_id} reviewed by {reviewer}: {action.value}",
                    details={
                        "case_id": case_id,
                        "reviewer": reviewer,
                        "action": action.value,
                        "override_decision": (
                            override_decision.value if override_decision else None
                        ),
                        "escalation_level": case.escalation_level,
                        "notes": notes,
                    },
                    review_case_id=case_id,
                    decision=case.override_decision,
                    severity=case.priority,
                )
            )

        logger.info(
            "Case %s reviewed by %s with action %s",
            case_id,
            reviewer,
            action.value,
        )

        return case

    async def escalate_case(self, case_id: str) -> HumanReviewCase:
        case = await self._get_case_or_raise(case_id)
        await self._check_timeout(case)

        if case.escalation_level >= self._max_escalation_levels:
            raise ValueError(
                f"Case {case_id} already at maximum escalation level "
                f"({self._max_escalation_levels})"
            )

        case.status = ReviewStatus.ESCALATED
        case.escalation_level += 1
        case.assigned_to = None
        case.assigned_at = None

        self._cases[case_id] = case

        if self._audit_service:
            await self._audit_service.log(
                AuditEntry(
                    event_type=AuditEventType.ESCALATION_RAISED,
                    request_id=case.request_id,
                    action=f"Case {case_id} escalated to level {case.escalation_level}",
                    details={
                        "case_id": case_id,
                        "escalation_level": case.escalation_level,
                        "max_levels": self._max_escalation_levels,
                    },
                    review_case_id=case_id,
                    severity=case.priority,
                )
            )

        logger.info(
            "Escalated case %s to level %d/%d",
            case_id,
            case.escalation_level,
            self._max_escalation_levels,
        )

        return case

    async def get_pending_cases(self) -> List[HumanReviewCase]:
        pending: List[HumanReviewCase] = []
        for case in self._cases.values():
            await self._check_timeout(case)
            refreshed = self._cases.get(case.case_id)
            if refreshed and refreshed.status in (
                ReviewStatus.PENDING,
                ReviewStatus.ASSIGNED,
            ):
                pending.append(refreshed)
        return pending

    async def timeout_cases(self) -> List[HumanReviewCase]:
        now = datetime.utcnow()
        timed_out: List[HumanReviewCase] = []
        for case in self._cases.values():
            if (
                case.status
                in (ReviewStatus.PENDING, ReviewStatus.ASSIGNED, ReviewStatus.IN_REVIEW)
                and case.timeout_at
                and now >= case.timeout_at
            ):
                case.status = ReviewStatus.TIMEOUT
                case.resolved_at = now
                self._cases[case.case_id] = case
                timed_out.append(case)

                if self._audit_service:
                    await self._audit_service.log(
                        AuditEntry(
                            event_type=AuditEventType.HUMAN_REVIEW_RESOLVED,
                            request_id=case.request_id,
                            action=f"Case {case.case_id} timed out",
                            details={
                                "case_id": case.case_id,
                                "timeout_at": case.timeout_at.isoformat(),
                                "resolved_at": now.isoformat(),
                            },
                            review_case_id=case.case_id,
                            severity=case.priority,
                        )
                    )

                logger.warning("Case %s timed out", case.case_id)

        return timed_out

    async def _get_case_or_raise(self, case_id: str) -> HumanReviewCase:
        case = self._cases.get(case_id)
        if case is None:
            raise ResourceNotFoundError("HumanReviewCase", case_id)
        return case

    async def _check_timeout(self, case: HumanReviewCase) -> None:
        if case.status in (
            ReviewStatus.PENDING,
            ReviewStatus.ASSIGNED,
            ReviewStatus.IN_REVIEW,
        ):
            if case.timeout_at and datetime.utcnow() >= case.timeout_at:
                case.status = ReviewStatus.TIMEOUT
                case.resolved_at = datetime.utcnow()
                self._cases[case.case_id] = case
                raise HumanReviewTimeoutError(case.case_id)

    def _determine_priority(self, details: Dict[str, Any]) -> RiskLevel:
        risk_score = details.get("risk_score")
        if risk_score is not None:
            if risk_score >= 90:
                return RiskLevel.CRITICAL
            if risk_score >= 70:
                return RiskLevel.HIGH
            if risk_score >= 40:
                return RiskLevel.MEDIUM
            return RiskLevel.LOW

        confidence = details.get("confidence")
        if confidence is not None and confidence < 0.3:
            return RiskLevel.HIGH

        reason = details.get("reason", "")
        if isinstance(reason, str):
            reason_lower = reason.lower()
            if any(kw in reason_lower for kw in ["critical", "urgent", "violation", "block"]):
                return RiskLevel.CRITICAL
            if any(kw in reason_lower for kw in ["high", "escalat", "risk"]):
                return RiskLevel.HIGH

        return RiskLevel.MEDIUM

    def _parse_escalation_reason(self, reason: str) -> EscalationReason:
        reason_lower = reason.lower()
        if "bias" in reason_lower:
            return EscalationReason.BIAS_DETECTED
        if "confiden" in reason_lower:
            return EscalationReason.LOW_CONFIDENCE
        if "risk" in reason_lower or "high" in reason_lower:
            return EscalationReason.HIGH_RISK
        if "conflict" in reason_lower:
            return EscalationReason.POLICY_CONFLICT
        if "privacy" in reason_lower:
            return EscalationReason.PRIVACY_VIOLATION
        if "regulat" in reason_lower or "ambigu" in reason_lower:
            return EscalationReason.REGULATORY_AMBIGUITY
        if "guardrail" in reason_lower or "violation" in reason_lower:
            return EscalationReason.GUARDRAIL_VIOLATION
        if "pattern" in reason_lower or "unknown" in reason_lower:
            return EscalationReason.UNKNOWN_PATTERN
        if "error" in reason_lower or "system" in reason_lower:
            return EscalationReason.SYSTEM_ERROR
        return EscalationReason.HUMAN_REVIEW_REQUIRED
