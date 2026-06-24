from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.config import settings
from src.domain.enums import (
    AgentType,
    AuditEventType,
    ComplianceStatus,
    DecisionType,
    RiskLevel,
)
from src.domain.exceptions import AuditLogError
from src.domain.models import AuditEntry, GovernanceReport
from src.ports.repositories import AuditRepository
from src.ports.services import AuditService as AuditServiceABC
from src.services.audit.audit_logger import StructuredAuditLogger

logger = logging.getLogger(__name__)


class AuditService(AuditServiceABC):
    def __init__(
        self,
        repository: AuditRepository,
        logger_service: Optional[StructuredAuditLogger] = None,
    ):
        self._repository = repository
        self._logger_service = logger_service or StructuredAuditLogger(repository=repository)
        self._last_hash: Optional[str] = None

    async def _compute_hash(self, entry: AuditEntry) -> str:
        content = {
            "entry_id": entry.entry_id,
            "event_type": entry.event_type.value,
            "timestamp": entry.timestamp.isoformat(),
            "request_id": entry.request_id,
            "user_id": entry.user_id,
            "agent_type": entry.agent_type.value if entry.agent_type else None,
            "action": entry.action,
            "details": entry.details,
            "risk_score": entry.risk_score,
            "decision": entry.decision.value if entry.decision else None,
            "triggered_policies": sorted(entry.triggered_policies),
            "compliance_status": entry.compliance_status.value if entry.compliance_status else None,
            "previous_hash": entry.previous_hash or "",
            "correlation_id": entry.correlation_id,
        }

        raw = json.dumps(content, sort_keys=True, default=str).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    async def log(self, entry: AuditEntry) -> AuditEntry:
        ts = entry.timestamp
        if not ts.tzinfo:
            ts = ts.replace(tzinfo=timezone.utc)

        if settings.audit_log_immutable:
            if self._last_hash is None:
                self._last_hash = await self._get_last_hash()

            entry = entry.model_copy(update={
                "timestamp": ts,
                "previous_hash": self._last_hash,
            })
            computed = await self._compute_hash(entry)
            entry = entry.model_copy(update={"immutable_hash": computed})
            self._last_hash = computed
        else:
            if not entry.timestamp.tzinfo:
                entry = entry.model_copy(update={"timestamp": ts})

        return await self._logger_service.log(entry)

    async def _get_last_hash(self) -> Optional[str]:
        try:
            entries = await self._repository.query_entries(limit=1, offset=0)
            if entries:
                return entries[0].immutable_hash
        except Exception:
            pass
        return None

    async def get_audit_trail(self, request_id: str) -> List[AuditEntry]:
        return await self._repository.get_chain_for_request(request_id)

    async def verify_integrity(self) -> bool:
        try:
            return await self._repository.verify_chain_integrity()
        except Exception as e:
            logger.error("Integrity verification failed: %s", e)
            return False

    async def verify_chain_integrity(self) -> Dict[str, Any]:
        try:
            all_entries = await self._repository.query_entries(limit=10000)
            all_entries.sort(key=lambda e: e.timestamp)

            result = {
                "valid": True,
                "entries_checked": len(all_entries),
                "broken_links": [],
                "tampered_entries": [],
            }

            for entry in all_entries:
                computed = await self._compute_hash(entry)
                if entry.immutable_hash and computed != entry.immutable_hash:
                    result["valid"] = False
                    result["tampered_entries"].append({
                        "entry_id": entry.entry_id,
                        "expected": computed,
                        "found": entry.immutable_hash,
                    })

            for i in range(1, len(all_entries)):
                if all_entries[i].previous_hash and all_entries[i].previous_hash != all_entries[i - 1].immutable_hash:
                    result["valid"] = False
                    result["broken_links"].append({
                        "from": all_entries[i - 1].entry_id,
                        "to": all_entries[i].entry_id,
                    })

            return result
        except Exception as e:
            return {
                "valid": False,
                "error": str(e),
                "entries_checked": 0,
                "broken_links": [],
                "tampered_entries": [],
            }

    async def generate_audit_report(
        self, start_time: datetime, end_time: datetime
    ) -> GovernanceReport:
        try:
            stats = await self._repository.get_stats(start_time, end_time)
        except Exception as e:
            logger.error("Failed to get audit stats: %s", e)
            stats = {}

        if not start_time.tzinfo:
            start_time = start_time.replace(tzinfo=timezone.utc)
        if not end_time.tzinfo:
            end_time = end_time.replace(tzinfo=timezone.utc)

        report = GovernanceReport(
            period_start=start_time,
            period_end=end_time,
            total_requests=stats.get("total_requests", 0),
            approved_count=stats.get("approved_count", 0),
            rejected_count=stats.get("rejected_count", 0),
            blocked_count=stats.get("blocked_count", 0),
            escalated_count=stats.get("escalated_count", 0),
            human_review_count=stats.get("human_review_count", 0),
            policy_violations=stats.get("policy_violations", 0),
            guardrail_triggers=stats.get("guardrail_triggers", 0),
            fairness_issues=stats.get("fairness_issues", 0),
            average_risk_score=stats.get("average_risk_score", 0.0),
            average_processing_time_ms=stats.get("average_processing_time_ms", 0.0),
            compliance_rate=stats.get("compliance_rate", 0.0),
            top_violations=stats.get("top_violations", []),
            agent_performance=stats.get("agent_performance", {}),
        )
        return report

    async def query_entries(
        self,
        event_type: Optional[AuditEventType] = None,
        request_id: Optional[str] = None,
        user_id: Optional[str] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[AuditEntry]:
        return await self._repository.query_entries(
            event_type=event_type,
            request_id=request_id,
            user_id=user_id,
            start_time=start_time,
            end_time=end_time,
            limit=limit,
            offset=offset,
        )

    async def log_request_received(
        self,
        request_id: str,
        user_id: str,
        correlation_id: Optional[str] = None,
        source_ip: Optional[str] = None,
        user_agent: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> AuditEntry:
        return await self._logger_service.log_event(
            event_type=AuditEventType.REQUEST_RECEIVED,
            request_id=request_id,
            user_id=user_id,
            action="request.received",
            details=details,
            correlation_id=correlation_id,
            source_ip=source_ip,
            user_agent=user_agent,
        )

    async def log_agent_executed(
        self,
        request_id: str,
        agent_type: AgentType,
        user_id: Optional[str] = None,
        risk_score: Optional[float] = None,
        details: Optional[Dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
    ) -> AuditEntry:
        return await self._logger_service.log_event(
            event_type=AuditEventType.AGENT_EXECUTED,
            request_id=request_id,
            user_id=user_id,
            agent_type=agent_type,
            action=f"agent.executed.{agent_type.value.lower()}",
            risk_score=risk_score,
            details=details,
            correlation_id=correlation_id,
        )

    async def log_guardrail_triggered(
        self,
        request_id: str,
        guardrail_type: str,
        violations: List[str],
        risk_score: Optional[float] = None,
        details: Optional[Dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
    ) -> AuditEntry:
        return await self._logger_service.log_event(
            event_type=AuditEventType.GUARDRAIL_TRIGGERED,
            request_id=request_id,
            action=f"guardrail.triggered.{guardrail_type}",
            risk_score=risk_score,
            details={**(details or {}), "violations": violations, "guardrail_type": guardrail_type},
            correlation_id=correlation_id,
        )

    async def log_compliance_checked(
        self,
        request_id: str,
        compliant: bool,
        compliance_status: ComplianceStatus,
        triggered_policies: List[str],
        risk_score: Optional[float] = None,
        details: Optional[Dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
    ) -> AuditEntry:
        return await self._logger_service.log_event(
            event_type=AuditEventType.COMPLIANCE_CHECKED,
            request_id=request_id,
            action="compliance.checked",
            risk_score=risk_score,
            compliance_status=compliance_status,
            triggered_policies=triggered_policies,
            details={**(details or {}), "compliant": compliant},
            correlation_id=correlation_id,
        )

    async def log_policy_retrieved(
        self,
        request_id: str,
        policies: List[str],
        details: Optional[Dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
    ) -> AuditEntry:
        return await self._logger_service.log_event(
            event_type=AuditEventType.POLICY_RETRIEVED,
            request_id=request_id,
            action="policy.retrieved",
            triggered_policies=policies,
            details=details,
            correlation_id=correlation_id,
        )

    async def log_decision_made(
        self,
        request_id: str,
        decision: DecisionType,
        risk_score: Optional[float] = None,
        details: Optional[Dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
    ) -> AuditEntry:
        return await self._logger_service.log_event(
            event_type=AuditEventType.DECISION_MADE,
            request_id=request_id,
            action=f"decision.made.{decision.value.lower()}",
            decision=decision,
            risk_score=risk_score,
            details=details,
            correlation_id=correlation_id,
        )

    async def log_human_review_created(
        self,
        request_id: str,
        case_id: str,
        details: Optional[Dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
    ) -> AuditEntry:
        return await self._logger_service.log_event(
            event_type=AuditEventType.HUMAN_REVIEW_CREATED,
            request_id=request_id,
            action="human_review.created",
            review_case_id=case_id,
            details=details,
            correlation_id=correlation_id,
        )

    async def log_human_review_resolved(
        self,
        request_id: str,
        case_id: str,
        decision: Optional[DecisionType] = None,
        details: Optional[Dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
    ) -> AuditEntry:
        return await self._logger_service.log_event(
            event_type=AuditEventType.HUMAN_REVIEW_RESOLVED,
            request_id=request_id,
            action="human_review.resolved",
            review_case_id=case_id,
            decision=decision,
            details=details,
            correlation_id=correlation_id,
        )

    async def log_escalation_raised(
        self,
        request_id: str,
        escalation_id: str,
        reason: str,
        severity: RiskLevel,
        details: Optional[Dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
    ) -> AuditEntry:
        return await self._logger_service.log_event(
            event_type=AuditEventType.ESCALATION_RAISED,
            request_id=request_id,
            action="escalation.raised",
            escalation_id=escalation_id,
            severity=severity,
            details={**(details or {}), "reason": reason},
            correlation_id=correlation_id,
        )

    async def log_fairness_checked(
        self,
        request_id: str,
        bias_detected: bool,
        bias_score: float,
        details: Optional[Dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
    ) -> AuditEntry:
        return await self._logger_service.log_event(
            event_type=AuditEventType.FAIRNESS_CHECKED,
            request_id=request_id,
            action="fairness.checked",
            risk_score=bias_score,
            details={**(details or {}), "bias_detected": bias_detected, "bias_score": bias_score},
            correlation_id=correlation_id,
        )

    async def log_explanation_generated(
        self,
        request_id: str,
        details: Optional[Dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
    ) -> AuditEntry:
        return await self._logger_service.log_event(
            event_type=AuditEventType.EXPLANATION_GENERATED,
            request_id=request_id,
            action="explanation.generated",
            details=details,
            correlation_id=correlation_id,
        )

    async def log_audit_exported(
        self,
        request_id: str,
        export_format: str,
        details: Optional[Dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
    ) -> AuditEntry:
        return await self._logger_service.log_event(
            event_type=AuditEventType.AUDIT_EXPORTED,
            request_id=request_id,
            action=f"audit.exported.{export_format}",
            details={**(details or {}), "export_format": export_format},
            correlation_id=correlation_id,
        )

    async def log_policy_changed(
        self,
        policy_id: str,
        change_type: str,
        user_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
    ) -> AuditEntry:
        return await self._logger_service.log_event(
            event_type=AuditEventType.POLICY_CHANGED,
            request_id=policy_id,
            user_id=user_id,
            action=f"policy.changed.{change_type}",
            details={**(details or {}), "policy_id": policy_id, "change_type": change_type},
            correlation_id=correlation_id,
        )

    async def log_config_changed(
        self,
        config_key: str,
        old_value: Any,
        new_value: Any,
        user_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
    ) -> AuditEntry:
        return await self._logger_service.log_event(
            event_type=AuditEventType.CONFIG_CHANGED,
            user_id=user_id,
            action=f"config.changed.{config_key}",
            details={**(details or {}), "config_key": config_key, "old_value": old_value, "new_value": new_value},
            correlation_id=correlation_id,
        )

    async def log_error(
        self,
        request_id: Optional[str],
        error_message: str,
        error_code: str = "INTERNAL_ERROR",
        severity: RiskLevel = RiskLevel.HIGH,
        details: Optional[Dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
    ) -> AuditEntry:
        return await self._logger_service.log_event(
            event_type=AuditEventType.ERROR_OCCURRED,
            request_id=request_id,
            action=f"error.{error_code.lower()}",
            severity=severity,
            details={**(details or {}), "error_message": error_message, "error_code": error_code},
            correlation_id=correlation_id,
        )

    async def generate_governance_report(
        self, start_time: datetime, end_time: datetime
    ) -> GovernanceReport:
        return await self.generate_audit_report(start_time, end_time)

    async def get_stats_summary(
        self, start_time: datetime, end_time: datetime
    ) -> Dict[str, Any]:
        report = await self.generate_audit_report(start_time, end_time)
        return {
            "period_start": report.period_start.isoformat(),
            "period_end": report.period_end.isoformat(),
            "total_requests": report.total_requests,
            "approval_rate": round(
                (report.approved_count / report.total_requests * 100) if report.total_requests > 0 else 0, 2
            ),
            "rejection_rate": round(
                (report.rejected_count / report.total_requests * 100) if report.total_requests > 0 else 0, 2
            ),
            "compliance_rate": round(report.compliance_rate * 100, 2),
            "average_risk_score": round(report.average_risk_score, 2),
            "policy_violations": report.policy_violations,
            "guardrail_triggers": report.guardrail_triggers,
            "human_reviews": report.human_review_count,
        }
