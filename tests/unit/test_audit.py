import pytest
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock, patch

from src.domain.enums import (
    AuditEventType, DecisionType, RiskLevel, AgentType, ComplianceStatus,
)
from src.domain.models import AuditEntry, GovernanceReport
from src.ports.repositories import AuditRepository


class TestAuditService:

    @pytest.fixture
    def mock_repo(self):
        repo = AsyncMock(spec=AuditRepository)
        async def _append_entry(entry):
            return entry
        repo.append_entry.side_effect = _append_entry
        repo.query_entries.return_value = []
        repo.get_chain_for_request.return_value = []
        repo.verify_chain_integrity.return_value = True
        repo.get_stats.return_value = {
            "total_requests": 10,
            "approved_count": 7,
            "rejected_count": 1,
            "blocked_count": 1,
            "escalated_count": 1,
            "human_review_count": 2,
            "policy_violations": 3,
            "guardrail_triggers": 5,
            "fairness_issues": 1,
            "average_risk_score": 45.0,
            "average_processing_time_ms": 120.0,
            "compliance_rate": 0.85,
            "top_violations": [],
            "agent_performance": {},
        }
        return repo

    @pytest.fixture
    def audit_service(self, mock_repo):
        from src.services.audit.audit_service import AuditService
        service = AuditService(repository=mock_repo)
        service._last_hash = None
        return service

    @pytest.mark.asyncio
    async def test_log_entry(self, audit_service, mock_repo):
        entry = AuditEntry(
            event_type=AuditEventType.REQUEST_RECEIVED,
            request_id="req-001",
            user_id="user-001",
            action="request.received",
        )
        result = await audit_service.log(entry)
        assert result is not None
        assert result.event_type == AuditEventType.REQUEST_RECEIVED

    @pytest.mark.asyncio
    async def test_log_request_received(self, audit_service, mock_repo):
        result = await audit_service.log_request_received(
            request_id="req-001",
            user_id="user-001",
        )
        assert result is not None
        assert result.event_type == AuditEventType.REQUEST_RECEIVED

    @pytest.mark.asyncio
    async def test_log_agent_executed(self, audit_service, mock_repo):
        result = await audit_service.log_agent_executed(
            request_id="req-001",
            agent_type=AgentType.DEVICE,
        )
        assert result.event_type == AuditEventType.AGENT_EXECUTED

    @pytest.mark.asyncio
    async def test_log_guardrail_triggered(self, audit_service, mock_repo):
        result = await audit_service.log_guardrail_triggered(
            request_id="req-001",
            guardrail_type="input",
            violations=["prompt injection"],
        )
        assert result.event_type == AuditEventType.GUARDRAIL_TRIGGERED

    @pytest.mark.asyncio
    async def test_log_decision_made(self, audit_service, mock_repo):
        result = await audit_service.log_decision_made(
            request_id="req-001",
            decision=DecisionType.APPROVE,
            risk_score=25.0,
        )
        assert result.event_type == AuditEventType.DECISION_MADE
        assert result.decision == DecisionType.APPROVE

    @pytest.mark.asyncio
    async def test_get_audit_trail(self, audit_service, mock_repo):
        mock_repo.get_chain_for_request.return_value = [
            AuditEntry(event_type=AuditEventType.REQUEST_RECEIVED, action="r1"),
            AuditEntry(event_type=AuditEventType.DECISION_MADE, action="d1"),
        ]
        trail = await audit_service.get_audit_trail("req-001")
        assert len(trail) == 2

    @pytest.mark.asyncio
    async def test_verify_integrity(self, audit_service, mock_repo):
        result = await audit_service.verify_integrity()
        assert result is True

    @pytest.mark.asyncio
    async def test_generate_audit_report(self, audit_service, mock_repo):
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=7)
        report = await audit_service.generate_audit_report(start, end)
        assert isinstance(report, GovernanceReport)
        assert report.total_requests == 10
        assert report.approved_count == 7

    @pytest.mark.asyncio
    async def test_query_entries(self, audit_service, mock_repo):
        mock_repo.query_entries.return_value = [
            AuditEntry(event_type=AuditEventType.REQUEST_RECEIVED, action="q1"),
        ]
        entries = await audit_service.query_entries(
            event_type=AuditEventType.REQUEST_RECEIVED,
            limit=10,
        )
        assert len(entries) == 1

    @pytest.mark.asyncio
    async def test_hash_immutability(self, audit_service, mock_repo):
        entry1 = AuditEntry(
            event_type=AuditEventType.REQUEST_RECEIVED,
            request_id="req-1",
            action="r1",
        )
        result1 = await audit_service.log(entry1)
        entry2 = AuditEntry(
            event_type=AuditEventType.DECISION_MADE,
            request_id="req-1",
            action="d1",
        )
        result2 = await audit_service.log(entry2)
        assert result1.immutable_hash is not None
        assert result2.immutable_hash is not None
        assert result2.previous_hash == result1.immutable_hash

    @pytest.mark.asyncio
    async def test_verify_chain_integrity_detailed(self, audit_service, mock_repo):
        mock_repo.query_entries.return_value = [
            AuditEntry(
                entry_id="e1", event_type=AuditEventType.REQUEST_RECEIVED,
                action="a1", timestamp=datetime.now(timezone.utc),
                immutable_hash="abc", previous_hash=None,
            ),
            AuditEntry(
                entry_id="e2", event_type=AuditEventType.DECISION_MADE,
                action="a2", timestamp=datetime.now(timezone.utc),
                immutable_hash="def", previous_hash="abc",
            ),
        ]
        result = await audit_service.verify_chain_integrity()
        assert isinstance(result, dict)
        assert "valid" in result

    @pytest.mark.asyncio
    async def test_log_human_review_created(self, audit_service, mock_repo):
        result = await audit_service.log_human_review_created(
            request_id="req-001",
            case_id="case-001",
        )
        assert result.event_type == AuditEventType.HUMAN_REVIEW_CREATED

    @pytest.mark.asyncio
    async def test_log_error(self, audit_service, mock_repo):
        result = await audit_service.log_error(
            request_id="req-001",
            error_message="Test error",
            error_code="TEST_ERROR",
        )
        assert result.event_type == AuditEventType.ERROR_OCCURRED

    @pytest.mark.asyncio
    async def test_generate_governance_report(self, audit_service, mock_repo):
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=30)
        report = await audit_service.generate_governance_report(start, end)
        assert report.total_requests == 10

    @pytest.mark.asyncio
    async def test_get_stats_summary(self, audit_service, mock_repo):
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=7)
        stats = await audit_service.get_stats_summary(start, end)
        assert stats["total_requests"] == 10
        assert "approval_rate" in stats
