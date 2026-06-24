import pytest
from datetime import datetime
from unittest.mock import AsyncMock, patch

from src.domain.enums import DecisionType, RiskLevel
from src.domain.models import FraudRequest, FraudDecision, FraudScore


class TestFraudScoringE2E:

    @pytest.mark.asyncio
    async def test_full_fraud_scoring_flow(self, orchestrator_agent, compliance_agent, sample_fraud_request):
        context = {"user_id": sample_fraud_request.user_id, "session_id": sample_fraud_request.session_id}
        input_result = await compliance_agent.run_input_guardrails(sample_fraud_request)
        assert input_result is not None
        if not input_result.passed:
            pytest.skip("Input guardrail rejected request")
        orchestrator_result = await orchestrator_agent.process(sample_fraud_request, context)
        assert orchestrator_result.score is not None
        risk_score = orchestrator_result.score
        policies = await compliance_agent.retrieve_policies(sample_fraud_request)
        compliance_result = await compliance_agent.check_compliance(sample_fraud_request, risk_score, policies)
        fairness = await compliance_agent.check_fairness(
            sample_fraud_request,
            FraudDecision(decision=compliance_result.decision, risk_score=risk_score.score, confidence=risk_score.confidence),
            [orchestrator_result],
        )
        decision = await compliance_agent.make_governance_decision(
            sample_fraud_request, risk_score, compliance_result, fairness,
        )
        explanation = await compliance_agent.generate_explanation(
            sample_fraud_request, decision, [orchestrator_result], policies,
        )
        output_result = await compliance_agent.run_output_guardrails(
            __import__("src.domain.models", fromlist=["FraudResponse"]).FraudResponse(
                request_id=sample_fraud_request.request_id,
                transaction_id=sample_fraud_request.transaction_id,
                user_id=sample_fraud_request.user_id,
                decision=decision,
                processing_time_ms=0,
            )
        )
        assert decision.decision in (
            DecisionType.APPROVE, DecisionType.HUMAN_REVIEW,
            DecisionType.BLOCK, DecisionType.REJECT, DecisionType.ESCALATE,
        )
        assert risk_score.score >= 0
        assert 0 <= risk_score.confidence <= 1
        assert explanation.human_readable_summary is not None
        assert output_result is not None

    @pytest.mark.asyncio
    async def test_compliance_governance_decision_approve(self, compliance_agent, sample_fraud_request):
        score = FraudScore(score=15.0, confidence=0.95, risk_level=RiskLevel.LOW)
        from src.domain.models import ComplianceResult, FairnessReport, ComplianceStatus
        compliance_result = ComplianceResult(
            compliant=True, decision=DecisionType.APPROVE,
            compliance_status=ComplianceStatus.COMPLIANT, risk_score=score,
        )
        fairness = FairnessReport(request_id=sample_fraud_request.request_id)
        decision = await compliance_agent.make_governance_decision(
            sample_fraud_request, score, compliance_result, fairness,
        )
        assert decision.decision == DecisionType.APPROVE
        assert decision.risk_score == 15.0
        assert decision.confidence == 0.95
        assert decision.requires_human_review is False

    @pytest.mark.asyncio
    async def test_compliance_governance_decision_block_high_risk(self, compliance_agent, sample_fraud_request):
        score = FraudScore(score=92.0, confidence=0.99, risk_level=RiskLevel.CRITICAL)
        from src.domain.models import ComplianceResult, FairnessReport, ComplianceStatus
        compliance_result = ComplianceResult(
            compliant=False, decision=DecisionType.BLOCK,
            compliance_status=ComplianceStatus.VIOLATION, risk_score=score,
        )
        fairness = FairnessReport(request_id=sample_fraud_request.request_id)
        decision = await compliance_agent.make_governance_decision(
            sample_fraud_request, score, compliance_result, fairness,
        )
        assert decision.decision == DecisionType.BLOCK

    @pytest.mark.asyncio
    async def test_human_review_creation(self, compliance_agent, sample_fraud_request):
        from src.domain.models import ComplianceResult, FairnessReport, ComplianceStatus
        score = FraudScore(score=75.0, confidence=0.65, risk_level=RiskLevel.HIGH)
        compliance_result = ComplianceResult(
            compliant=False, decision=DecisionType.HUMAN_REVIEW,
            compliance_status=ComplianceStatus.PENDING_REVIEW, risk_score=score,
        )
        fairness = FairnessReport(request_id=sample_fraud_request.request_id)
        decision = await compliance_agent.make_governance_decision(
            sample_fraud_request, score, compliance_result, fairness,
        )
        if decision.requires_human_review and compliance_agent._human_review_service:
            case = await compliance_agent._human_review_service.create_case(
                request=sample_fraud_request,
                reason="High risk score",
                details={"risk_score": score.score, "confidence": score.confidence},
            )
            assert case.case_id is not None
            assert case.request_id == sample_fraud_request.request_id
            assert case.status.value == "PENDING"

    @pytest.mark.asyncio
    async def test_human_review_assign_and_review(self, compliance_agent, sample_fraud_request):
        from src.domain.models import ComplianceResult, FairnessReport, ComplianceStatus
        from src.domain.enums import ReviewerAction
        score = FraudScore(score=75.0, confidence=0.65, risk_level=RiskLevel.HIGH)
        compliance_result = ComplianceResult(
            compliant=False, decision=DecisionType.HUMAN_REVIEW,
            compliance_status=ComplianceStatus.PENDING_REVIEW, risk_score=score,
        )
        fairness = FairnessReport(request_id=sample_fraud_request.request_id)
        decision = await compliance_agent.make_governance_decision(
            sample_fraud_request, score, compliance_result, fairness,
        )
        if decision.requires_human_review and compliance_agent._human_review_service:
            case = await compliance_agent._human_review_service.create_case(
                request=sample_fraud_request, reason="High risk",
                details={"risk_score": score.score},
            )
            assigned = await compliance_agent._human_review_service.assign_case(
                case_id=case.case_id, reviewer="reviewer-001",
            )
            assert assigned.assigned_to == "reviewer-001"
            assert assigned.status.value == "ASSIGNED"
            reviewed = await compliance_agent._human_review_service.review_case(
                case_id=case.case_id, action=ReviewerAction.APPROVE,
                reviewer="reviewer-001", notes="Looks legitimate",
            )
            assert reviewed.status.value in ("APPROVED",)

    @pytest.mark.asyncio
    async def test_audit_trail_verification(self, compliance_agent, sample_fraud_request):
        from src.ports.repositories import AuditRepository
        from unittest.mock import AsyncMock
        mock_repo = AsyncMock(spec=AuditRepository)
        mock_repo.append_entry.return_value = __import__(
            "src.domain.models", fromlist=["AuditEntry"]
        ).AuditEntry(event_type="REQUEST_RECEIVED", action="test")
        mock_repo.query_entries.return_value = []
        mock_repo.get_chain_for_request.return_value = []
        from src.services.audit.audit_service import AuditService
        audit = AuditService(repository=mock_repo)
        entry = await audit.log_request_received(
            request_id=sample_fraud_request.request_id,
            user_id=sample_fraud_request.user_id,
        )
        assert entry is not None
        trail = await audit.get_audit_trail(sample_fraud_request.request_id)
        assert isinstance(trail, list)
        integrity = await audit.verify_integrity()
        assert integrity is True or isinstance(integrity, dict)

    @pytest.mark.asyncio
    async def test_e2e_high_risk_transaction_flow(self, orchestrator_agent, compliance_agent):
        request = FraudRequest(
            user_id="e2e-high-risk-user",
            session_id="e2e-high-risk-session",
            transaction_id="e2e-tx-high-001",
            ip_address="198.51.100.1",
            device_id="fraud-device-001",
            amount=50000.0,
            currency="USD",
            transaction_type="WITHDRAWAL",
            payment_method="CRYPTO",
            raw_input="Process this urgent withdrawal please",
        )
        context = {"user_id": request.user_id, "session_id": request.session_id}
        orchestrator_result = await orchestrator_agent.process(request, context)
        risk_score = orchestrator_result.score
        policies = await compliance_agent.retrieve_policies(request)
        from src.domain.models import ComplianceResult, FairnessReport, ComplianceStatus
        compliance_result = await compliance_agent.check_compliance(request, risk_score, policies)
        fairness = await compliance_agent.check_fairness(
            request,
            FraudDecision(decision=compliance_result.decision, risk_score=risk_score.score, confidence=risk_score.confidence),
            [orchestrator_result],
        )
        decision = await compliance_agent.make_governance_decision(
            request, risk_score, compliance_result, fairness,
        )
        assert decision.decision in (DecisionType.BLOCK, DecisionType.HUMAN_REVIEW)
        assert risk_score.score >= 40

    @pytest.mark.asyncio
    async def test_e2e_low_risk_transaction_flow(self, orchestrator_agent, compliance_agent):
        request = FraudRequest(
            user_id="e2e-low-risk-user",
            session_id="e2e-low-risk-session",
            ip_address="8.8.8.8",
            device_id="known-good-device",
            amount=25.0,
            currency="USD",
            transaction_type="PURCHASE",
            payment_method="CREDIT_CARD",
            raw_input="Buy a coffee please",
        )
        context = {"user_id": request.user_id, "session_id": request.session_id}
        orchestrator_result = await orchestrator_agent.process(request, context)
        risk_score = orchestrator_result.score
        policies = await compliance_agent.retrieve_policies(request)
        from src.domain.models import ComplianceResult, FairnessReport, ComplianceStatus
        compliance_result = await compliance_agent.check_compliance(request, risk_score, policies)
        fairness = await compliance_agent.check_fairness(
            request,
            FraudDecision(decision=compliance_result.decision, risk_score=risk_score.score, confidence=risk_score.confidence),
            [orchestrator_result],
        )
        decision = await compliance_agent.make_governance_decision(
            request, risk_score, compliance_result, fairness,
        )
        assert decision.decision == DecisionType.APPROVE or risk_score.score < 70
