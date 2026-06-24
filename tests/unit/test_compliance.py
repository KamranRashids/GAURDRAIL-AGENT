import pytest
from src.domain.enums import DecisionType, ComplianceStatus, RiskLevel, PolicyType, PolicyStatus
from src.domain.models import FraudRequest, FraudScore, PolicyRule, ComplianceViolation
from src.domain.exceptions import ComplianceViolationError


class TestComplianceEngine:

    @pytest.mark.asyncio
    async def test_approve_low_risk(self, compliance_engine, sample_fraud_request):
        score = FraudScore(score=20.0, confidence=0.95, risk_level=RiskLevel.LOW)
        result = await compliance_engine.check_compliance(sample_fraud_request, score, [])
        assert result.compliant is True
        assert result.decision == DecisionType.APPROVE
        assert result.compliance_status == ComplianceStatus.COMPLIANT

    @pytest.mark.asyncio
    async def test_block_high_risk(self, compliance_engine, sample_fraud_request):
        score = FraudScore(score=95.0, confidence=0.95, risk_level=RiskLevel.CRITICAL)
        result = await compliance_engine.check_compliance(sample_fraud_request, score, [])
        assert result.compliant is False
        assert result.decision == DecisionType.BLOCK
        assert result.compliance_status == ComplianceStatus.VIOLATION

    @pytest.mark.asyncio
    async def test_human_review_medium_risk(self, compliance_engine, sample_fraud_request):
        score = FraudScore(score=75.0, confidence=0.80, risk_level=RiskLevel.HIGH)
        result = await compliance_engine.check_compliance(sample_fraud_request, score, [])
        assert result.decision == DecisionType.HUMAN_REVIEW
        assert result.requires_human_review is True
        assert result.compliance_status == ComplianceStatus.PENDING_REVIEW

    @pytest.mark.asyncio
    async def test_human_review_low_confidence(self, compliance_engine, sample_fraud_request):
        score = FraudScore(score=30.0, confidence=0.40, risk_level=RiskLevel.LOW)
        result = await compliance_engine.check_compliance(sample_fraud_request, score, [])
        assert result.decision == DecisionType.HUMAN_REVIEW
        assert result.requires_human_review is True

    @pytest.mark.asyncio
    async def test_policy_triggers_violation(self, compliance_engine, sample_fraud_request):
        score = FraudScore(score=50.0, confidence=0.90, risk_level=RiskLevel.MEDIUM)
        policies = [
            PolicyRule(
                policy_id="pol-high-amount",
                policy_type=PolicyType.FRAUD,
                name="High Amount",
                description="Blocks high amounts",
                conditions={"logic": "AND", "rules": {"amount": {"min": 100}}},
                actions={"decision": "BLOCK", "violation_type": "high_amount", "severity": "HIGH"},
                priority=50,
            )
        ]
        result = await compliance_engine.check_compliance(sample_fraud_request, score, policies)
        assert len(result.triggered_policies) > 0
        assert len(result.violations) > 0

    @pytest.mark.asyncio
    async def test_policy_conflict_detection(self, compliance_engine):
        policies = [
            PolicyRule(
                policy_id="p1", policy_type=PolicyType.FRAUD, name="P1", description="",
                conditions={}, actions={"decision": "APPROVE"}, priority=10,
            ),
            PolicyRule(
                policy_id="p2", policy_type=PolicyType.FRAUD, name="P2", description="",
                conditions={}, actions={"decision": "BLOCK"}, priority=20,
            ),
        ]
        conflicts = compliance_engine._detect_policy_conflicts(policies)
        assert len(conflicts) > 0
        assert conflicts[0]["type"] == "DECISION_CONFLICT"

    @pytest.mark.asyncio
    async def test_evaluate_decision(self, compliance_engine, sample_fraud_request):
        score = FraudScore(score=85.0, confidence=0.90, risk_level=RiskLevel.HIGH)
        decision = await compliance_engine.evaluate_decision(sample_fraud_request, score, [])
        assert decision.decision == DecisionType.HUMAN_REVIEW
        assert decision.requires_human_review is True

    @pytest.mark.asyncio
    async def test_validate_output(self, compliance_engine, sample_fraud_request):
        from src.domain.models import FraudResponse, FraudDecision
        score = FraudScore(score=20.0, confidence=0.95, risk_level=RiskLevel.LOW)
        result = await compliance_engine.validate_output(
            FraudResponse(
                request_id="test", user_id="u1", transaction_id="t1",
                decision=FraudDecision(decision=DecisionType.APPROVE, risk_score=20.0, confidence=0.95),
                compliance_result=None,
                processing_time_ms=0,
            )
        )
        assert result.compliant is True
        assert result.decision == DecisionType.APPROVE

    @pytest.mark.asyncio
    async def test_empty_policies_no_effect(self, compliance_engine, sample_fraud_request):
        score = FraudScore(score=60.0, confidence=0.90, risk_level=RiskLevel.MEDIUM)
        result = await compliance_engine.check_compliance(sample_fraud_request, score, [])
        assert not result.violations
        assert not result.triggered_policies

    @pytest.mark.asyncio
    async def test_escalation_reason_high_risk(self, compliance_engine, sample_fraud_request):
        score = FraudScore(score=95.0, confidence=0.90, risk_level=RiskLevel.CRITICAL)
        result = await compliance_engine.check_compliance(sample_fraud_request, score, [])
        assert result.escalation_reason is not None

    @pytest.mark.asyncio
    async def test_multiple_policies_all_active(self, compliance_engine, sample_fraud_request):
        score = FraudScore(score=80.0, confidence=0.90, risk_level=RiskLevel.HIGH)
        policies = [
            PolicyRule(policy_id="p1", policy_type=PolicyType.FRAUD, name="P1", description="",
                       conditions={"logic": "AND", "rules": {"amount": {"min": 100}}},
                       actions={"decision": "REVIEW", "violation_type": "test"}, priority=10),
            PolicyRule(policy_id="p2", policy_type=PolicyType.SECURITY, name="P2", description="",
                       conditions={"logic": "AND", "rules": {"risk_score": {"min": 50}}},
                       actions={"decision": "BLOCK", "violation_type": "test2"}, priority=20),
        ]
        result = await compliance_engine.check_compliance(sample_fraud_request, score, policies)
        assert len(result.violations) > 0

    @pytest.mark.asyncio
    async def test_decision_override_for_block_policy(self, compliance_engine, sample_fraud_request):
        score = FraudScore(score=30.0, confidence=0.95, risk_level=RiskLevel.LOW)
        policies = [
            PolicyRule(
                policy_id="p-block",
                policy_type=PolicyType.FRAUD,
                name="Block Policy",
                description="",
                conditions={"logic": "AND", "rules": {"amount": {"min": 0}}},
                actions={"decision": "BLOCK", "violation_type": "block_test", "severity": "CRITICAL"},
                priority=100,
            )
        ]
        result = await compliance_engine.check_compliance(sample_fraud_request, score, policies)
        triggered_ids = [p.policy_id for p in result.triggered_policies]
        assert "p-block" in triggered_ids
