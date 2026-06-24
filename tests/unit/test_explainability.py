import pytest
from src.domain.enums import DecisionType, RiskLevel, AgentType
from src.domain.models import (
    FraudRequest, FraudDecision, ExplainabilityReport,
    AgentResult, FraudScore, ComplianceResult, ComplianceViolation,
    ComplianceStatus, PolicyRule, PolicyType, PolicyStatus,
)
from src.services.compliance.explainability_engine import ExplainabilityEngine


class TestExplainabilityEngine:

    @pytest.fixture
    def explainer(self):
        return ExplainabilityEngine()

    @pytest.mark.asyncio
    async def test_generate_report_approve(self, explainer, sample_fraud_request):
        decision = FraudDecision(
            decision=DecisionType.APPROVE,
            risk_score=25.0,
            confidence=0.95,
        )
        report = await explainer.generate_report(
            request=sample_fraud_request,
            decision=decision,
            agent_results=[],
            policies=[],
        )
        assert report.decision == DecisionType.APPROVE
        assert report.risk_score == 25.0
        assert report.confidence == 0.95
        assert len(report.reasons) > 0
        assert len(report.human_readable_summary) > 0

    @pytest.mark.asyncio
    async def test_generate_report_block(self, explainer, sample_fraud_request):
        decision = FraudDecision(
            decision=DecisionType.BLOCK,
            risk_score=95.0,
            confidence=0.99,
        )
        report = await explainer.generate_report(
            request=sample_fraud_request,
            decision=decision,
            agent_results=[],
            policies=[],
        )
        assert report.decision == DecisionType.BLOCK
        assert "block" in report.human_readable_summary.lower()

    @pytest.mark.asyncio
    async def test_generate_report_human_review(self, explainer, sample_fraud_request):
        decision = FraudDecision(
            decision=DecisionType.HUMAN_REVIEW,
            risk_score=75.0,
            confidence=0.60,
        )
        report = await explainer.generate_report(
            request=sample_fraud_request,
            decision=decision,
            agent_results=[],
            policies=[],
        )
        assert report.decision == DecisionType.HUMAN_REVIEW
        assert "review" in report.human_readable_summary.lower()

    @pytest.mark.asyncio
    async def test_contributing_factors(self, explainer, sample_fraud_request):
        decision = FraudDecision(
            decision=DecisionType.APPROVE,
            risk_score=50.0,
            confidence=0.85,
        )
        report = await explainer.generate_report(
            request=sample_fraud_request,
            decision=decision,
            agent_results=[],
            policies=[],
        )
        assert "risk_score_factor" in report.contributing_factors
        assert "confidence_factor" in report.contributing_factors

    @pytest.mark.asyncio
    async def test_agent_contributions(self, explainer, sample_fraud_request):
        decision = FraudDecision(decision=DecisionType.APPROVE, risk_score=30.0, confidence=0.85)
        results = [
            AgentResult(agent_type=AgentType.DEVICE, agent_id="d1",
                        score=FraudScore(score=50, confidence=0.9, risk_level=RiskLevel.MEDIUM),
                        findings={}, anomalies=[], confidence=0.9),
            AgentResult(agent_type=AgentType.TRANSACTION, agent_id="t1",
                        score=FraudScore(score=30, confidence=0.8, risk_level=RiskLevel.LOW),
                        findings={}, anomalies=[], confidence=0.8),
        ]
        report = await explainer.generate_report(
            request=sample_fraud_request,
            decision=decision,
            agent_results=results,
            policies=[],
        )
        assert len(report.agent_contributions) > 0
        assert AgentType.DEVICE in report.agent_contributions or AgentType.TRANSACTION in report.agent_contributions

    @pytest.mark.asyncio
    async def test_policies_applied(self, explainer, sample_fraud_request):
        decision = FraudDecision(decision=DecisionType.APPROVE, risk_score=30.0, confidence=0.85)
        policies = [
            PolicyRule(policy_id="p1", policy_type=PolicyType.FRAUD, name="Policy 1",
                       description="Test policy", version="1.0", status=PolicyStatus.ACTIVE,
                       priority=10, jurisdiction="US"),
        ]
        report = await explainer.generate_report(
            request=sample_fraud_request,
            decision=decision,
            agent_results=[],
            policies=policies,
        )
        assert len(report.policies_applied) == 1
        assert report.policies_applied[0]["policy_id"] == "p1"

    @pytest.mark.asyncio
    async def test_technical_details(self, explainer, sample_fraud_request):
        decision = FraudDecision(decision=DecisionType.APPROVE, risk_score=25.0, confidence=0.95)
        report = await explainer.generate_report(
            request=sample_fraud_request,
            decision=decision,
            agent_results=[],
            policies=[],
        )
        assert "request_id" in report.technical_details
        assert report.technical_details["request_id"] == sample_fraud_request.request_id

    @pytest.mark.asyncio
    async def test_summarize_decision(self, explainer, sample_fraud_request):
        decision = FraudDecision(decision=DecisionType.APPROVE, risk_score=25.0, confidence=0.95)
        report = await explainer.generate_report(
            request=sample_fraud_request,
            decision=decision,
            agent_results=[],
            policies=[],
        )
        summary = explainer.summarize_decision(report)
        assert summary == report.human_readable_summary

    @pytest.mark.asyncio
    async def test_deep_explanation_reasons(self, explainer, sample_fraud_request):
        explainer._explanation_depth = 3
        decision = FraudDecision(decision=DecisionType.BLOCK, risk_score=90.0, confidence=0.95)
        compliance_result = ComplianceResult(
            compliant=False,
            decision=DecisionType.BLOCK,
            compliance_status=ComplianceStatus.VIOLATION,
            violations=[
                ComplianceViolation(
                    policy_id="pv1", policy_name="High Risk",
                    violation_type="high_risk", severity=RiskLevel.CRITICAL,
                    description="Critical risk violation",
                ),
            ],
            risk_score=FraudScore(score=90.0, confidence=0.95, risk_level=RiskLevel.CRITICAL),
        )
        report = await explainer.generate_report(
            request=sample_fraud_request,
            decision=decision,
            agent_results=[],
            policies=[],
            compliance_result=compliance_result,
        )
        policy_reasons = [r for r in report.reasons if "Policy violation" in r]
        assert len(policy_reasons) > 0

    @pytest.mark.asyncio
    async def test_generated_at_and_by(self, explainer, sample_fraud_request):
        decision = FraudDecision(decision=DecisionType.APPROVE, risk_score=10.0, confidence=0.99)
        report = await explainer.generate_report(
            request=sample_fraud_request,
            decision=decision,
            agent_results=[],
            policies=[],
        )
        assert report.generated_at is not None
        assert report.generated_by == "ComplianceGuardrailAgent"
