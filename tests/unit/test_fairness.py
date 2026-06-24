import pytest
from src.domain.enums import DecisionType, RiskLevel, AgentType
from src.domain.models import FraudRequest, FraudDecision, FraudScore, AgentResult


class TestFairnessService:

    @pytest.mark.asyncio
    async def test_evaluate_bias_no_bias(self, fairness_service, sample_fraud_request):
        decision = FraudDecision(
            decision=DecisionType.APPROVE,
            risk_score=25.0,
            confidence=0.95,
        )
        report = await fairness_service.evaluate_bias(sample_fraud_request, decision, [])
        assert report.bias_detected is False
        assert report.bias_score < 0.1
        assert report.escalated is False

    @pytest.mark.asyncio
    async def test_evaluate_bias_with_age_bias(self, fairness_service):
        request = FraudRequest(
            user_id="user-bias", session_id="session-bias",
            metadata={"age": 19, "gender": "female"},
        )
        decision = FraudDecision(
            decision=DecisionType.BLOCK,
            risk_score=85.0,
            confidence=0.95,
        )
        report = await fairness_service.evaluate_bias(request, decision, [])
        assert report.bias_detected or len(report.decision_bias) > 0

    @pytest.mark.asyncio
    async def test_age_bias_young(self, fairness_service):
        request = FraudRequest(
            user_id="young", session_id="s1",
            metadata={"age": 18},
        )
        decision = FraudDecision(decision=DecisionType.APPROVE, risk_score=50.0, confidence=0.8)
        report = await fairness_service.evaluate_bias(request, decision, [])
        age_biases = {k: v for k, v in report.decision_bias.items() if "age" in k}
        assert len(age_biases) > 0

    @pytest.mark.asyncio
    async def test_age_bias_elderly(self, fairness_service):
        request = FraudRequest(
            user_id="elderly", session_id="s1",
            metadata={"age": 75},
        )
        decision = FraudDecision(decision=DecisionType.APPROVE, risk_score=50.0, confidence=0.8)
        report = await fairness_service.evaluate_bias(request, decision, [])
        age_biases = {k: v for k, v in report.decision_bias.items() if "age" in k}
        assert len(age_biases) > 0

    @pytest.mark.asyncio
    async def test_feature_bias_low_confidence(self, fairness_service):
        results = [
            AgentResult(
                agent_type=AgentType.DEVICE, agent_id="d1",
                findings={"risk": 50}, anomalies=[], confidence=0.3,
            ),
        ]
        report = await fairness_service.check_feature_fairness(results)
        assert report.bias_detected or report.bias_score > 0

    @pytest.mark.asyncio
    async def test_confidence_bias_detection(self, fairness_service):
        results = [
            AgentResult(agent_type=AgentType.DEVICE, agent_id="d1",
                        score=FraudScore(score=50, confidence=0.95, risk_level=RiskLevel.MEDIUM),
                        findings={}, anomalies=[], confidence=0.95),
            AgentResult(agent_type=AgentType.BEHAVIOR, agent_id="b1",
                        score=FraudScore(score=50, confidence=0.30, risk_level=RiskLevel.MEDIUM),
                        findings={}, anomalies=[], confidence=0.30),
        ]
        biases = await fairness_service._evaluate_confidence_bias(results)
        assert len(biases) > 0

    @pytest.mark.asyncio
    async def test_escalation_high_bias(self, fairness_service):
        request = FraudRequest(
            user_id="escalate", session_id="s1",
            metadata={"age": 18},
        )
        decision = FraudDecision(decision=DecisionType.BLOCK, risk_score=95.0, confidence=1.0)
        report = await fairness_service.evaluate_bias(request, decision, [])
        if report.bias_detected and report.bias_score > 0.2:
            assert report.escalated is True

    @pytest.mark.asyncio
    async def test_recommendations_generated(self, fairness_service):
        request = FraudRequest(
            user_id="rec", session_id="s1",
            metadata={"age": 18, "gender": "female"},
        )
        decision = FraudDecision(decision=DecisionType.APPROVE, risk_score=50.0, confidence=0.8)
        report = await fairness_service.evaluate_bias(request, decision, [])
        assert len(report.recommendations) > 0

    @pytest.mark.asyncio
    async def test_decision_fairness_check(self, fairness_service, sample_fraud_request):
        score = FraudScore(score=50.0, confidence=0.85, risk_level=RiskLevel.MEDIUM)
        report = await fairness_service.check_decision_fairness(sample_fraud_request, score)
        assert isinstance(report.bias_score, float)

    @pytest.mark.asyncio
    async def test_amount_bias_high_value(self, fairness_service):
        request = FraudRequest(
            user_id="rich", session_id="s1",
            amount=50000.0,
            metadata={"amount": 50000.0},
        )
        score = FraudScore(score=80.0, confidence=0.90, risk_level=RiskLevel.HIGH)
        report = await fairness_service.check_decision_fairness(request, score)
        amount_biases = {k: v for k, v in report.decision_bias.items() if "amount" in k}
        assert len(amount_biases) > 0

    @pytest.mark.asyncio
    async def test_get_fairness_stats(self, fairness_service):
        from datetime import datetime, timedelta
        end = datetime.utcnow()
        start = end - timedelta(days=7)
        stats = await fairness_service.get_fairness_stats(start, end)
        assert "period_start" in stats
        assert "bias_threshold" in stats

    @pytest.mark.asyncio
    async def test_protected_attributes_analyzed(self, fairness_service):
        request = FraudRequest(
            user_id="attr-test", session_id="s1",
            metadata={"age": 30, "gender": "male", "nationality": "US"},
        )
        decision = FraudDecision(decision=DecisionType.APPROVE, risk_score=20.0, confidence=0.9)
        report = await fairness_service.evaluate_bias(request, decision, [])
        assert len(report.protected_attributes_analyzed) > 0
