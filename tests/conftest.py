import asyncio
import uuid
from datetime import datetime, timedelta
from typing import Any, AsyncGenerator, Dict, List, Optional
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import AsyncClient, ASGITransport

from src.config import Settings, Environment
from src.domain.enums import (
    AgentType,
    DecisionType,
    GuardrailAction,
    InjectionType,
    PolicyType,
    PolicyStatus,
    ReviewStatus,
    ReviewerAction,
    RiskLevel,
    ComplianceStatus,
    EscalationReason,
    AuditEventType,
    PrivacyClassification,
)
from src.domain.models import (
    FraudRequest,
    FraudScore,
    FraudDecision,
    FraudResponse,
    AgentResult,
    GuardrailResult,
    PrivacyReport,
    ComplianceResult,
    ComplianceViolation,
    PolicyRule,
    ExplainabilityReport,
    FairnessReport,
    HumanReviewCase,
    AuditEntry,
    GovernanceReport,
)


@pytest.fixture(scope="session")
def event_loop():
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest.fixture
def test_settings() -> Settings:
    return Settings(
        environment=Environment.TESTING,
        debug=True,
        database_url="sqlite+aiosqlite:///./test_gaurdrail.db",
        redis_url="redis://localhost:6379/1",
        qdrant_url="http://localhost:6334",
        secret_key="test-secret-key",
        compliance_risk_threshold_approve=70.0,
        compliance_risk_threshold_review=89.0,
        compliance_risk_threshold_block=90.0,
        compliance_confidence_threshold=0.7,
        fairness_bias_threshold=0.1,
        rate_limit_per_minute=1000,
    )


@pytest_asyncio.fixture
async def test_db():
    with patch("src.infrastructure.database.connection.get_session") as mock:
        mock_session = AsyncMock()
        mock_session.__aenter__.return_value = mock_session
        mock.return_value = mock_session
        yield mock_session


@pytest_asyncio.fixture
async def test_redis():
    mock_redis = AsyncMock()
    mock_redis.get.return_value = None
    mock_redis.set.return_value = True
    mock_redis.delete.return_value = True
    return mock_redis


@pytest_asyncio.fixture
async def test_qdrant():
    mock_qdrant = AsyncMock()
    mock_qdrant.search.return_value = []
    mock_qdrant.upsert.return_value = True
    return mock_qdrant


@pytest.fixture
def sample_fraud_request() -> FraudRequest:
    return FraudRequest(
        request_id="test-req-001",
        user_id="user-001",
        session_id="session-001",
        transaction_id="tx-001",
        ip_address="192.168.1.100",
        user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
        device_id="device-001",
        amount=250.00,
        currency="USD",
        transaction_type="PURCHASE",
        merchant_id="merchant-001",
        payment_method="CREDIT_CARD",
        billing_address="123 Main St, City, State 12345",
        shipping_address="123 Main St, City, State 12345",
        metadata={"is_new_device": False, "user_tier": "standard"},
        raw_input="Process this transaction please",
        source="api",
    )


@pytest.fixture
def sample_agent_results() -> List[AgentResult]:
    return [
        AgentResult(
            agent_type=AgentType.DEVICE,
            agent_id="device_001",
            score=FraudScore(score=20.0, confidence=0.85, risk_level=RiskLevel.LOW, factors={}, explanations=[]),
            findings={"device_id_present": True},
            anomalies=[],
            confidence=0.85,
        ),
        AgentResult(
            agent_type=AgentType.BEHAVIOR,
            agent_id="behavior_001",
            score=FraudScore(score=15.0, confidence=0.80, risk_level=RiskLevel.LOW, factors={}, explanations=[]),
            findings={},
            anomalies=[],
            confidence=0.80,
        ),
        AgentResult(
            agent_type=AgentType.NETWORK,
            agent_id="network_001",
            score=FraudScore(score=10.0, confidence=0.82, risk_level=RiskLevel.LOW, factors={}, explanations=[]),
            findings={"ip_address": "192.168.1.100"},
            anomalies=[],
            confidence=0.82,
        ),
        AgentResult(
            agent_type=AgentType.TRANSACTION,
            agent_id="transaction_001",
            score=FraudScore(score=30.0, confidence=0.85, risk_level=RiskLevel.LOW, factors={}, explanations=[]),
            findings={"amount": 250.00},
            anomalies=[],
            confidence=0.85,
        ),
        AgentResult(
            agent_type=AgentType.BEHAVIORAL,
            agent_id="behavioral_001",
            score=FraudScore(score=5.0, confidence=0.75, risk_level=RiskLevel.LOW, factors={}, explanations=[]),
            findings={},
            anomalies=[],
            confidence=0.75,
        ),
    ]


@pytest.fixture
def sample_risk_score() -> FraudScore:
    return FraudScore(
        score=25.0,
        confidence=0.85,
        risk_level=RiskLevel.LOW,
        factors={"device_risk": 0.2, "amount_risk": 0.3},
        explanations=["Low risk transaction"],
    )


@pytest.fixture
def sample_guardrail_result_pass() -> GuardrailResult:
    return GuardrailResult(
        action=GuardrailAction.ALLOW,
        passed=True,
        violations=[],
        injection_type=InjectionType.NONE,
        risk_score=0.0,
    )


@pytest.fixture
def sample_guardrail_result_fail() -> GuardrailResult:
    return GuardrailResult(
        action=GuardrailAction.REJECT,
        passed=False,
        violations=["Prompt injection detected"],
        injection_type=InjectionType.PROMPT_INJECTION,
        risk_score=0.85,
    )


@pytest.fixture
def input_guardrail():
    from src.services.guardrails.input_guardrail import InputGuardrailServiceImpl
    return InputGuardrailServiceImpl()


@pytest.fixture
def output_guardrail():
    from src.services.guardrails.output_guardrail import OutputGuardrailServiceImpl
    return OutputGuardrailServiceImpl()


@pytest.fixture
def privacy_guardrail():
    from src.services.guardrails.privacy_guardrail import PrivacyGuardrailServiceImpl
    return PrivacyGuardrailServiceImpl()


@pytest.fixture
def compliance_engine():
    from src.services.compliance.compliance_engine import ComplianceEngine
    return ComplianceEngine(
        approve_threshold=70.0,
        review_threshold=89.0,
        block_threshold=90.0,
        min_confidence_for_auto=0.85,
        confidence_threshold=0.7,
    )


@pytest.fixture
def fairness_service():
    from src.services.compliance.fairness_service import FairnessService
    return FairnessService(
        bias_threshold=0.1,
        protected_attributes=["age", "gender", "race", "nationality"],
    )


@pytest.fixture
def policy_engine():
    from src.services.policy.policy_engine import PolicyEngine
    engine = PolicyEngine()
    return engine


@pytest.fixture
def compliance_agent(input_guardrail, output_guardrail, privacy_guardrail, compliance_engine, fairness_service):
    from src.agents.compliance_agent import ComplianceAgent
    return ComplianceAgent(
        input_guardrail=input_guardrail,
        output_guardrail=output_guardrail,
        privacy_guardrail=privacy_guardrail,
        compliance_engine=compliance_engine,
        fairness_service=fairness_service,
    )


@pytest.fixture
def orchestrator_agent(compliance_agent):
    from src.agents.orchestrator_agent import OrchestratorAgent
    from src.agents.device_agent import DeviceAgent
    from src.agents.behavior_agent import BehaviorAgent
    from src.agents.network_agent import NetworkAgent
    from src.agents.transaction_agent import TransactionAgent
    from src.agents.behavioral_agent import BehavioralAgent
    from src.services.risk_engine import RiskEngine
    return OrchestratorAgent(
        device_agent=DeviceAgent(),
        behavior_agent=BehaviorAgent(),
        network_agent=NetworkAgent(),
        transaction_agent=TransactionAgent(),
        behavioral_agent=BehavioralAgent(),
        compliance_agent=compliance_agent,
        risk_engine=RiskEngine(),
    )


@pytest_asyncio.fixture
async def test_client(test_settings) -> AsyncGenerator[AsyncClient, None]:
    with patch("src.config.settings", test_settings):
        with patch("src.api.dependencies.get_settings", return_value=test_settings):
            with patch("src.api.app.settings", test_settings):
                from src.api.app import create_app
                app = create_app()
                transport = ASGITransport(app=app)
                async with AsyncClient(transport=transport, base_url="http://test") as client:
                    yield client


@pytest.fixture
def sample_decision() -> FraudDecision:
    return FraudDecision(
        decision=DecisionType.APPROVE,
        risk_score=25.0,
        confidence=0.85,
        explanation=ExplainabilityReport(
            decision=DecisionType.APPROVE,
            risk_score=25.0,
            confidence=0.85,
            reasons=["Low risk"],
            human_readable_summary="Transaction approved",
        ),
    )


@pytest.fixture
def sample_policy_rule() -> PolicyRule:
    return PolicyRule(
        policy_id="pol-001",
        policy_type=PolicyType.FRAUD,
        name="High Amount Policy",
        description="Blocks transactions over $10,000",
        status=PolicyStatus.ACTIVE,
        conditions={
            "rule": "amount > 10000",
            "logic": "AND",
            "rules": {"amount": {"min": 10000}},
        },
        actions={
            "decision": "BLOCK",
            "violation_type": "high_amount",
            "severity": "HIGH",
            "remediation": "Reduce amount or contact support",
        },
        priority=100,
        jurisdiction="US",
    )
