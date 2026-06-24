import logging
from typing import AsyncGenerator, Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from src.config import Settings, settings as app_settings
from src.domain.exceptions import AuthenticationError, AuthorizationError

logger = logging.getLogger(__name__)

_bearer_scheme = HTTPBearer(auto_error=False)


async def get_settings() -> Settings:
    return app_settings


async def get_db_session():
    try:
        from src.infrastructure.database.connection import get_session
        async with get_session() as session:
            yield session
    except ImportError:
        yield None


async def get_redis():
    try:
        from src.infrastructure.redis.client import RedisClient
        client = RedisClient()
        yield client
    except ImportError:
        yield None


async def get_qdrant():
    try:
        from src.infrastructure.qdrant.client import QdrantClientWrapper
        client = QdrantClientWrapper()
        yield client
    except ImportError:
        yield None


async def get_audit_service():
    from src.services.audit.audit_service import AuditService
    from src.infrastructure.database.repository import AuditDatabaseRepository
    repo = AuditDatabaseRepository()
    return AuditService(repository=repo)


async def get_policy_engine():
    from src.services.policy.policy_engine import PolicyEngine
    return PolicyEngine()


async def get_compliance_engine():
    from src.services.compliance.compliance_engine import ComplianceEngine
    return ComplianceEngine()


async def get_fairness_service():
    from src.services.compliance.fairness_service import FairnessService
    return FairnessService()


async def get_explainability_engine():
    from src.services.compliance.explainability_engine import ExplainabilityEngine
    return ExplainabilityEngine()


async def get_human_review_service():
    from src.services.compliance.human_review_service import HumanReviewService
    return HumanReviewService()


async def get_input_guardrail():
    from src.services.guardrails.input_guardrail import InputGuardrailServiceImpl
    return InputGuardrailServiceImpl()


async def get_output_guardrail():
    from src.services.guardrails.output_guardrail import OutputGuardrailServiceImpl
    return OutputGuardrailServiceImpl()


async def get_privacy_guardrail():
    from src.services.guardrails.privacy_guardrail import PrivacyGuardrailServiceImpl
    return PrivacyGuardrailServiceImpl()


async def get_validation_service():
    from src.services.validation_service import FraudValidationService
    return FraudValidationService()


async def get_compliance_agent(
    input_guardrail=Depends(get_input_guardrail),
    output_guardrail=Depends(get_output_guardrail),
    privacy_guardrail=Depends(get_privacy_guardrail),
    compliance_engine=Depends(get_compliance_engine),
    policy_engine=Depends(get_policy_engine),
    fairness_service=Depends(get_fairness_service),
    explainability_engine=Depends(get_explainability_engine),
    human_review_service=Depends(get_human_review_service),
    audit_service=Depends(get_audit_service),
):
    from src.agents.compliance_agent import ComplianceAgent
    return ComplianceAgent(
        input_guardrail=input_guardrail,
        output_guardrail=output_guardrail,
        privacy_guardrail=privacy_guardrail,
        compliance_engine=compliance_engine,
        policy_engine=policy_engine,
        fairness_service=fairness_service,
        explainability_engine=explainability_engine,
        human_review_service=human_review_service,
        audit_service=audit_service,
    )


async def get_orchestrator_agent(
    compliance_agent=Depends(get_compliance_agent),
    audit_service=Depends(get_audit_service),
):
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
        audit_service=audit_service,
    )


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer_scheme),
    settings: Settings = Depends(get_settings),
) -> str:
    if credentials is None:
        raise AuthenticationError("Missing authentication credentials")
    token = credentials.credentials
    try:
        import jwt
        payload = jwt.decode(token, settings.secret_key, algorithms=[settings.jwt_algorithm])
        user_id: str = payload.get("sub", "")
        if not user_id:
            raise AuthenticationError("Invalid token payload")
        return user_id
    except jwt.ExpiredSignatureError:
        raise AuthenticationError("Token has expired")
    except jwt.InvalidTokenError:
        raise AuthenticationError("Invalid token")
    except ImportError:
        if settings.is_production:
            raise AuthenticationError("JWT authentication unavailable")
        return "test_user"
