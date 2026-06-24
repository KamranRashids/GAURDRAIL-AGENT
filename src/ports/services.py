from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Dict, List, Optional

from src.domain.enums import (
    GuardrailAction,
    DecisionType,
    ReviewStatus,
    ReviewerAction,
)
from src.domain.models import (
    FraudRequest,
    FraudResponse,
    FraudScore,
    FraudDecision,
    GuardrailResult,
    PrivacyReport,
    ComplianceResult,
    PolicyRule,
    ExplainabilityReport,
    FairnessReport,
    HumanReviewCase,
    AuditEntry,
    GovernanceReport,
    EscalationRecord,
)


class GuardrailService(ABC):
    @abstractmethod
    async def inspect(self, request: FraudRequest) -> GuardrailResult:
        ...


class InputGuardrailService(GuardrailService):
    @abstractmethod
    async def check_prompt_injection(self, text: str) -> GuardrailResult:
        ...

    @abstractmethod
    async def check_jailbreak(self, text: str) -> GuardrailResult:
        ...

    @abstractmethod
    async def check_role_override(self, text: str) -> GuardrailResult:
        ...

    @abstractmethod
    async def check_system_prompt_extraction(self, text: str) -> GuardrailResult:
        ...

    @abstractmethod
    async def check_sql_injection(self, text: str) -> GuardrailResult:
        ...

    @abstractmethod
    async def check_xss(self, text: str) -> GuardrailResult:
        ...

    @abstractmethod
    async def check_command_injection(self, text: str) -> GuardrailResult:
        ...

    @abstractmethod
    async def check_malicious_payloads(self, text: str) -> GuardrailResult:
        ...

    @abstractmethod
    async def detect_secrets(self, text: str) -> GuardrailResult:
        ...

    @abstractmethod
    async def check_all(self, text: str) -> GuardrailResult:
        ...


class OutputGuardrailService(GuardrailService):
    @abstractmethod
    async def check_safety(self, text: str) -> GuardrailResult:
        ...

    @abstractmethod
    async def check_policy_compliance(self, text: str) -> GuardrailResult:
        ...

    @abstractmethod
    async def check_data_leakage(self, text: str) -> GuardrailResult:
        ...

    @abstractmethod
    async def check_hallucination_risk(self, text: str) -> GuardrailResult:
        ...

    @abstractmethod
    async def check_regulatory_compliance(self, text: str) -> GuardrailResult:
        ...

    @abstractmethod
    async def validate_all(self, text: str) -> GuardrailResult:
        ...


class PrivacyGuardrailService(ABC):
    @abstractmethod
    async def classify_pii(self, text: str) -> PrivacyReport:
        ...

    @abstractmethod
    async def redact_pii(self, text: str, report: PrivacyReport) -> str:
        ...

    @abstractmethod
    async def mask_pii(self, text: str, report: PrivacyReport) -> str:
        ...

    @abstractmethod
    async def hash_pii(self, text: str, report: PrivacyReport) -> str:
        ...

    @abstractmethod
    async def process(self, text: str, action: GuardrailAction) -> PrivacyReport:
        ...


class ComplianceService(ABC):
    @abstractmethod
    async def check_compliance(
        self, request: FraudRequest, risk_score: FraudScore, policies: List[PolicyRule]
    ) -> ComplianceResult:
        ...

    @abstractmethod
    async def evaluate_decision(
        self, request: FraudRequest, risk_score: FraudScore, agent_results: List
    ) -> FraudDecision:
        ...

    @abstractmethod
    async def validate_output(self, response: FraudResponse) -> ComplianceResult:
        ...


class PolicyService(ABC):
    @abstractmethod
    async def get_relevant_policies(self, context: Dict[str, Any]) -> List[PolicyRule]:
        ...

    @abstractmethod
    async def evaluate_policy(self, policy: PolicyRule, context: Dict[str, Any]) -> bool:
        ...

    @abstractmethod
    async def get_policy_by_id(self, policy_id: str) -> Optional[PolicyRule]:
        ...

    @abstractmethod
    async def create_policy(self, policy: PolicyRule) -> PolicyRule:
        ...

    @abstractmethod
    async def update_policy(self, policy: PolicyRule) -> PolicyRule:
        ...


class ExplainabilityService(ABC):
    @abstractmethod
    async def generate_report(
        self,
        request: FraudRequest,
        decision: FraudDecision,
        agent_results: List,
        policies: List[PolicyRule],
        compliance_result: Optional[ComplianceResult] = None,
    ) -> ExplainabilityReport:
        ...

    @abstractmethod
    def summarize_decision(self, report: ExplainabilityReport) -> str:
        ...


class FairnessService(ABC):
    @abstractmethod
    async def evaluate_bias(
        self, request: FraudRequest, decision: FraudDecision, agent_results: List
    ) -> FairnessReport:
        ...

    @abstractmethod
    async def check_decision_fairness(
        self, request: FraudRequest, risk_score: FraudScore
    ) -> FairnessReport:
        ...

    @abstractmethod
    async def check_feature_fairness(
        self, agent_results: List
    ) -> FairnessReport:
        ...

    @abstractmethod
    async def get_fairness_stats(
        self, start_time: datetime, end_time: datetime
    ) -> Dict[str, Any]:
        ...


class HumanReviewService(ABC):
    @abstractmethod
    async def create_case(
        self,
        request: FraudRequest,
        reason: str,
        details: Dict[str, Any],
    ) -> HumanReviewCase:
        ...

    @abstractmethod
    async def get_case(self, case_id: str) -> Optional[HumanReviewCase]:
        ...

    @abstractmethod
    async def assign_case(self, case_id: str, reviewer: str) -> HumanReviewCase:
        ...

    @abstractmethod
    async def review_case(
        self,
        case_id: str,
        action: ReviewerAction,
        reviewer: str,
        notes: Optional[str] = None,
        override_decision: Optional[DecisionType] = None,
    ) -> HumanReviewCase:
        ...

    @abstractmethod
    async def escalate_case(self, case_id: str) -> HumanReviewCase:
        ...

    @abstractmethod
    async def get_pending_cases(self) -> List[HumanReviewCase]:
        ...

    @abstractmethod
    async def timeout_cases(self) -> List[HumanReviewCase]:
        ...


class AuditService(ABC):
    @abstractmethod
    async def log(self, entry: AuditEntry) -> AuditEntry:
        ...

    @abstractmethod
    async def get_audit_trail(
        self, request_id: str
    ) -> List[AuditEntry]:
        ...

    @abstractmethod
    async def verify_integrity(self) -> bool:
        ...

    @abstractmethod
    async def generate_audit_report(
        self, start_time: datetime, end_time: datetime
    ) -> GovernanceReport:
        ...


class MonitoringService(ABC):
    @abstractmethod
    async def record_request(self, request: FraudRequest) -> None:
        ...

    @abstractmethod
    async def record_decision(self, decision: FraudDecision) -> None:
        ...

    @abstractmethod
    async def record_guardrail_event(self, result: GuardrailResult) -> None:
        ...

    @abstractmethod
    async def record_metric(self, name: str, value: float, tags: Dict[str, str]) -> None:
        ...

    @abstractmethod
    async def get_dashboard_data(self) -> Dict[str, Any]:
        ...


class RiskEngineService(ABC):
    @abstractmethod
    async def calculate_risk(
        self, request: FraudRequest, agent_results: List
    ) -> FraudScore:
        ...

    @abstractmethod
    async def aggregate_scores(self, scores: List[FraudScore]) -> FraudScore:
        ...


class FraudPatternService(ABC):
    @abstractmethod
    async def analyze_patterns(self, request: FraudRequest) -> Dict[str, Any]:
        ...

    @abstractmethod
    async def check_known_patterns(self, request: FraudRequest) -> List[str]:
        ...


class VelocityCheckService(ABC):
    @abstractmethod
    async def check_velocity(self, request: FraudRequest) -> Dict[str, Any]:
        ...

    @abstractmethod
    async def check_ip_velocity(self, ip_address: str) -> Dict[str, Any]:
        ...

    @abstractmethod
    async def check_user_velocity(self, user_id: str) -> Dict[str, Any]:
        ...

    @abstractmethod
    async def check_device_velocity(self, device_id: str) -> Dict[str, Any]:
        ...


class ValidationService(ABC):
    @abstractmethod
    async def validate_request(self, request: FraudRequest) -> FraudRequest:
        ...

    @abstractmethod
    async def validate_amount(self, amount: float) -> bool:
        ...

    @abstractmethod
    async def validate_user(self, user_id: str) -> bool:
        ...

    @abstractmethod
    async def sanitize_input(self, text: str) -> str:
        ...
