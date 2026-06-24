from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional
from src.domain.models import FraudRequest, AgentResult, FraudScore, FraudDecision


class BaseAgent(ABC):
    agent_name: str = "base"
    agent_version: str = "1.0.0"

    @abstractmethod
    async def initialize(self) -> None:
        ...

    @abstractmethod
    async def process(self, request: FraudRequest, context: Dict[str, Any]) -> AgentResult:
        ...

    @abstractmethod
    async def cleanup(self) -> None:
        ...

    @abstractmethod
    async def health_check(self) -> bool:
        ...


class DeviceAgentProtocol(BaseAgent):
    agent_name: str = "device"

    @abstractmethod
    async def analyze_device(self, device_id: str, user_agent: str) -> Dict[str, Any]:
        ...

    @abstractmethod
    async def check_device_reputation(self, device_id: str) -> FraudScore:
        ...


class BehaviorAgentProtocol(BaseAgent):
    agent_name: str = "behavior"

    @abstractmethod
    async def analyze_behavior(self, user_id: str, session_id: str) -> Dict[str, Any]:
        ...

    @abstractmethod
    async def check_behavior_anomalies(self, user_id: str) -> List[str]:
        ...


class NetworkAgentProtocol(BaseAgent):
    agent_name: str = "network"

    @abstractmethod
    async def analyze_network(self, ip_address: str) -> Dict[str, Any]:
        ...

    @abstractmethod
    async def check_vpn(self, ip_address: str) -> bool:
        ...

    @abstractmethod
    async def check_proxy(self, ip_address: str) -> bool:
        ...

    @abstractmethod
    async def check_tor(self, ip_address: str) -> bool:
        ...


class TransactionAgentProtocol(BaseAgent):
    agent_name: str = "transaction"

    @abstractmethod
    async def analyze_transaction(self, request: FraudRequest) -> Dict[str, Any]:
        ...

    @abstractmethod
    async def check_transaction_anomalies(self, request: FraudRequest) -> List[str]:
        ...


class BehavioralAgentProtocol(BaseAgent):
    agent_name: str = "behavioral"

    @abstractmethod
    async def analyze_behavioral_patterns(self, user_id: str) -> Dict[str, Any]:
        ...

    @abstractmethod
    async def check_biometrics(self, session_data: Dict[str, Any]) -> Dict[str, Any]:
        ...


class OrchestratorAgentProtocol(BaseAgent):
    agent_name: str = "orchestrator"

    @abstractmethod
    async def orchestrate(
        self,
        request: FraudRequest,
        device_result: Optional[AgentResult],
        behavior_result: Optional[AgentResult],
        network_result: Optional[AgentResult],
        transaction_result: Optional[AgentResult],
        behavioral_result: Optional[AgentResult],
    ) -> FraudDecision:
        ...

    @abstractmethod
    async def aggregate_results(self, results: List[AgentResult]) -> FraudScore:
        ...


class ComplianceAgentProtocol(BaseAgent):
    agent_name: str = "compliance"

    @abstractmethod
    async def run_input_guardrails(self, request: FraudRequest) -> GuardrailResult:
        ...

    @abstractmethod
    async def retrieve_policies(self, request: FraudRequest) -> List[PolicyRule]:
        ...

    @abstractmethod
    async def check_compliance(
        self, request: FraudRequest, risk_score: FraudScore, policies: List[PolicyRule]
    ) -> ComplianceResult:
        ...

    @abstractmethod
    async def check_fairness(
        self, request: FraudRequest, decision: FraudDecision, agent_results: List
    ) -> FairnessReport:
        ...

    @abstractmethod
    async def generate_explanation(
        self,
        request: FraudRequest,
        decision: FraudDecision,
        agent_results: List,
        policies: List[PolicyRule],
    ) -> ExplainabilityReport:
        ...

    @abstractmethod
    async def run_output_guardrails(self, response: FraudResponse) -> GuardrailResult:
        ...

    @abstractmethod
    async def make_governance_decision(
        self,
        request: FraudRequest,
        risk_score: FraudScore,
        compliance_result: ComplianceResult,
        fairness_report: FairnessReport,
    ) -> FraudDecision:
        ...


# Import for type hints
from src.domain.models import PolicyRule, FairnessReport, ExplainabilityReport, GuardrailResult, ComplianceResult
