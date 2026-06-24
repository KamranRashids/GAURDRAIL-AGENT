from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.agents.base_agent import BaseAgent
from src.agents.device_agent import DeviceAgent
from src.agents.behavior_agent import BehaviorAgent
from src.agents.network_agent import NetworkAgent
from src.agents.transaction_agent import TransactionAgent
from src.agents.behavioral_agent import BehavioralAgent
from src.agents.compliance_agent import ComplianceAgent
from src.domain.enums import AgentType, DecisionType, RiskLevel
from src.domain.models import (
    AgentResult,
    ExplainabilityReport,
    FraudDecision,
    FraudRequest,
    FraudResponse,
    FraudScore,
)
from src.services.risk_engine import RiskEngine
from src.services.audit.audit_service import AuditService
from src.services.monitoring.metrics import MetricsService

logger = logging.getLogger(__name__)

AGENT_WEIGHTS: Dict[AgentType, float] = {
    AgentType.DEVICE: 0.2,
    AgentType.BEHAVIOR: 0.15,
    AgentType.NETWORK: 0.2,
    AgentType.TRANSACTION: 0.25,
    AgentType.BEHAVIORAL: 0.2,
}


class OrchestratorAgent(BaseAgent):
    agent_name: str = "orchestrator"
    agent_type: AgentType = AgentType.ORCHESTRATOR

    def __init__(
        self,
        device_agent: Optional[DeviceAgent] = None,
        behavior_agent: Optional[BehaviorAgent] = None,
        network_agent: Optional[NetworkAgent] = None,
        transaction_agent: Optional[TransactionAgent] = None,
        behavioral_agent: Optional[BehavioralAgent] = None,
        compliance_agent: Optional[ComplianceAgent] = None,
        risk_engine: Optional[RiskEngine] = None,
        audit_service: Optional[AuditService] = None,
        metrics_service: Optional[MetricsService] = None,
        agent_id: Optional[str] = None,
    ):
        super().__init__(agent_id)
        self._device_agent = device_agent or DeviceAgent()
        self._behavior_agent = behavior_agent or BehaviorAgent()
        self._network_agent = network_agent or NetworkAgent()
        self._transaction_agent = transaction_agent or TransactionAgent()
        self._behavioral_agent = behavioral_agent or BehavioralAgent()
        self._compliance_agent = compliance_agent
        self._risk_engine = risk_engine or RiskEngine()
        self._audit_service = audit_service
        self._metrics_service = metrics_service

    async def _process_impl(
        self, request: FraudRequest, context: Dict[str, Any]
    ) -> AgentResult:
        agent_results = await self._execute_agents(request, context)
        aggregated_score = await self._risk_engine.aggregate_scores(
            [r.score for r in agent_results if r.score is not None]
        )
        decision = await self._make_initial_decision(aggregated_score)

        return AgentResult(
            agent_type=self.agent_type,
            agent_id=self._agent_id,
            score=aggregated_score,
            findings={
                "agent_results_count": len(agent_results),
                "agent_results": {
                    r.agent_type.value: {
                        "score": r.score.score if r.score else None,
                        "confidence": r.confidence,
                        "anomalies": r.anomalies,
                    }
                    for r in agent_results
                },
                "decision": decision.decision.value,
            },
            anomalies=self._collect_all_anomalies(agent_results),
            confidence=aggregated_score.confidence,
        )

    async def _execute_agents(
        self, request: FraudRequest, context: Dict[str, Any]
    ) -> List[AgentResult]:
        agents = [
            self._device_agent,
            self._behavior_agent,
            self._network_agent,
            self._transaction_agent,
            self._behavioral_agent,
        ]
        results: List[AgentResult] = []
        for agent in agents:
            result = await agent.process(request, context)
            results.append(result)
        return results

    async def _make_initial_decision(
        self, risk_score: FraudScore
    ) -> FraudDecision:
        if risk_score.score >= 90:
            decision = DecisionType.BLOCK
        elif risk_score.score >= 70:
            decision = DecisionType.HUMAN_REVIEW
        else:
            decision = DecisionType.APPROVE

        return FraudDecision(
            decision=decision,
            risk_score=risk_score.score,
            confidence=risk_score.confidence,
            requires_human_review=(decision == DecisionType.HUMAN_REVIEW),
            explanation=ExplainabilityReport(
                decision=decision,
                risk_score=risk_score.score,
                confidence=risk_score.confidence,
                reasons=[],
            ),
        )

    async def orchestrate(
        self,
        request: FraudRequest,
        device_result: Optional[AgentResult] = None,
        behavior_result: Optional[AgentResult] = None,
        network_result: Optional[AgentResult] = None,
        transaction_result: Optional[AgentResult] = None,
        behavioral_result: Optional[AgentResult] = None,
    ) -> FraudDecision:
        context: Dict[str, Any] = {}
        results = []

        if device_result:
            results.append(device_result)
        if behavior_result:
            results.append(behavior_result)
        if network_result:
            results.append(network_result)
        if transaction_result:
            results.append(transaction_result)
        if behavioral_result:
            results.append(behavioral_result)

        if not results:
            agent_result = await self.process(request, context)
            if agent_result.score:
                return FraudDecision(
                    decision=DecisionType.APPROVE,
                    risk_score=agent_result.score.score,
                    confidence=agent_result.score.confidence,
                    explanation=ExplainabilityReport(decision=DecisionType.APPROVE, risk_score=agent_result.score.score, confidence=agent_result.score.confidence),
                )
            return FraudDecision(
                decision=DecisionType.REJECT,
                risk_score=0.0,
                confidence=0.0,
                explanation=ExplainabilityReport(decision=DecisionType.REJECT, risk_score=0.0, confidence=0.0),
            )

        scores = [r.score for r in results if r.score is not None]
        if not scores:
            return FraudDecision(
                decision=DecisionType.APPROVE,
                risk_score=0.0,
                confidence=0.0,
                explanation=ExplainabilityReport(decision=DecisionType.APPROVE, risk_score=0.0, confidence=0.0),
            )

        aggregated = await self._risk_engine.aggregate_scores(scores)
        return await self._make_initial_decision(aggregated)

    async def aggregate_results(
        self, results: List[AgentResult]
    ) -> FraudScore:
        scores = [r.score for r in results if r.score is not None]
        return await self._risk_engine.aggregate_scores(scores)

    def _collect_all_anomalies(
        self, results: List[AgentResult]
    ) -> List[str]:
        anomalies: List[str] = []
        for r in results:
            anomalies.extend(r.anomalies)
        return anomalies
