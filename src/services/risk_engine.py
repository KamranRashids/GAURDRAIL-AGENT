from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.domain.enums import AgentType, RiskLevel
from src.domain.exceptions import AgentExecutionError, GaurdRailException
from src.domain.models import AgentResult, FraudRequest, FraudScore
from src.ports.services import RiskEngineService

logger = logging.getLogger(__name__)

_AGENT_WEIGHTS: Dict[AgentType, float] = {
    AgentType.TRANSACTION: 0.30,
    AgentType.BEHAVIOR: 0.25,
    AgentType.DEVICE: 0.20,
    AgentType.NETWORK: 0.15,
    AgentType.COMPLIANCE: 0.05,
    AgentType.INPUT_GUARDRAIL: 0.02,
    AgentType.OUTPUT_GUARDRAIL: 0.02,
    AgentType.PRIVACY_GUARDRAIL: 0.01,
}

_CONFIDENCE_FLOOR = 0.01


class RiskEngine(RiskEngineService):
    def __init__(self, agent_weights: Optional[Dict[AgentType, float]] = None):
        self._agent_weights = agent_weights or _AGENT_WEIGHTS

    async def calculate_risk(
        self, request: FraudRequest, agent_results: List[AgentResult]
    ) -> FraudScore:
        if not agent_results:
            raise AgentExecutionError("No agent results provided for risk calculation")

        scores: List[FraudScore] = []
        for result in agent_results:
            if result.error:
                logger.warning("Agent %s reported error: %s", result.agent_id, result.error)
                continue
            if result.score is not None:
                scores.append(result.score)

        if not scores:
            raise AgentExecutionError("No valid scores from any agent")

        return await self.aggregate_scores(scores)

    async def aggregate_scores(self, scores: List[FraudScore]) -> FraudScore:
        if not scores:
            raise AgentExecutionError("Cannot aggregate empty score list")

        weighted_score_sum = 0.0
        weighted_confidence_sum = 0.0
        total_weight = 0.0
        combined_factors: Dict[str, float] = {}
        combined_explanations: List[str] = []
        total_risk = 0.0
        count = len(scores)

        for score in scores:
            weight = max(score.confidence, _CONFIDENCE_FLOOR)
            weighted_score_sum += score.score * weight
            weighted_confidence_sum += score.confidence * weight
            total_weight += weight

            for factor, value in score.factors.items():
                if factor in combined_factors:
                    combined_factors[factor] = (combined_factors[factor] + value) / 2
                else:
                    combined_factors[factor] = value

            combined_explanations.extend(score.explanations)
            total_risk += score.score

        overall_score = weighted_score_sum / total_weight if total_weight > 0 else 0.0
        overall_confidence = weighted_confidence_sum / total_weight if total_weight > 0 else 0.0

        top_factors = dict(
            sorted(combined_factors.items(), key=lambda x: x[1], reverse=True)[:5]
        )

        risk_level = self._compute_risk_level(overall_score)

        return FraudScore(
            score=round(overall_score, 2),
            confidence=round(overall_confidence, 4),
            risk_level=risk_level,
            factors=top_factors,
            explanations=list(dict.fromkeys(combined_explanations)),
        )

    @staticmethod
    def _compute_risk_level(score: float) -> RiskLevel:
        if score >= 90:
            return RiskLevel.CRITICAL
        if score >= 70:
            return RiskLevel.HIGH
        if score >= 40:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW
