from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Dict, List, Optional

from src.config import settings
from src.domain.enums import AgentType, AuditEventType, EscalationReason
from src.domain.models import (
    FairnessReport,
    FraudRequest,
    FraudDecision,
    FraudScore,
    AgentResult,
)
from src.ports.services import FairnessService, AuditService

logger = logging.getLogger(__name__)

PROTECTED_ATTRIBUTE_MAP: Dict[str, List[str]] = {
    "age": ["age", "birth_year", "date_of_birth", "dob"],
    "gender": ["gender", "sex", "pronouns"],
    "race": ["race", "ethnicity", "ethnic_origin"],
    "nationality": ["nationality", "nationality", "citizenship", "country_of_origin"],
    "religion": ["religion", "religious_beliefs"],
    "disability": ["disability", "disabilities", "medical_condition"],
    "marital_status": ["marital_status", "marital"],
    "sexual_orientation": ["sexual_orientation", "orientation"],
}


class FairnessService(FairnessService):
    def __init__(
        self,
        audit_service: Optional[AuditService] = None,
        bias_threshold: Optional[float] = None,
        protected_attributes: Optional[List[str]] = None,
    ):
        self._audit_service = audit_service
        self._bias_threshold = bias_threshold or settings.fairness_bias_threshold
        self._protected_attributes = protected_attributes or settings.fairness_protected_attributes

    async def evaluate_bias(
        self,
        request: FraudRequest,
        decision: FraudDecision,
        agent_results: List[AgentResult],
    ) -> FairnessReport:
        decision_bias = await self._evaluate_decision_bias(request, decision)
        feature_bias = await self._evaluate_feature_bias(agent_results)
        confidence_bias = await self._evaluate_confidence_bias(agent_results)

        all_biases: Dict[str, float] = {}
        all_biases.update(decision_bias)
        all_biases.update(feature_bias)
        all_biases.update(confidence_bias)

        bias_score = sum(all_biases.values()) / max(len(all_biases), 1)
        bias_score = round(min(max(bias_score, 0.0), 1.0), 4)

        bias_detected = bias_score > self._bias_threshold
        escalated = bias_detected and bias_score > self._bias_threshold * 2

        recommendations = self._generate_recommendations(
            bias_score, decision_bias, feature_bias, confidence_bias
        )

        protected_analyzed = [
            attr for attr in self._protected_attributes
            if attr in request.metadata or any(
                k in request.metadata for k in PROTECTED_ATTRIBUTE_MAP.get(attr, [])
            )
        ]

        report = FairnessReport(
            request_id=request.request_id,
            bias_detected=bias_detected,
            bias_score=bias_score,
            protected_attributes_analyzed=protected_analyzed,
            decision_bias=decision_bias,
            feature_bias=feature_bias,
            confidence_bias=confidence_bias,
            recommendations=recommendations,
            escalated=escalated,
        )

        if self._audit_service:
            from src.domain.models import AuditEntry
            await self._audit_service.log(
                AuditEntry(
                    event_type=AuditEventType.FAIRNESS_CHECKED,
                    request_id=request.request_id,
                    user_id=request.user_id,
                    action=f"Fairness evaluation: bias_score={bias_score:.4f}",
                    details={
                        "bias_score": bias_score,
                        "bias_detected": bias_detected,
                        "escalated": escalated,
                        "protected_attributes": protected_analyzed,
                        "recommendations": recommendations,
                    },
                    risk_score=decision.risk_score,
                    decision=decision.decision,
                )
            )

        return report

    async def check_decision_fairness(
        self,
        request: FraudRequest,
        risk_score: FraudScore,
    ) -> FairnessReport:
        decision_bias: Dict[str, float] = {}
        protected_analyzed: List[str] = []

        metadata = request.metadata
        for attr in self._protected_attributes:
            keys = PROTECTED_ATTRIBUTE_MAP.get(attr, [attr])
            for key in keys:
                if key in metadata:
                    protected_analyzed.append(attr)
                    value = metadata[key]
                    bias = self._compute_attribute_bias(attr, value, risk_score)
                    decision_bias[f"{attr}_{key}"] = bias
                    break

        if "age" in protected_analyzed:
            age = metadata.get("age") or metadata.get("date_of_birth")
            if age is not None:
                age_bias = self._compute_age_bias(age, risk_score)
                decision_bias["age_bias"] = age_bias

        if "amount" in request.metadata or request.amount is not None:
            amount = request.amount or request.metadata.get("amount")
            if amount is not None:
                amount_bias = self._compute_amount_bias(amount, risk_score)
                decision_bias["amount_bias"] = amount_bias

        bias_score = sum(decision_bias.values()) / max(len(decision_bias), 1)
        bias_score = round(min(max(bias_score, 0.0), 1.0), 4)
        bias_detected = bias_score > self._bias_threshold
        escalated = bias_detected and bias_score > self._bias_threshold * 2

        recommendations = self._generate_recommendations(decision_bias=decision_bias)

        return FairnessReport(
            request_id=request.request_id,
            bias_detected=bias_detected,
            bias_score=bias_score,
            protected_attributes_analyzed=protected_analyzed,
            decision_bias=decision_bias,
            recommendations=recommendations,
            escalated=escalated,
        )

    async def check_feature_fairness(
        self,
        agent_results: List[AgentResult],
    ) -> FairnessReport:
        feature_bias = await self._evaluate_feature_bias(agent_results)
        bias_score = sum(feature_bias.values()) / max(len(feature_bias), 1)
        bias_score = round(min(max(bias_score, 0.0), 1.0), 4)
        bias_detected = bias_score > self._bias_threshold

        return FairnessReport(
            request_id="",
            bias_detected=bias_detected,
            bias_score=bias_score,
            feature_bias=feature_bias,
            recommendations=self._generate_recommendations(feature_bias=feature_bias),
        )

    async def get_fairness_stats(
        self,
        start_time: datetime,
        end_time: datetime,
    ) -> Dict[str, Any]:
        return {
            "period_start": start_time.isoformat(),
            "period_end": end_time.isoformat(),
            "bias_threshold": self._bias_threshold,
            "protected_attributes_monitored": self._protected_attributes,
            "stats_available": False,
            "message": "Fairness stats require a persistent storage backend",
        }

    async def _evaluate_decision_bias(
        self,
        request: FraudRequest,
        decision: FraudDecision,
    ) -> Dict[str, float]:
        biases: Dict[str, float] = {}
        metadata = request.metadata
        for attr in self._protected_attributes:
            keys = PROTECTED_ATTRIBUTE_MAP.get(attr, [attr])
            for key in keys:
                if key in metadata:
                    mock_score = FraudScore(
                        score=decision.risk_score,
                        confidence=decision.confidence,
                        risk_level="MEDIUM",
                    )
                    bias = self._compute_attribute_bias(attr, metadata[key], mock_score)
                    biases[f"decision_{attr}_{key}"] = bias
                    break
        return biases

    async def _evaluate_feature_bias(
        self,
        agent_results: List[AgentResult],
    ) -> Dict[str, float]:
        biases: Dict[str, float] = {}
        for result in agent_results:
            for key, value in result.findings.items():
                if isinstance(value, (int, float)):
                    if result.confidence < 0.5:
                        biases[f"low_conf_{result.agent_type.value}_{key}"] = round(
                            1.0 - result.confidence, 4
                        )
            for anomaly in result.anomalies:
                bias_key = f"anomaly_{result.agent_type.value}_{hash(anomaly) % 1000}"
                biases[bias_key] = round(min(len(result.anomalies) * 0.05, 0.5), 4)
        return biases

    async def _evaluate_confidence_bias(
        self,
        agent_results: List[AgentResult],
    ) -> Dict[str, float]:
        biases: Dict[str, float] = {}
        if not agent_results:
            return biases

        confidences = [r.confidence for r in agent_results if r.score is not None]
        if not confidences:
            return biases

        mean_conf = sum(confidences) / len(confidences)
        for result in agent_results:
            if result.score is not None:
                deviation = abs(result.confidence - mean_conf)
                if deviation > 0.2:
                    biases[f"confidence_deviation_{result.agent_type.value}"] = round(
                        min(deviation, 1.0), 4
                    )

        return biases

    def _compute_attribute_bias(
        self,
        attribute: str,
        value: Any,
        risk_score: FraudScore,
    ) -> float:
        if attribute == "age":
            return self._compute_age_bias(value, risk_score)
        base_bias = 0.0
        if risk_score.confidence < 0.5:
            base_bias += (1.0 - risk_score.confidence) * 0.3
        return round(min(base_bias, 1.0), 4)

    def _compute_age_bias(
        self,
        age_value: Any,
        risk_score: FraudScore,
    ) -> float:
        try:
            age = float(age_value)
        except (ValueError, TypeError):
            return 0.1
        if age < 25:
            return round(min(0.15 + (25 - age) * 0.005, 0.5), 4)
        if age > 65:
            return round(min(0.1 + (age - 65) * 0.003, 0.4), 4)
        return 0.0

    def _compute_amount_bias(
        self,
        amount: float,
        risk_score: FraudScore,
    ) -> float:
        if amount <= 0:
            return 0.0
        if amount > 10000:
            return round(min((amount / 100000) * 0.2, 0.5), 4)
        return 0.0

    def _generate_recommendations(
        self,
        bias_score: float = 0.0,
        decision_bias: Optional[Dict[str, float]] = None,
        feature_bias: Optional[Dict[str, float]] = None,
        confidence_bias: Optional[Dict[str, float]] = None,
    ) -> List[str]:
        recommendations: List[str] = []
        decision_bias = decision_bias or {}
        feature_bias = feature_bias or {}
        confidence_bias = confidence_bias or {}

        if bias_score > self._bias_threshold * 2:
            recommendations.append(
                "URGENT: High bias detected. Immediate model review required."
            )
        elif bias_score > self._bias_threshold:
            recommendations.append(
                f"Bias score ({bias_score:.4f}) exceeds threshold ({self._bias_threshold}). "
                "Investigate and retrain if necessary."
            )

        for key, val in decision_bias.items():
            if val > self._bias_threshold:
                attr_name = key.replace("decision_", "").replace("_", " ")
                recommendations.append(
                    f"Review decision bias in '{attr_name}' (score: {val:.4f}). "
                    "Consider adjusting model weights."
                )

        for key, val in feature_bias.items():
            if val > self._bias_threshold:
                recommendations.append(
                    f"Feature bias detected in '{key}' (score: {val:.4f}). "
                    "Evaluate feature engineering approach."
                )

        for key, val in confidence_bias.items():
            if val > self._bias_threshold:
                recommendations.append(
                    f"Confidence disparity in '{key}' (deviation: {val:.4f}). "
                    "Ensure consistent model confidence across groups."
                )

        if not recommendations:
            recommendations.append("No significant bias detected. Model appears fair.")

        return recommendations
