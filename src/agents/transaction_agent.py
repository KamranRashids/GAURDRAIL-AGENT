from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.agents.base_agent import BaseAgent
from src.domain.enums import AgentType, RiskLevel
from src.domain.models import AgentResult, FraudRequest, FraudScore

logger = logging.getLogger(__name__)

HIGH_RISK_AMOUNT_THRESHOLD = 5000.0
CRITICAL_RISK_AMOUNT_THRESHOLD = 25000.0
HIGH_RISK_COUNTRIES = {"RU", "CN", "IR", "KP", "SY", "CU", "VE"}
HIGH_RISK_TRANSACTION_TYPES = {"WITHDRAWAL", "TRANSFER", "CRYPTO"}
HIGH_RISK_PAYMENT_METHODS = {"CRYPTO", "WIRE_TRANSFER", "PREPAID_CARD", "GIFT_CARD"}


class TransactionAgent(BaseAgent):
    agent_name: str = "transaction"
    agent_type: AgentType = AgentType.TRANSACTION

    def __init__(self, agent_id: Optional[str] = None):
        super().__init__(agent_id)

    async def _process_impl(
        self, request: FraudRequest, context: Dict[str, Any]
    ) -> AgentResult:
        findings: Dict[str, Any] = {}
        anomalies: List[str] = []
        risk_factors: Dict[str, float] = {}

        amount = request.amount or 0.0
        currency = request.currency or "USD"
        tx_type = request.transaction_type or "UNKNOWN"
        payment_method = request.payment_method or "UNKNOWN"
        merchant_id = request.merchant_id

        findings["amount"] = amount
        findings["currency"] = currency
        findings["transaction_type"] = tx_type
        findings["payment_method"] = payment_method
        findings["merchant_id"] = merchant_id

        if amount <= 0:
            anomalies.append("Non-positive transaction amount")
            risk_factors["invalid_amount"] = 0.3

        if amount >= CRITICAL_RISK_AMOUNT_THRESHOLD:
            anomalies.append(f"Exceptionally high amount: {amount}")
            risk_factors["critical_amount"] = 0.5
        elif amount >= HIGH_RISK_AMOUNT_THRESHOLD:
            anomalies.append(f"High transaction amount: {amount}")
            risk_factors["high_amount"] = 0.3

        if tx_type in HIGH_RISK_TRANSACTION_TYPES:
            anomalies.append(f"High-risk transaction type: {tx_type}")
            risk_factors["high_risk_type"] = 0.25

        if payment_method in HIGH_RISK_PAYMENT_METHODS:
            anomalies.append(f"High-risk payment method: {payment_method}")
            risk_factors["high_risk_payment"] = 0.3

        amount_vs_history = await self._check_amount_vs_history(
            amount, request.user_id, context
        )
        findings["amount_vs_history"] = amount_vs_history
        if amount_vs_history.get("is_anomalous", False):
            anomalies.append(
                f"Amount {amount} is {amount_vs_history.get('std_deviations', 0):.1f} std devs from mean"
            )
            risk_factors["amount_anomaly"] = min(
                amount_vs_history.get("std_deviations", 0) * 0.1, 0.4
            )

        tx_frequency = await self._check_transaction_frequency(
            request.user_id, context
        )
        findings["transaction_frequency"] = tx_frequency
        if tx_frequency.get("is_rapid", False):
            anomalies.append("Rapid successive transactions")
            risk_factors["rapid_transactions"] = 0.2

        round_amount = self._check_round_amount(amount, currency)
        findings["round_amount"] = round_amount
        if round_amount:
            anomalies.append("Suspiciously round transaction amount")
            risk_factors["round_amount"] = 0.1

        tx_score = self._compute_transaction_risk_score(risk_factors)
        risk_level = self._determine_risk_level(tx_score)

        return AgentResult(
            agent_type=self.agent_type,
            agent_id=self._agent_id,
            score=FraudScore(
                score=tx_score,
                confidence=0.85,
                risk_level=risk_level,
                factors=risk_factors,
                explanations=anomalies,
            ),
            findings=findings,
            anomalies=anomalies,
            confidence=0.85,
        )

    async def _check_amount_vs_history(
        self, amount: float, user_id: str, context: Dict[str, Any]
    ) -> Dict[str, Any]:
        tx_history = context.get("transaction_history", {}).get(user_id, [])
        if not tx_history:
            return {"is_anomalous": False, "reason": "no_history"}
        amounts = [t.get("amount", 0) for t in tx_history if t.get("amount")]
        if not amounts:
            return {"is_anomalous": False, "reason": "no_amounts"}
        mean = sum(amounts) / len(amounts)
        variance = sum((a - mean) ** 2 for a in amounts) / len(amounts)
        std_dev = variance ** 0.5 or 1
        std_deviations = (amount - mean) / std_dev
        return {
            "is_anomalous": abs(std_deviations) > 3,
            "mean": round(mean, 2),
            "std_dev": round(std_dev, 2),
            "std_deviations": round(abs(std_deviations), 2),
        }

    async def _check_transaction_frequency(
        self, user_id: str, context: Dict[str, Any]
    ) -> Dict[str, Any]:
        recent_tx = context.get("recent_transactions", {}).get(user_id, [])
        if len(recent_tx) < 3:
            return {"is_rapid": False, "count": len(recent_tx)}
        return {"is_rapid": len(recent_tx) > 5, "count": len(recent_tx)}

    def _check_round_amount(self, amount: float, currency: str) -> bool:
        if currency == "USD":
            return amount > 0 and amount % 1000 == 0
        return amount > 0 and amount % 100000 == 0

    def _compute_transaction_risk_score(
        self, risk_factors: Dict[str, float]
    ) -> float:
        if not risk_factors:
            return 0.0
        weights = {
            "invalid_amount": 0.5,
            "critical_amount": 1.0,
            "high_amount": 0.6,
            "high_risk_type": 0.6,
            "high_risk_payment": 0.7,
            "amount_anomaly": 0.8,
            "rapid_transactions": 0.5,
            "round_amount": 0.2,
        }
        weighted_sum = sum(
            risk_factors.get(k, 0.0) * weights.get(k, 0.5) for k in risk_factors
        )
        return round(min(weighted_sum * 50.0, 100.0), 2)

    def _determine_risk_level(self, score: float) -> RiskLevel:
        if score >= 70:
            return RiskLevel.CRITICAL
        if score >= 45:
            return RiskLevel.HIGH
        if score >= 20:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW
