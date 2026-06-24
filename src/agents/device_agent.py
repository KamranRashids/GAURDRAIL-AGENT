from __future__ import annotations

import hashlib
import logging
import re
from typing import Any, Dict, List, Optional

from src.agents.base_agent import BaseAgent
from src.domain.enums import AgentType, RiskLevel
from src.domain.models import AgentResult, FraudRequest, FraudScore

logger = logging.getLogger(__name__)

KNOWN_FRAUDULENT_DEVICE_PATTERNS: List[str] = [
    r"(?i)headless",
    r"(?i)phantom",
    r"(?i)selenium",
    r"(?i)webdriver",
    r"(?i)puppeteer",
    r"(?i)playwright",
    r"(?i)cypress",
]


class DeviceAgent(BaseAgent):
    agent_name: str = "device"
    agent_type: AgentType = AgentType.DEVICE

    def __init__(
        self,
        device_risk_weights: Optional[Dict[str, float]] = None,
        agent_id: Optional[str] = None,
    ):
        super().__init__(agent_id)
        self._weights = device_risk_weights or {
            "new_device": 0.3,
            "known_fraudulent": 0.4,
            "suspicious_ua": 0.2,
            "device_mismatch": 0.1,
        }

    async def _process_impl(
        self, request: FraudRequest, context: Dict[str, Any]
    ) -> AgentResult:
        findings: Dict[str, Any] = {}
        anomalies: List[str] = []
        risk_factors: Dict[str, float] = {}

        device_id = request.device_id
        user_agent = request.user_agent or ""

        device_hash = self._hash_device(device_id, user_agent)
        findings["device_hash"] = device_hash
        findings["device_id_present"] = bool(device_id)
        findings["user_agent"] = user_agent[:200] if user_agent else ""

        if not device_id:
            anomalies.append("No device identifier provided")
            risk_factors["missing_device_id"] = 0.2
        else:
            is_new = await self._is_new_device(device_id, context)
            findings["is_new_device"] = is_new
            if is_new:
                anomalies.append("New device detected")
                risk_factors["new_device"] = 0.3

            is_fraudulent = await self._is_known_fraudulent(device_id)
            findings["is_known_fraudulent"] = is_fraudulent
            if is_fraudulent:
                anomalies.append("Device flagged in fraud database")
                risk_factors["known_fraudulent"] = 0.4

        ua_risk = self._assess_user_agent_risk(user_agent)
        findings["user_agent_risk"] = ua_risk
        findings["user_agent_anomalies"] = []
        if ua_risk > 0.3:
            anomalies.append("Suspicious user agent detected")
            risk_factors["suspicious_ua"] = ua_risk
            findings["user_agent_anomalies"].append(
                "User agent matches automation/bot pattern"
            )

        if device_id and request.session_id:
            mismatch = await self._check_device_session_mismatch(
                device_id, request.session_id, context
            )
            findings["device_session_mismatch"] = mismatch
            if mismatch:
                anomalies.append("Device-session mismatch detected")
                risk_factors["device_mismatch"] = 0.1

        device_score = self._compute_device_risk_score(risk_factors)
        risk_level = self._determine_risk_level(device_score)

        return AgentResult(
            agent_type=self.agent_type,
            agent_id=self._agent_id,
            score=FraudScore(
                score=device_score,
                confidence=0.85,
                risk_level=risk_level,
                factors=risk_factors,
                explanations=anomalies,
            ),
            findings=findings,
            anomalies=anomalies,
            confidence=0.85,
        )

    def _hash_device(self, device_id: Optional[str], user_agent: str) -> str:
        raw = f"{device_id or ''}|{user_agent}"
        return hashlib.sha256(raw.encode()).hexdigest()

    async def _is_new_device(
        self, device_id: str, context: Dict[str, Any]
    ) -> bool:
        known_devices: set = context.get("known_devices", set())
        return device_id not in known_devices

    async def _is_known_fraudulent(self, device_id: str) -> bool:
        _FRAUD_DEVICES: set = {
            "fraud-device-001",
            "fraud-device-002",
            "fraud-device-003",
        }
        return device_id in _FRAUD_DEVICES

    def _assess_user_agent_risk(self, user_agent: str) -> float:
        if not user_agent:
            return 0.5
        for pattern in KNOWN_FRAUDULENT_DEVICE_PATTERNS:
            if re.search(pattern, user_agent):
                return 0.8
        return 0.0

    async def _check_device_session_mismatch(
        self, device_id: str, session_id: str, context: Dict[str, Any]
    ) -> bool:
        session_device_map: dict = context.get("session_device_map", {})
        stored_device = session_device_map.get(session_id)
        if stored_device and stored_device != device_id:
            return True
        return False

    def _compute_device_risk_score(
        self, risk_factors: Dict[str, float]
    ) -> float:
        if not risk_factors:
            return 0.0
        weighted_sum = sum(
            risk_factors.get(k, 0.0) * self._weights.get(k, 0.1)
            for k in risk_factors
        )
        return round(min(weighted_sum * 2.0, 100.0), 2)

    def _determine_risk_level(self, score: float) -> RiskLevel:
        if score >= 75:
            return RiskLevel.CRITICAL
        if score >= 50:
            return RiskLevel.HIGH
        if score >= 25:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW
