from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.agents.base_agent import BaseAgent
from src.domain.enums import AgentType, RiskLevel
from src.domain.models import AgentResult, FraudRequest, FraudScore

logger = logging.getLogger(__name__)


class BehavioralAgent(BaseAgent):
    agent_name: str = "behavioral"
    agent_type: AgentType = AgentType.BEHAVIORAL

    def __init__(self, agent_id: Optional[str] = None):
        super().__init__(agent_id)

    async def _process_impl(
        self, request: FraudRequest, context: Dict[str, Any]
    ) -> AgentResult:
        findings: Dict[str, Any] = {}
        anomalies: List[str] = []
        risk_factors: Dict[str, float] = {}

        session_id = request.session_id
        user_id = request.user_id

        typing_pattern = await self._analyze_typing_rhythm(session_id, context)
        findings["typing_rhythm"] = typing_pattern
        if typing_pattern.get("is_anomalous", False):
            anomalies.append("Unusual typing rhythm detected")
            risk_factors["typing_anomaly"] = 0.3

        scroll_pattern = await self._analyze_scroll_behavior(session_id, context)
        findings["scroll_pattern"] = scroll_pattern
        if scroll_pattern.get("is_automated", False):
            anomalies.append("Scroll pattern suggests automation")
            risk_factors["automated_scroll"] = 0.35

        session_pattern = await self._analyze_session_pattern(user_id, context)
        findings["session_pattern"] = session_pattern
        if session_pattern.get("is_anomalous", False):
            anomalies.append("Unusual session timing pattern")
            risk_factors["session_anomaly"] = 0.2

        interaction_speed = await self._analyze_interaction_speed(session_id, context)
        findings["interaction_speed"] = interaction_speed
        if interaction_speed.get("is_anomalous", False):
            anomalies.append("Abnormal interaction speed")
            risk_factors["speed_anomaly"] = 0.25

        behavioral_score = self._compute_behavioral_risk_score(risk_factors)
        risk_level = self._determine_risk_level(behavioral_score)

        return AgentResult(
            agent_type=self.agent_type,
            agent_id=self._agent_id,
            score=FraudScore(
                score=behavioral_score,
                confidence=0.75,
                risk_level=risk_level,
                factors=risk_factors,
                explanations=anomalies,
            ),
            findings=findings,
            anomalies=anomalies,
            confidence=0.75,
        )

    async def _analyze_typing_rhythm(
        self, session_id: str, context: Dict[str, Any]
    ) -> Dict[str, Any]:
        key_events = context.get("typing_events", {}).get(session_id, [])
        if not key_events:
            return {"is_anomalous": False, "events_count": 0}
        intervals = []
        for i in range(1, len(key_events)):
            interval = key_events[i]["timestamp"] - key_events[i - 1]["timestamp"]
            intervals.append(interval)
        if not intervals:
            return {"is_anomalous": False, "events_count": len(key_events)}
        mean_interval = sum(intervals) / len(intervals)
        variance = sum((i - mean_interval) ** 2 for i in intervals) / len(intervals)
        std_dev = variance ** 0.5
        is_anomalous = std_dev < 10 or mean_interval < 30
        return {
            "is_anomalous": is_anomalous,
            "events_count": len(key_events),
            "mean_interval_ms": round(mean_interval, 2),
            "std_dev_ms": round(std_dev, 2),
        }

    async def _analyze_scroll_behavior(
        self, session_id: str, context: Dict[str, Any]
    ) -> Dict[str, Any]:
        scroll_events = context.get("scroll_events", {}).get(session_id, [])
        if not scroll_events:
            return {"is_automated": False, "events_count": 0}
        smooth_scrolls = sum(
            1 for e in scroll_events if e.get("is_smooth", False)
        )
        automation_ratio = smooth_scrolls / max(len(scroll_events), 1)
        return {
            "is_automated": automation_ratio > 0.9,
            "events_count": len(scroll_events),
            "smooth_ratio": round(automation_ratio, 4),
        }

    async def _analyze_session_pattern(
        self, user_id: str, context: Dict[str, Any]
    ) -> Dict[str, Any]:
        session_times = context.get("user_session_times", {}).get(user_id, [])
        if len(session_times) < 2:
            return {"is_anomalous": False, "sessions_analyzed": len(session_times)}
        intervals = []
        for i in range(1, len(session_times)):
            interval = (session_times[i] - session_times[i - 1]).total_seconds()
            intervals.append(interval)
        if not intervals:
            return {"is_anomalous": False, "sessions_analyzed": len(session_times)}
        mean_interval = sum(intervals) / len(intervals)
        variance = sum((i - mean_interval) ** 2 for i in intervals) / len(intervals)
        std_dev = variance ** 0.5
        return {
            "is_anomalous": std_dev > mean_interval * 2,
            "sessions_analyzed": len(session_times),
            "mean_interval_seconds": round(mean_interval, 2),
        }

    async def _analyze_interaction_speed(
        self, session_id: str, context: Dict[str, Any]
    ) -> Dict[str, Any]:
        interaction_times = context.get("interaction_times", {}).get(session_id, [])
        if len(interaction_times) < 2:
            return {"is_anomalous": False, "interactions_count": len(interaction_times)}
        speeds = []
        for i in range(1, len(interaction_times)):
            delta = (interaction_times[i] - interaction_times[i - 1])
            speeds.append(delta)
        if not speeds:
            return {"is_anomalous": False, "interactions_count": len(interaction_times)}
        avg_speed = sum(speeds) / len(speeds)
        is_anomalous = avg_speed < 0.5
        return {
            "is_anomalous": is_anomalous,
            "interactions_count": len(interaction_times),
            "average_speed_seconds": round(avg_speed, 3),
        }

    def _compute_behavioral_risk_score(
        self, risk_factors: Dict[str, float]
    ) -> float:
        if not risk_factors:
            return 0.0
        weights = {
            "typing_anomaly": 0.8,
            "automated_scroll": 0.9,
            "session_anomaly": 0.5,
            "speed_anomaly": 0.7,
        }
        weighted_sum = sum(
            risk_factors.get(k, 0.0) * weights.get(k, 0.5) for k in risk_factors
        )
        return round(min(weighted_sum * 50.0, 100.0), 2)

    def _determine_risk_level(self, score: float) -> RiskLevel:
        if score >= 65:
            return RiskLevel.CRITICAL
        if score >= 40:
            return RiskLevel.HIGH
        if score >= 18:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW
