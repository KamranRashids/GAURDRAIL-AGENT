from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from src.agents.base_agent import BaseAgent
from src.domain.enums import AgentType, RiskLevel
from src.domain.models import AgentResult, FraudRequest, FraudScore

logger = logging.getLogger(__name__)


class BehaviorAgent(BaseAgent):
    agent_name: str = "behavior"
    agent_type: AgentType = AgentType.BEHAVIOR

    def __init__(
        self,
        session_timeout_minutes: int = 30,
        max_actions_per_session: int = 50,
        agent_id: Optional[str] = None,
    ):
        super().__init__(agent_id)
        self._session_timeout = timedelta(minutes=session_timeout_minutes)
        self._max_actions_per_session = max_actions_per_session

    async def _process_impl(
        self, request: FraudRequest, context: Dict[str, Any]
    ) -> AgentResult:
        findings: Dict[str, Any] = {}
        anomalies: List[str] = []
        risk_factors: Dict[str, float] = {}

        session_id = request.session_id
        user_id = request.user_id

        session_age = await self._get_session_age(session_id, context)
        findings["session_age_seconds"] = session_age
        if session_age < 0:
            anomalies.append("Session age negative or invalid")
            risk_factors["invalid_session"] = 0.3
        elif session_age < 5:
            anomalies.append("Newly created session")
            risk_factors["new_session"] = 0.1

        action_count = await self._get_session_action_count(session_id, context)
        findings["session_action_count"] = action_count
        if action_count > self._max_actions_per_session:
            anomalies.append("Excessive session actions")
            risk_factors["excessive_actions"] = 0.3

        nav_pattern = await self._analyze_navigation_pattern(session_id, context)
        findings["navigation_pattern"] = nav_pattern
        if nav_pattern.get("is_anomalous", False):
            anomalies.append("Anomalous navigation pattern")
            risk_factors["abnormal_navigation"] = 0.2

        mouse_pattern = await self._analyze_mouse_pattern(session_id, context)
        findings["mouse_pattern"] = mouse_pattern
        if mouse_pattern.get("is_automated", False):
            anomalies.append("Mouse pattern suggests automation")
            risk_factors["automated_behavior"] = 0.35

        time_anomaly = await self._check_time_anomaly(request, context)
        findings["time_anomaly"] = time_anomaly
        if time_anomaly:
            anomalies.append("Unusual activity time")
            risk_factors["unusual_time"] = 0.1

        behavior_score = self._compute_behavior_risk_score(risk_factors)
        risk_level = self._determine_risk_level(behavior_score)

        return AgentResult(
            agent_type=self.agent_type,
            agent_id=self._agent_id,
            score=FraudScore(
                score=behavior_score,
                confidence=0.8,
                risk_level=risk_level,
                factors=risk_factors,
                explanations=anomalies,
            ),
            findings=findings,
            anomalies=anomalies,
            confidence=0.8,
        )

    async def _get_session_age(
        self, session_id: str, context: Dict[str, Any]
    ) -> float:
        session_start = context.get("session_start_times", {}).get(session_id)
        if session_start is None:
            return -1
        now = datetime.utcnow()
        elapsed = (now - session_start).total_seconds()
        return max(elapsed, 0)

    async def _get_session_action_count(
        self, session_id: str, context: Dict[str, Any]
    ) -> int:
        return context.get("session_action_counts", {}).get(session_id, 0)

    async def _analyze_navigation_pattern(
        self, session_id: str, context: Dict[str, Any]
    ) -> Dict[str, Any]:
        nav_path = context.get("navigation_paths", {}).get(session_id, [])
        if not nav_path:
            return {"is_anomalous": False, "path_length": 0}
        consecutive_count = 0
        for i in range(1, len(nav_path)):
            if nav_path[i] == nav_path[i - 1]:
                consecutive_count += 1
            else:
                consecutive_count = 0
        return {
            "is_anomalous": consecutive_count > 5,
            "path_length": len(nav_path),
            "consecutive_identical": consecutive_count,
        }

    async def _analyze_mouse_pattern(
        self, session_id: str, context: Dict[str, Any]
    ) -> Dict[str, Any]:
        mouse_events = context.get("mouse_events", {}).get(session_id, [])
        if not mouse_events:
            return {"is_automated": False, "events_count": 0}
        straight_lines = 0
        for event in mouse_events:
            if event.get("is_straight_line", False):
                straight_lines += 1
        automation_score = straight_lines / max(len(mouse_events), 1)
        return {
            "is_automated": automation_score > 0.8,
            "events_count": len(mouse_events),
            "straight_line_ratio": round(automation_score, 4),
        }

    async def _check_time_anomaly(
        self, request: FraudRequest, context: Dict[str, Any]
    ) -> bool:
        user_history = context.get("user_activity_times", {}).get(request.user_id, [])
        if not user_history:
            return False
        current_hour = request.timestamp.hour
        typical_hours = user_history
        if not typical_hours:
            return False
        avg_hour = sum(typical_hours) / len(typical_hours)
        return abs(current_hour - avg_hour) > 6

    def _compute_behavior_risk_score(
        self, risk_factors: Dict[str, float]
    ) -> float:
        if not risk_factors:
            return 0.0
        weights = {
            "invalid_session": 1.0,
            "new_session": 0.3,
            "excessive_actions": 0.8,
            "abnormal_navigation": 0.6,
            "automated_behavior": 1.0,
            "unusual_time": 0.3,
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
