from __future__ import annotations

import logging
import time
from collections import defaultdict
from threading import Lock
from typing import Any, Dict, List, Optional, Tuple

from src.domain.enums import RiskLevel
from src.domain.exceptions import GaurdRailException
from src.domain.models import FraudRequest
from src.ports.services import VelocityCheckService

logger = logging.getLogger(__name__)

_WINDOWS: Dict[str, float] = {
    "1min": 60.0,
    "5min": 300.0,
    "1hr": 3600.0,
    "24hr": 86400.0,
}

_USER_LIMITS: Dict[str, int] = {
    "1min": 10,
    "5min": 30,
    "1hr": 200,
    "24hr": 1000,
}

_IP_LIMITS: Dict[str, int] = {
    "1min": 20,
    "5min": 60,
    "1hr": 400,
    "24hr": 2000,
}

_DEVICE_LIMITS: Dict[str, int] = {
    "1min": 15,
    "5min": 50,
    "1hr": 300,
    "24hr": 1500,
}

_DEFAULT_TTL = 90000.0


class VelocityChecker(VelocityCheckService):
    def __init__(
        self,
        user_limits: Optional[Dict[str, int]] = None,
        ip_limits: Optional[Dict[str, int]] = None,
        device_limits: Optional[Dict[str, int]] = None,
        windows: Optional[Dict[str, float]] = None,
        ttl: float = _DEFAULT_TTL,
    ):
        self._user_limits = user_limits or _USER_LIMITS
        self._ip_limits = ip_limits or _IP_LIMITS
        self._device_limits = device_limits or _DEVICE_LIMITS
        self._windows = windows or _WINDOWS
        self._ttl = ttl

        self._user_counts: Dict[str, List[float]] = defaultdict(list)
        self._ip_counts: Dict[str, List[float]] = defaultdict(list)
        self._device_counts: Dict[str, List[float]] = defaultdict(list)
        self._lock = Lock()

    async def check_velocity(self, request: FraudRequest) -> Dict[str, Any]:
        now = time.time()
        flags: List[str] = []
        anomalies: List[str] = []
        details: Dict[str, Any] = {}
        overall_risk = 0.0

        user_check = await self.check_user_velocity(request.user_id)
        if user_check["flagged"]:
            flags.append("user_velocity_exceeded")
            anomalies.extend(user_check.get("anomalies", []))
            overall_risk += user_check.get("risk_score", 0)
        details["user"] = user_check

        if request.ip_address:
            ip_check = await self.check_ip_velocity(request.ip_address)
            if ip_check["flagged"]:
                flags.append("ip_velocity_exceeded")
                anomalies.extend(ip_check.get("anomalies", []))
                overall_risk += ip_check.get("risk_score", 0)
            details["ip"] = ip_check

        if request.device_id:
            device_check = await self.check_device_velocity(request.device_id)
            if device_check["flagged"]:
                flags.append("device_velocity_exceeded")
                anomalies.extend(device_check.get("anomalies", []))
                overall_risk += device_check.get("risk_score", 0)
            details["device"] = device_check

        self._record_request(request)

        return {
            "flagged": len(flags) > 0,
            "flags": flags,
            "anomalies": list(set(anomalies)),
            "risk_score": round(overall_risk, 2),
            "details": details,
        }

    async def check_ip_velocity(self, ip_address: str) -> Dict[str, Any]:
        return self._check_entity(ip_address, self._ip_counts, self._ip_limits, "IP")

    async def check_user_velocity(self, user_id: str) -> Dict[str, Any]:
        return self._check_entity(user_id, self._user_counts, self._user_limits, "user")

    async def check_device_velocity(self, device_id: str) -> Dict[str, Any]:
        return self._check_entity(device_id, self._device_counts, self._device_limits, "device")

    def _check_entity(
        self,
        entity_id: str,
        count_store: Dict[str, List[float]],
        limits: Dict[str, int],
        entity_label: str,
    ) -> Dict[str, Any]:
        now = time.time()
        flagged = False
        anomalies: List[str] = []
        risk_score = 0.0
        window_breakdown: Dict[str, Dict[str, Any]] = {}

        with self._lock:
            timestamps = count_store.get(entity_id, [])
            active = [t for t in timestamps if now - t < self._ttl]
            count_store[entity_id] = active

            for window_name, window_sec in self._windows.items():
                cutoff = now - window_sec
                count = sum(1 for t in active if t > cutoff)
                limit = limits.get(window_name, 0)
                exceeded = count > limit
                if exceeded:
                    flagged = True
                    severity = self._compute_severity(count, limit)
                    anomalies.append(
                        f"{entity_label} {entity_id} exceeded {window_name} limit: "
                        f"{count}/{limit} (severity: {severity})"
                    )
                    risk_score += self._compute_risk_increment(severity, count, limit)

                window_breakdown[window_name] = {
                    "count": count,
                    "limit": limit,
                    "exceeded": exceeded,
                    "window_seconds": window_sec,
                }

        return {
            "entity_id": entity_id,
            "flagged": flagged,
            "anomalies": anomalies,
            "risk_score": round(risk_score, 2),
            "window_breakdown": window_breakdown,
        }

    def _record_request(self, request: FraudRequest) -> None:
        now = time.time()
        with self._lock:
            self._user_counts[request.user_id].append(now)
            self._user_counts[request.user_id] = [
                t for t in self._user_counts[request.user_id] if now - t < self._ttl
            ]

            if request.ip_address:
                self._ip_counts[request.ip_address].append(now)
                self._ip_counts[request.ip_address] = [
                    t for t in self._ip_counts[request.ip_address] if now - t < self._ttl
                ]

            if request.device_id:
                self._device_counts[request.device_id].append(now)
                self._device_counts[request.device_id] = [
                    t for t in self._device_counts[request.device_id] if now - t < self._ttl
                ]

    def _cleanup_expired(self) -> None:
        now = time.time()
        with self._lock:
            for store in (self._user_counts, self._ip_counts, self._device_counts):
                for key in list(store.keys()):
                    store[key] = [t for t in store[key] if now - t < self._ttl]
                    if not store[key]:
                        del store[key]

    @staticmethod
    def _compute_severity(count: int, limit: int) -> RiskLevel:
        ratio = count / limit if limit > 0 else 1.0
        if ratio >= 5.0:
            return RiskLevel.CRITICAL
        if ratio >= 3.0:
            return RiskLevel.HIGH
        if ratio >= 1.5:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW

    @staticmethod
    def _compute_risk_increment(severity: RiskLevel, count: int, limit: int) -> float:
        ratio = count / limit if limit > 0 else 1.0
        base = {
            RiskLevel.CRITICAL: 40.0,
            RiskLevel.HIGH: 25.0,
            RiskLevel.MEDIUM: 15.0,
            RiskLevel.LOW: 5.0,
        }.get(severity, 5.0)
        return base * min(ratio / 2.0, 2.0)
