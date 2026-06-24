from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from src.domain.enums import RiskLevel
from src.domain.exceptions import GaurdRailException
from src.domain.models import FraudRequest, FraudScore
from src.ports.services import FraudPatternService

logger = logging.getLogger(__name__)

_VELOCITY_THRESHOLD = 1000.0
_AMOUNT_HIGH_THRESHOLD = 10_000.0
_AMOUNT_VELOCITY_WINDOW_MINUTES = 60


class FraudPatternAnalyzer(FraudPatternService):
    def __init__(
        self,
        velocity_threshold: float = _VELOCITY_THRESHOLD,
        amount_high_threshold: float = _AMOUNT_HIGH_THRESHOLD,
        amount_velocity_window: int = _AMOUNT_VELOCITY_WINDOW_MINUTES,
    ):
        self._velocity_threshold = velocity_threshold
        self._amount_high_threshold = amount_high_threshold
        self._amount_velocity_window = amount_velocity_window

    async def analyze_patterns(self, request: FraudRequest) -> Dict[str, Any]:
        findings: Dict[str, Any] = {}
        anomalies: List[str] = []
        risk_contribution = 0.0

        velocity = await self._check_velocity_pattern(request)
        if velocity["flagged"]:
            findings["velocity"] = velocity
            anomalies.extend(velocity["details"])
            risk_contribution += velocity["risk_contribution"]

        amount_check = await self._check_amount_patterns(request)
        if amount_check["flagged"]:
            findings["amount"] = amount_check
            anomalies.extend(amount_check["details"])
            risk_contribution += amount_check["risk_contribution"]

        device_check = await self._check_new_device_pattern(request)
        if device_check["flagged"]:
            findings["new_device"] = device_check
            anomalies.extend(device_check["details"])
            risk_contribution += device_check["risk_contribution"]

        geo_check = await self._check_geo_anomaly(request)
        if geo_check["flagged"]:
            findings["geo_anomaly"] = geo_check
            anomalies.extend(geo_check["details"])
            risk_contribution += geo_check["risk_contribution"]

        return {
            "findings": findings,
            "anomalies": anomalies,
            "risk_contribution": round(risk_contribution, 2),
            "anomaly_count": len(anomalies),
            "patterns_analyzed": ["velocity", "amount", "new_device", "geo_anomaly"],
        }

    async def check_known_patterns(self, request: FraudRequest) -> List[str]:
        patterns: List[str] = []

        if request.amount and request.amount > self._amount_high_threshold:
            patterns.append("high_value_transaction")

        if request.transaction_type and request.transaction_type.lower() in (
            "wire_transfer",
            "international",
        ):
            patterns.append("high_risk_transaction_type")

        if not request.billing_address or not request.shipping_address:
            patterns.append("missing_address")

        request_metadata = request.metadata or {}
        if request_metadata.get("new_payment_method"):
            patterns.append("new_payment_method")

        if request_metadata.get("password_reset_recently"):
            patterns.append("recent_password_reset")

        if request_metadata.get("multiple_failed_attempts"):
            patterns.append("multiple_failed_attempts")

        return patterns

    async def _check_velocity_pattern(self, request: FraudRequest) -> Dict[str, Any]:
        flagged = False
        details: List[str] = []
        risk_contribution = 0.0

        if request.amount and request.amount > self._velocity_threshold:
            flagged = True
            details.append(f"Amount {request.amount} exceeds velocity threshold")
            risk_contribution += 15.0

        if request.metadata and request.metadata.get("rapid_successive_requests"):
            flagged = True
            details.append("Rapid successive requests detected")
            risk_contribution += 20.0

        return {"flagged": flagged, "details": details, "risk_contribution": risk_contribution}

    async def _check_amount_patterns(self, request: FraudRequest) -> Dict[str, Any]:
        flagged = False
        details: List[str] = []
        risk_contribution = 0.0

        if request.amount and request.amount > self._amount_high_threshold:
            flagged = True
            details.append(f"High amount transaction: {request.amount}")
            risk_contribution += 10.0

        if request.amount and request.currency:
            if request.currency.upper() not in ("USD", "EUR", "GBP", "CAD", "AUD"):
                flagged = True
                details.append(f"Unusual currency for transaction: {request.currency}")
                risk_contribution += 5.0

        if request.amount and request.metadata:
            avg_amount = request.metadata.get("average_transaction_amount", 0)
            if avg_amount and request.amount > avg_amount * 3:
                flagged = True
                details.append(
                    f"Amount {request.amount} is 3x above user average {avg_amount}"
                )
                risk_contribution += 12.0

        return {"flagged": flagged, "details": details, "risk_contribution": risk_contribution}

    async def _check_new_device_pattern(self, request: FraudRequest) -> Dict[str, Any]:
        flagged = False
        details: List[str] = []
        risk_contribution = 0.0

        if not request.device_id:
            return {"flagged": flagged, "details": details, "risk_contribution": risk_contribution}

        if request.metadata and request.metadata.get("is_new_device"):
            flagged = True
            details.append("Transaction from new device")
            risk_contribution += 8.0

        if request.metadata and request.metadata.get("device_country_mismatch"):
            flagged = True
            details.append("Device country mismatch with user profile")
            risk_contribution += 10.0

        if request.metadata and request.metadata.get("emulator_or_rooted"):
            flagged = True
            details.append("Emulator or rooted device detected")
            risk_contribution += 15.0

        return {"flagged": flagged, "details": details, "risk_contribution": risk_contribution}

    async def _check_geo_anomaly(self, request: FraudRequest) -> Dict[str, Any]:
        flagged = False
        details: List[str] = []
        risk_contribution = 0.0

        if not request.ip_address:
            return {"flagged": flagged, "details": details, "risk_contribution": risk_contribution}

        if request.metadata and request.metadata.get("ip_country_mismatch"):
            flagged = True
            details.append("IP country does not match billing country")
            risk_contribution += 12.0

        if request.metadata and request.metadata.get("ip_region_mismatch"):
            flagged = True
            details.append("IP region does not match user profile region")
            risk_contribution += 8.0

        if request.metadata and request.metadata.get("high_risk_country"):
            flagged = True
            details.append("Transaction from high-risk country")
            risk_contribution += 20.0

        if request.metadata and request.metadata.get("proxy_or_vpn_detected"):
            flagged = True
            details.append("Proxy or VPN detected")
            risk_contribution += 10.0

        return {"flagged": flagged, "details": details, "risk_contribution": risk_contribution}
