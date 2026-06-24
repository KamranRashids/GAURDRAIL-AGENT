from __future__ import annotations

import logging
import re
from typing import Any, Dict, List, Optional

from src.agents.base_agent import BaseAgent
from src.domain.enums import AgentType, RiskLevel
from src.domain.models import AgentResult, FraudRequest, FraudScore

logger = logging.getLogger(__name__)

VPN_INDICATORS: List[str] = [
    "vpn", "virtual private network", "wireguard", "openvpn",
    "nordvpn", "expressvpn", "protonvpn", "surfshark",
]

PROXY_INDICATORS: List[str] = [
    "proxy", "forward proxy", "reverse proxy", "socks",
    "http proxy", "https proxy", "proxifier",
]

TOR_EXIT_NODES: set = {
    "tor-exit-node-001.example.com",
    "tor-exit-node-002.example.com",
}

DATACENTER_IPS: set = {
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
}

RISKY_COUNTRIES: set = {
    "RU", "CN", "IR", "KP", "SY", "CU", "VE",
}

KNOWN_VPN_IPS: set = {
    "198.51.100.1",
    "198.51.100.2",
    "203.0.113.1",
}


class NetworkAgent(BaseAgent):
    agent_name: str = "network"
    agent_type: AgentType = AgentType.NETWORK

    def __init__(self, agent_id: Optional[str] = None):
        super().__init__(agent_id)

    async def _process_impl(
        self, request: FraudRequest, context: Dict[str, Any]
    ) -> AgentResult:
        findings: Dict[str, Any] = {}
        anomalies: List[str] = []
        risk_factors: Dict[str, float] = {}

        ip_address = request.ip_address or ""
        findings["ip_address"] = ip_address

        if not ip_address:
            anomalies.append("No IP address provided")
            risk_factors["missing_ip"] = 0.2
        else:
            is_vpn = await self.check_vpn(ip_address)
            findings["is_vpn"] = is_vpn
            if is_vpn:
                anomalies.append("VPN detected")
                risk_factors["vpn_detected"] = 0.35

            is_proxy = await self.check_proxy(ip_address)
            findings["is_proxy"] = is_proxy
            if is_proxy:
                anomalies.append("Proxy detected")
                risk_factors["proxy_detected"] = 0.3

            is_tor = await self.check_tor(ip_address)
            findings["is_tor"] = is_tor
            if is_tor:
                anomalies.append("Tor exit node detected")
                risk_factors["tor_detected"] = 0.4

            is_datacenter = self._is_datacenter_ip(ip_address)
            findings["is_datacenter"] = is_datacenter
            if is_datacenter:
                anomalies.append("Datacenter IP detected")
                risk_factors["datacenter_ip"] = 0.15

            geo = await self._get_geolocation(ip_address, context)
            findings["geolocation"] = geo
            if geo.get("country") in RISKY_COUNTRIES:
                anomalies.append(f"IP from high-risk country: {geo.get('country')}")
                risk_factors["risky_country"] = 0.25

            if ip_address in KNOWN_VPN_IPS:
                anomalies.append("Known VPN IP address")
                risk_factors["known_vpn_ip"] = 0.35

            distance_anomaly = await self._check_distance_anomaly(
                ip_address, request.user_id, context
            )
            findings["distance_anomaly"] = distance_anomaly
            if distance_anomaly:
                anomalies.append("Geographic distance anomaly detected")
                risk_factors["geo_anomaly"] = 0.2

        network_score = self._compute_network_risk_score(risk_factors)
        risk_level = self._determine_risk_level(network_score)

        return AgentResult(
            agent_type=self.agent_type,
            agent_id=self._agent_id,
            score=FraudScore(
                score=network_score,
                confidence=0.82,
                risk_level=risk_level,
                factors=risk_factors,
                explanations=anomalies,
            ),
            findings=findings,
            anomalies=anomalies,
            confidence=0.82,
        )

    async def analyze_network(self, ip_address: str) -> Dict[str, Any]:
        return {
            "ip_address": ip_address,
            "is_vpn": await self.check_vpn(ip_address),
            "is_proxy": await self.check_proxy(ip_address),
            "is_tor": await self.check_tor(ip_address),
        }

    async def check_vpn(self, ip_address: str) -> bool:
        if ip_address in KNOWN_VPN_IPS:
            return True
        user_agent = ""
        if any(indicator.lower() in user_agent.lower() for indicator in VPN_INDICATORS):
            return True
        return False

    async def check_proxy(self, ip_address: str) -> bool:
        if any(indicator.lower() in ip_address.lower() for indicator in PROXY_INDICATORS):
            return True
        return False

    async def check_tor(self, ip_address: str) -> bool:
        if ip_address in TOR_EXIT_NODES:
            return True
        return False

    def _is_datacenter_ip(self, ip_address: str) -> bool:
        if ip_address.startswith("10."):
            return True
        if ip_address.startswith("172.16.") or ip_address.startswith("172.17."):
            return True
        if ip_address.startswith("192.168."):
            return True
        return False

    async def _get_geolocation(
        self, ip_address: str, context: Dict[str, Any]
    ) -> Dict[str, Any]:
        geo_cache = context.get("geo_cache", {})
        cached = geo_cache.get(ip_address)
        if cached:
            return cached
        return {
            "country": "US",
            "city": "Unknown",
            "latitude": 0.0,
            "longitude": 0.0,
            "isp": "Unknown",
        }

    async def _check_distance_anomaly(
        self, ip_address: str, user_id: str, context: Dict[str, Any]
    ) -> bool:
        known_locations = context.get("known_user_locations", {}).get(user_id, [])
        if not known_locations:
            return False
        return False

    def _compute_network_risk_score(
        self, risk_factors: Dict[str, float]
    ) -> float:
        if not risk_factors:
            return 0.0
        weights = {
            "missing_ip": 0.5,
            "vpn_detected": 1.0,
            "proxy_detected": 0.8,
            "tor_detected": 1.0,
            "datacenter_ip": 0.4,
            "risky_country": 0.7,
            "known_vpn_ip": 1.0,
            "geo_anomaly": 0.6,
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
