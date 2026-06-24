from __future__ import annotations

import logging
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, AsyncGenerator, Dict, List, Optional, Tuple

from src.config import settings
from src.domain.enums import DecisionType, GuardrailAction
from src.domain.models import FraudDecision, FraudRequest, GuardrailResult
from src.ports.repositories import MetricsRepository
from src.ports.services import MonitoringService

logger = logging.getLogger(__name__)


class MetricsService(MonitoringService):
    def __init__(self, repository: Optional[MetricsRepository] = None):
        self._repository = repository
        self._counters: Dict[str, float] = {}
        self._gauges: Dict[str, float] = {}
        self._histograms: Dict[str, List[float]] = {}
        self._registry: Dict[str, Any] = {}
        self._prometheus_registry = None
        self._labels: Dict[str, str] = {
            "service": settings.monitoring_service_name,
            "environment": settings.environment.value,
        }

    async def _ensure_prometheus(self):
        if self._prometheus_registry is not None:
            return
        try:
            from prometheus_client import Counter, Gauge, Histogram, REGISTRY

            self._prometheus_registry = REGISTRY

            self._prom_metrics = {
                "requests_total": Counter(
                    "gaurdrail_requests_total",
                    "Total number of requests",
                    ["service", "environment", "source"],
                ),
                "decisions_total": Counter(
                    "gaurdrail_decisions_total",
                    "Total number of decisions",
                    ["service", "environment", "decision"],
                ),
                "guardrail_triggers_total": Counter(
                    "gaurdrail_guardrail_triggers_total",
                    "Total guardrail triggers",
                    ["service", "environment", "action"],
                ),
                "policy_violations_total": Counter(
                    "gaurdrail_policy_violations_total",
                    "Total policy violations",
                    ["service", "environment", "severity"],
                ),
                "errors_total": Counter(
                    "gaurdrail_errors_total",
                    "Total errors",
                    ["service", "environment", "error_type"],
                ),
                "processing_time_seconds": Histogram(
                    "gaurdrail_processing_time_seconds",
                    "Processing time in seconds",
                    ["service", "environment", "operation"],
                    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
                ),
                "risk_score_gauge": Gauge(
                    "gaurdrail_risk_score",
                    "Current risk score",
                    ["service", "environment", "level"],
                ),
                "active_requests_gauge": Gauge(
                    "gaurdrail_active_requests",
                    "Currently active requests",
                    ["service", "environment"],
                ),
                "human_review_queue_gauge": Gauge(
                    "gaurdrail_human_review_queue",
                    "Human review queue size",
                    ["service", "environment"],
                ),
            }
        except ImportError:
            logger.warning("prometheus_client not available, metrics will be in-memory only")
            self._prometheus_registry = None
            self._prom_metrics = {}

    async def record_request(self, request: FraudRequest) -> None:
        await self._ensure_prometheus()
        source = request.source or "api"
        tags = {"source": source}

        await self.increment_counter("requests_total", tags)
        if self._prom_metrics:
            self._prom_metrics["requests_total"].labels(
                service=self._labels["service"],
                environment=self._labels["environment"],
                source=source,
            ).inc()

        await self._record_to_repo("increment_counter", "requests_total", 1, tags)

    async def record_decision(self, decision: FraudDecision) -> None:
        await self._ensure_prometheus()
        decision_label = decision.decision.value.lower()
        tags = {"decision": decision_label}

        await self.increment_counter("decisions_total", tags)
        if self._prom_metrics:
            self._prom_metrics["decisions_total"].labels(
                service=self._labels["service"],
                environment=self._labels["environment"],
                decision=decision_label,
            ).inc()

        await self.record_gauge("risk_score", decision.risk_score, {"level": "overall"})
        if self._prom_metrics:
            self._prom_metrics["risk_score_gauge"].labels(
                service=self._labels["service"],
                environment=self._labels["environment"],
                level="overall",
            ).set(decision.risk_score)

        await self._record_to_repo("increment_counter", "decisions_total", 1, tags)
        await self._record_to_repo("record_gauge", "risk_score", decision.risk_score, {"level": "overall"})

    async def record_guardrail_event(self, result: GuardrailResult) -> None:
        await self._ensure_prometheus()
        action_label = result.action.value.lower()
        tags = {"action": action_label}

        await self.increment_counter("guardrail_triggers_total", tags)
        if self._prom_metrics:
            self._prom_metrics["guardrail_triggers_total"].labels(
                service=self._labels["service"],
                environment=self._labels["environment"],
                action=action_label,
            ).inc()

        if result.violations:
            for violation in result.violations:
                violation_tags = {"violation_type": violation[:50]}
                await self.increment_counter("policy_violations_total", violation_tags)

        await self._record_to_repo("increment_counter", "guardrail_triggers_total", 1, tags)

    async def record_processing_time(
        self, operation: str, duration_ms: float
    ) -> None:
        await self._ensure_prometheus()
        duration_seconds = duration_ms / 1000.0
        tags = {"operation": operation}

        await self.record_histogram("processing_time_seconds", duration_seconds, tags)
        if self._prom_metrics:
            self._prom_metrics["processing_time_seconds"].labels(
                service=self._labels["service"],
                environment=self._labels["environment"],
                operation=operation,
            ).observe(duration_seconds)

        await self._record_to_repo("record_histogram", "processing_time_seconds", duration_seconds, tags)

    async def record_error(
        self, error_type: str, error_message: str
    ) -> None:
        await self._ensure_prometheus()
        tags = {"error_type": error_type}

        await self.increment_counter("errors_total", tags)
        if self._prom_metrics:
            self._prom_metrics["errors_total"].labels(
                service=self._labels["service"],
                environment=self._labels["environment"],
                error_type=error_type,
            ).inc()

        await self._record_to_repo("increment_counter", "errors_total", 1, tags)

    async def record_metric(
        self, name: str, value: float, tags: Dict[str, str]
    ) -> None:
        await self.record_gauge(name, value, tags)

    async def increment_counter(
        self, name: str, tags: Optional[Dict[str, str]] = None
    ) -> None:
        key = self._metric_key(name, tags or {})
        self._counters[key] = self._counters.get(key, 0) + 1

    async def record_gauge(
        self, name: str, value: float, tags: Optional[Dict[str, str]] = None
    ) -> None:
        key = self._metric_key(name, tags or {})
        self._gauges[key] = value

    async def record_histogram(
        self, name: str, value: float, tags: Optional[Dict[str, str]] = None
    ) -> None:
        key = self._metric_key(name, tags or {})
        if key not in self._histograms:
            self._histograms[key] = []
        self._histograms[key].append(value)

        max_samples = 1000
        if len(self._histograms[key]) > max_samples:
            self._histograms[key] = self._histograms[key][-max_samples:]

    def _metric_key(self, name: str, tags: Dict[str, str]) -> str:
        sorted_tags = sorted(tags.items())
        tag_str = ",".join(f"{k}={v}" for k, v in sorted_tags)
        return f"{name}{{{tag_str}}}" if tag_str else name

    async def _record_to_repo(
        self, method: str, name: str, value: Any, tags: Dict[str, str]
    ) -> None:
        if self._repository is None:
            return
        try:
            repo_method = getattr(self._repository, method, None)
            if repo_method is not None:
                await repo_method(name, value, tags)
        except Exception as e:
            logger.debug("Failed to record metric to repository: %s", e)

    async def get_dashboard_data(self) -> Dict[str, Any]:
        await self._ensure_prometheus()

        dashboard = {
            "counters": dict(self._counters),
            "gauges": dict(self._gauges),
            "histograms": {},
            "prometheus": {},
        }

        for key, values in self._histograms.items():
            if values:
                dashboard["histograms"][key] = {
                    "count": len(values),
                    "min": round(min(values), 4),
                    "max": round(max(values), 4),
                    "avg": round(sum(values) / len(values), 4),
                    "p50": round(sorted(values)[len(values) // 2], 4),
                    "p95": round(sorted(values)[int(len(values) * 0.95)], 4),
                    "p99": round(sorted(values)[int(len(values) * 0.99)], 4),
                }

        if self._prometheus_registry is not None:
            try:
                from prometheus_client import generate_latest, CONTENT_TYPE_LATEST

                dashboard["prometheus"] = {
                    "content_type": CONTENT_TYPE_LATEST,
                    "data": generate_latest(self._prometheus_registry).decode("utf-8"),
                }
            except Exception as e:
                logger.error("Failed to generate prometheus metrics: %s", e)

        return dashboard

    async def get_prometheus_metrics(self) -> Optional[str]:
        await self._ensure_prometheus()
        if self._prometheus_registry is None:
            return None
        try:
            from prometheus_client import generate_latest

            return generate_latest(self._prometheus_registry).decode("utf-8")
        except Exception:
            return None

    async def record_active_request(self, delta: int = 1) -> None:
        key = self._metric_key("active_requests", {})
        current = self._gauges.get(key, 0)
        self._gauges[key] = max(0, current + delta)

        if self._prom_metrics:
            self._prom_metrics["active_requests_gauge"].labels(
                service=self._labels["service"],
                environment=self._labels["environment"],
            ).set(self._gauges[key])

    async def record_human_review_queue(self, size: int) -> None:
        tags = {}
        await self.record_gauge("human_review_queue", size, tags)

        if self._prom_metrics:
            self._prom_metrics["human_review_queue_gauge"].labels(
                service=self._labels["service"],
                environment=self._labels["environment"],
            ).set(size)

    @asynccontextmanager
    async def track_processing_time(
        self, operation: str
    ) -> AsyncGenerator[None, None]:
        start = time.monotonic()
        try:
            yield
        finally:
            elapsed_ms = (time.monotonic() - start) * 1000
            await self.record_processing_time(operation, elapsed_ms)

    async def get_counter(self, name: str, tags: Optional[Dict[str, str]] = None) -> float:
        key = self._metric_key(name, tags or {})
        return self._counters.get(key, 0)

    async def get_gauge(self, name: str, tags: Optional[Dict[str, str]] = None) -> Optional[float]:
        key = self._metric_key(name, tags or {})
        return self._gauges.get(key)

    async def reset_metrics(self) -> None:
        self._counters.clear()
        self._gauges.clear()
        self._histograms.clear()
