from __future__ import annotations

import logging
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, AsyncGenerator, Dict, Optional

from src.config import settings

logger = logging.getLogger(__name__)


class Span:
    def __init__(
        self,
        name: str,
        trace_id: str,
        span_id: str,
        parent_span_id: Optional[str] = None,
        attributes: Optional[Dict[str, Any]] = None,
    ):
        self.name = name
        self.trace_id = trace_id
        self.span_id = span_id
        self.parent_span_id = parent_span_id
        self.attributes = attributes or {}
        self.start_time = time.monotonic()
        self.end_time: Optional[float] = None
        self.status: str = "OK"
        self.events: list[Dict[str, Any]] = []

    def add_event(self, name: str, attributes: Optional[Dict[str, Any]] = None):
        self.events.append({
            "name": name,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "attributes": attributes or {},
        })

    def set_attribute(self, key: str, value: Any):
        self.attributes[key] = value

    def set_status(self, status: str):
        self.status = status

    def finish(self):
        self.end_time = time.monotonic()

    @property
    def duration_ms(self) -> float:
        end = self.end_time or time.monotonic()
        return (end - self.start_time) * 1000

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "attributes": self.attributes,
            "events": self.events,
            "status": self.status,
            "duration_ms": round(self.duration_ms, 2),
            "start_time": datetime.fromtimestamp(self.start_time, tz=timezone.utc).isoformat(),
            "end_time": (
                datetime.fromtimestamp(self.end_time, tz=timezone.utc).isoformat()
                if self.end_time
                else None
            ),
        }


class TracingService:
    def __init__(self, service_name: Optional[str] = None):
        self._service_name = service_name or settings.monitoring_service_name
        self._tracer_provider = None
        self._tracer = None
        self._active_spans: Dict[str, Span] = {}
        self._completed_spans: list[Span] = []
        self._max_completed_spans: int = 10000
        self._current_trace_id: Optional[str] = None
        self._current_span_id: Optional[str] = None
        self._span_stack: list[str] = []

    async def _ensure_opentelemetry(self):
        if self._tracer is not None:
            return
        try:
            from opentelemetry import trace
            from opentelemetry.sdk.trace import TracerProvider
            from opentelemetry.sdk.trace.export import (
                BatchSpanProcessor,
                ConsoleSpanExporter,
            )
            from opentelemetry.sdk.resources import Resource

            resource = Resource.create({
                "service.name": self._service_name,
                "service.version": settings.app_version,
                "deployment.environment": settings.environment.value,
            })

            self._tracer_provider = TracerProvider(resource=resource)
            self._tracer_provider.add_span_processor(
                BatchSpanProcessor(ConsoleSpanExporter())
            )
            trace.set_tracer_provider(self._tracer_provider)
            self._tracer = trace.get_tracer(self._service_name)
        except ImportError:
            logger.debug("OpenTelemetry not available, using local span tracking")
            self._tracer = None

    def generate_trace_id(self) -> str:
        return str(uuid.uuid4())

    def generate_span_id(self) -> str:
        return str(uuid.uuid4())[:16]

    async def start_trace(
        self, name: str, attributes: Optional[Dict[str, Any]] = None
    ) -> str:
        trace_id = self.generate_trace_id()
        self._current_trace_id = trace_id

        span = Span(
            name=name,
            trace_id=trace_id,
            span_id=self.generate_span_id(),
            attributes=attributes or {},
        )

        self._active_spans[span.span_id] = span
        self._current_span_id = span.span_id
        self._span_stack = [span.span_id]

        await self._ensure_opentelemetry()
        if self._tracer is not None:
            otel_span = self._tracer.start_span(
                name,
                attributes=attributes or {},
                kind=1,
            )
            self._otel_spans[span.span_id] = otel_span

        return trace_id

    async def start_span(
        self,
        name: str,
        trace_id: Optional[str] = None,
        parent_span_id: Optional[str] = None,
        attributes: Optional[Dict[str, Any]] = None,
    ) -> str:
        actual_trace_id = trace_id or self._current_trace_id or self.generate_trace_id()
        actual_parent_id = parent_span_id or (self._span_stack[-1] if self._span_stack else None)

        span = Span(
            name=name,
            trace_id=actual_trace_id,
            span_id=self.generate_span_id(),
            parent_span_id=actual_parent_id,
            attributes=attributes or {},
        )

        span.set_attribute("service.name", self._service_name)
        span.set_attribute("trace.id", actual_trace_id)

        self._active_spans[span.span_id] = span
        self._current_trace_id = actual_trace_id
        self._current_span_id = span.span_id
        self._span_stack.append(span.span_id)

        return span.span_id

    async def end_span(
        self,
        span_id: Optional[str] = None,
        status: str = "OK",
        attributes: Optional[Dict[str, Any]] = None,
    ):
        sid = span_id or self._current_span_id
        if sid is None:
            return

        span = self._active_spans.pop(sid, None)
        if span is None:
            return

        if attributes:
            for k, v in attributes.items():
                span.set_attribute(k, v)

        span.set_status(status)
        span.finish()

        if self._span_stack and self._span_stack[-1] == sid:
            self._span_stack.pop()
            self._current_span_id = self._span_stack[-1] if self._span_stack else None

        self._completed_spans.append(span)
        if len(self._completed_spans) > self._max_completed_spans:
            self._completed_spans = self._completed_spans[-self._max_completed_spans:]

        if self._tracer is not None and hasattr(self, "_otel_spans"):
            otel_span = self._otel_spans.pop(sid, None)
            if otel_span is not None:
                if status == "ERROR":
                    otel_span.set_status(2)
                otel_span.end()

    @asynccontextmanager
    async def trace(
        self,
        name: str,
        attributes: Optional[Dict[str, Any]] = None,
        trace_id: Optional[str] = None,
    ) -> AsyncGenerator[Span, None]:
        sid = await self.start_span(name, trace_id=trace_id, attributes=attributes)
        span = self._active_spans.get(sid)
        try:
            yield span
        except Exception as e:
            if span:
                span.set_status("ERROR")
                span.add_event("exception", {"message": str(e)})
            await self.end_span(sid, status="ERROR")
            raise
        else:
            await self.end_span(sid, status="OK")

    async def add_event(
        self, name: str, attributes: Optional[Dict[str, Any]] = None
    ):
        if self._current_span_id and self._current_span_id in self._active_spans:
            self._active_spans[self._current_span_id].add_event(name, attributes)

    async def set_attribute(self, key: str, value: Any):
        if self._current_span_id and self._current_span_id in self._active_spans:
            self._active_spans[self._current_span_id].set_attribute(key, value)

    async def get_trace_spans(self, trace_id: str) -> list[Span]:
        spans = [s for s in self._completed_spans if s.trace_id == trace_id]
        spans.extend(
            s for s in self._active_spans.values() if s.trace_id == trace_id
        )
        spans.sort(key=lambda s: s.start_time)
        return spans

    async def get_span_tree(self, trace_id: str) -> Dict[str, Any]:
        spans = await self.get_trace_spans(trace_id)

        span_map: Dict[str, Dict[str, Any]] = {}
        for span in spans:
            span_map[span.span_id] = {
                **span.to_dict(),
                "children": [],
            }

        roots = []
        for span_id, node in span_map.items():
            parent_id = node.get("parent_span_id")
            if parent_id and parent_id in span_map:
                span_map[parent_id]["children"].append(node)
            else:
                roots.append(node)

        return {
            "trace_id": trace_id,
            "spans": len(spans),
            "root_spans": roots,
            "total_duration_ms": round(
                sum(n["duration_ms"] for n in span_map.values()), 2
            ),
        }

    async def get_active_spans(self) -> list[Dict[str, Any]]:
        return [s.to_dict() for s in self._active_spans.values()]

    async def get_trace_summary(self, trace_id: str) -> Dict[str, Any]:
        spans = await self.get_trace_spans(trace_id)
        if not spans:
            return {"trace_id": trace_id, "spans": 0}

        total_duration = sum(s.duration_ms for s in spans)
        errors = [s for s in spans if s.status == "ERROR"]

        return {
            "trace_id": trace_id,
            "total_spans": len(spans),
            "total_duration_ms": round(total_duration, 2),
            "error_count": len(errors),
            "span_names": list({s.name for s in spans}),
            "start_time": spans[0].to_dict()["start_time"],
            "end_time": spans[-1].to_dict()["end_time"],
        }

    async def inject_trace_context(self) -> Dict[str, str]:
        return {
            "trace_id": self._current_trace_id or "",
            "span_id": self._current_span_id or "",
            "service": self._service_name,
        }

    async def extract_trace_context(
        self, headers: Dict[str, str]
    ) -> Optional[str]:
        trace_id = headers.get("x-trace-id") or headers.get("trace_id")
        if trace_id:
            self._current_trace_id = trace_id
        return trace_id

    async def shutdown(self):
        for sid in list(self._active_spans.keys()):
            await self.end_span(sid, status="CANCELLED")

        if self._tracer_provider is not None:
            try:
                self._tracer_provider.shutdown()
            except Exception:
                pass

        self._completed_spans.clear()
        self._active_spans.clear()
        self._span_stack.clear()
