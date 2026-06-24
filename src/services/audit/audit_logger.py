from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, TextIO

from src.config import settings
from src.domain.enums import AuditEventType
from src.domain.models import AuditEntry
from src.domain.exceptions import AuditLogError
from src.ports.repositories import AuditRepository

logger = logging.getLogger(__name__)


class StructuredAuditLogger:
    def __init__(
        self,
        repository: Optional[AuditRepository] = None,
        stream: Optional[TextIO] = None,
        destinations: Optional[List[str]] = None,
    ):
        self._repository = repository
        self._stream = stream or sys.stdout
        self._destinations = destinations or ["database", "stream"]
        self._json_logger = logging.getLogger("audit.json")
        self._json_logger.setLevel(logging.INFO)

        if not self._json_logger.handlers:
            handler = logging.StreamHandler(self._stream)
            handler.setFormatter(logging.Formatter("%(message)s"))
            self._json_logger.addHandler(handler)

    async def log(
        self, entry: AuditEntry, correlation_id: Optional[str] = None
    ) -> AuditEntry:
        if correlation_id:
            entry = entry.model_copy(update={"correlation_id": correlation_id})

        entry = entry.model_copy(update={"timestamp": datetime.now(timezone.utc)})

        errors = []

        if "database" in self._destinations and self._repository is not None:
            try:
                entry = await self._repository.append_entry(entry)
            except Exception as e:
                error_msg = f"Database audit log failed: {e}"
                logger.error(error_msg)
                errors.append(error_msg)

        if "stream" in self._destinations:
            try:
                self._write_json_log(entry)
            except Exception as e:
                error_msg = f"Stream audit log failed: {e}"
                logger.error(error_msg)
                errors.append(error_msg)

        if errors and "database" in self._destinations:
            raise AuditLogError(f"Audit logging partially failed: {'; '.join(errors)}")

        return entry

    async def log_batch(
        self, entries: List[AuditEntry], correlation_id: Optional[str] = None
    ) -> List[AuditEntry]:
        updated = []
        for entry in entries:
            updates = {}
            if correlation_id:
                updates["correlation_id"] = correlation_id
            updates["timestamp"] = datetime.now(timezone.utc)
            updated.append(entry.model_copy(update=updates))
        entries = updated

        if "stream" in self._destinations:
            for entry in entries:
                try:
                    self._write_json_log(entry)
                except Exception as e:
                    logger.error("Stream audit log failed for entry %s: %s", entry.entry_id, e)

        if "database" in self._destinations and self._repository is not None:
            try:
                for entry in entries:
                    entry = await self._repository.append_entry(entry)
            except Exception as e:
                logger.error("Database audit log batch failed: %s", e)
                raise AuditLogError(f"Database audit batch failed: {e}") from e

        return entries

    def _write_json_log(self, entry: AuditEntry):
        log_entry = {
            "timestamp": entry.timestamp.isoformat(),
            "event_type": entry.event_type.value,
            "entry_id": entry.entry_id,
            "correlation_id": entry.correlation_id,
            "request_id": entry.request_id,
            "user_id": entry.user_id,
            "action": entry.action,
            "agent_type": entry.agent_type.value if entry.agent_type else None,
            "decision": entry.decision.value if entry.decision else None,
            "risk_score": entry.risk_score,
            "severity": entry.severity.value if entry.severity else None,
            "compliance_status": entry.compliance_status.value if entry.compliance_status else None,
            "triggered_policies": entry.triggered_policies,
            "source_ip": entry.source_ip,
            "user_agent": entry.user_agent,
            "immutable_hash": entry.immutable_hash,
            "previous_hash": entry.previous_hash,
            "details": entry.details,
        }
        self._json_logger.info(json.dumps(log_entry, default=str))

    async def log_event(
        self,
        event_type: AuditEventType,
        request_id: Optional[str] = None,
        user_id: Optional[str] = None,
        action: str = "",
        details: Optional[Dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
        **kwargs,
    ) -> AuditEntry:
        entry = AuditEntry(
            event_type=event_type,
            request_id=request_id,
            user_id=user_id,
            action=action,
            details=details or {},
            **kwargs,
        )
        return await self.log(entry, correlation_id=correlation_id)

    def add_destination(self, destination: str):
        if destination not in self._destinations:
            self._destinations.append(destination)

    def remove_destination(self, destination: str):
        if destination in self._destinations:
            self._destinations.remove(destination)

    async def set_stream(self, stream: TextIO):
        self._stream = stream
        for handler in self._json_logger.handlers:
            if isinstance(handler, logging.StreamHandler):
                handler.setStream(stream)
