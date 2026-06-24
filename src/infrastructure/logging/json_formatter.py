from __future__ import annotations

import json
import logging
import re
import traceback
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

SENSITIVE_FIELDS: List[str] = [
    "password",
    "secret",
    "key",
    "token",
    "api_key",
    "api_key",
    "auth_token",
    "access_token",
    "refresh_token",
    "jwt",
    "authorization",
    "credit_card",
    "ssn",
    "cnic",
    "passport",
    "bank_account",
    "private_key",
]

SENSITIVE_PATTERNS: List[re.Pattern] = [
    re.compile(r"(?i)(password|secret|key|token|api_key|auth|jwt)\s*[:=]\s*\S+"),
    re.compile(r"(?i)(authorization|bearer)\s+\S+"),
    re.compile(r"\b\d{4}[-]?\d{4}[-]?\d{4}[-]?\d{4}\b"),
    re.compile(r"\b\d{3}[-]?\d{2}[-]?\d{4}\b"),
]


def redact_sensitive(value: str) -> str:
    for pattern in SENSITIVE_PATTERNS:
        value = pattern.sub(lambda m: m.group(0).split(":")[0] + ":****" if ":" in m.group(0) else m.group(0).split("=")[0] + "=****" if "=" in m.group(0) else "****", value)
    return value


def _redact_value(value: Any, key: str = "") -> Any:
    if isinstance(value, str):
        key_lower = key.lower()
        for field in SENSITIVE_FIELDS:
            if field in key_lower:
                return "****"
        if len(value) > 0 and any(len(value) > 4 and re.search(r"[\w\-_]{8,}", value)):
            pass
        return redact_sensitive(value)
    if isinstance(value, dict):
        return {k: _redact_value(v, k) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_value(v, key) for v in value]
    return value


class SensitiveDataFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if hasattr(record, "msg") and isinstance(record.msg, str):
            record.msg = redact_sensitive(record.msg)
        if record.args:
            record.args = tuple(
                _redact_value(arg) if isinstance(arg, str) else arg
                for arg in record.args
            )
        return True


class JSONFormatter(logging.Formatter):
    def __init__(
        self,
        fmt: Optional[str] = None,
        datefmt: Optional[str] = None,
        service_name: str = "gaurdrail-agent",
        environment: str = "development",
        redact: bool = True,
    ):
        super().__init__(fmt, datefmt)
        self._service_name = service_name
        self._environment = environment
        self._redact = redact

    def format(self, record: logging.LogRecord) -> str:
        log_entry: Dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(
                record.created, tz=timezone.utc
            ).isoformat(),
            "level": record.levelname,
            "service": self._service_name,
            "environment": self._environment,
            "logger": record.name,
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
            "message": record.getMessage(),
        }

        if record.exc_info and record.exc_info[0] is not None:
            log_entry["exception"] = {
                "type": record.exc_info[0].__name__,
                "value": str(record.exc_info[1]),
                "traceback": "".join(
                    traceback.format_exception(*record.exc_info)
                ),
            }

        if hasattr(record, "request_id"):
            log_entry["request_id"] = record.request_id

        if hasattr(record, "correlation_id"):
            log_entry["correlation_id"] = record.correlation_id

        if hasattr(record, "extra_data"):
            log_entry["extra"] = record.extra_data

        extra_keys = [
            k
            for k in dir(record)
            if not k.startswith("_")
            and k
            not in {
                "args",
                "asctime",
                "created",
                "exc_info",
                "exc_text",
                "filename",
                "funcName",
                "id",
                "levelname",
                "levelno",
                "lineno",
                "module",
                "msecs",
                "message",
                "msg",
                "name",
                "pathname",
                "process",
                "processName",
                "relativeCreated",
                "stack_info",
                "thread",
                "threadName",
                "request_id",
                "correlation_id",
                "extra_data",
            }
        ]
        for key in extra_keys:
            val = getattr(record, key, None)
            if val is not None:
                log_entry[key] = val

        if self._redact:
            log_entry = _redact_value(log_entry)

        return json.dumps(log_entry, default=str, ensure_ascii=False)
