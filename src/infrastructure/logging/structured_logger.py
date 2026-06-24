from __future__ import annotations

import logging
import sys
from typing import Any, Dict, Optional

from src.config import Environment, settings
from src.infrastructure.logging.json_formatter import (
    JSONFormatter,
    SensitiveDataFilter,
)


class StructuredLogger:
    def __init__(
        self,
        name: str,
        level: Optional[str] = None,
        service_name: str = "gaurdrail-agent",
        environment: Optional[str] = None,
    ) -> None:
        self._logger = logging.getLogger(name)
        self._level = (level or settings.log_level.value).upper()
        self._logger.setLevel(getattr(logging, self._level, logging.INFO))
        self._logger.handlers.clear()
        self._logger.propagate = False

        env = environment or settings.environment.value

        handler = logging.StreamHandler(sys.stdout)
        handler.setLevel(getattr(logging, self._level, logging.INFO))

        formatter = JSONFormatter(
            service_name=service_name,
            environment=env,
            redact=not settings.is_testing,
        )
        handler.setFormatter(formatter)

        self._logger.addHandler(handler)
        self._logger.addFilter(SensitiveDataFilter())

    def _log(
        self,
        level: int,
        message: str,
        request_id: Optional[str] = None,
        correlation_id: Optional[str] = None,
        extra: Optional[Dict[str, Any]] = None,
        exc_info: bool = False,
    ) -> None:
        extra_data: Dict[str, Any] = {}
        if request_id is not None:
            extra_data["request_id"] = request_id
        if correlation_id is not None:
            extra_data["correlation_id"] = correlation_id
        if extra:
            extra_data["extra_data"] = extra

        self._logger.log(
            level,
            message,
            extra=extra_data,
            exc_info=exc_info,
        )

    def debug(
        self,
        message: str,
        request_id: Optional[str] = None,
        correlation_id: Optional[str] = None,
        extra: Optional[Dict[str, Any]] = None,
    ) -> None:
        self._log(logging.DEBUG, message, request_id, correlation_id, extra)

    def info(
        self,
        message: str,
        request_id: Optional[str] = None,
        correlation_id: Optional[str] = None,
        extra: Optional[Dict[str, Any]] = None,
    ) -> None:
        self._log(logging.INFO, message, request_id, correlation_id, extra)

    def warning(
        self,
        message: str,
        request_id: Optional[str] = None,
        correlation_id: Optional[str] = None,
        extra: Optional[Dict[str, Any]] = None,
    ) -> None:
        self._log(logging.WARNING, message, request_id, correlation_id, extra)

    def error(
        self,
        message: str,
        request_id: Optional[str] = None,
        correlation_id: Optional[str] = None,
        extra: Optional[Dict[str, Any]] = None,
        exc_info: bool = True,
    ) -> None:
        self._log(
            logging.ERROR,
            message,
            request_id,
            correlation_id,
            extra,
            exc_info=exc_info,
        )

    def critical(
        self,
        message: str,
        request_id: Optional[str] = None,
        correlation_id: Optional[str] = None,
        extra: Optional[Dict[str, Any]] = None,
        exc_info: bool = True,
    ) -> None:
        self._log(
            logging.CRITICAL,
            message,
            request_id,
            correlation_id,
            extra,
            exc_info=exc_info,
        )

    def bind(
        self,
        request_id: Optional[str] = None,
        correlation_id: Optional[str] = None,
    ) -> StructuredLogger:
        return self

    @property
    def logger(self) -> logging.Logger:
        return self._logger


_loggers: Dict[str, StructuredLogger] = {}


def get_logger(
    name: str,
    level: Optional[str] = None,
    service_name: str = "gaurdrail-agent",
    environment: Optional[str] = None,
) -> StructuredLogger:
    if name not in _loggers:
        _loggers[name] = StructuredLogger(
            name=name,
            level=level,
            service_name=service_name,
            environment=environment,
        )
    return _loggers[name]


logger = get_logger(__name__)
