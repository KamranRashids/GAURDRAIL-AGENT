from __future__ import annotations

import logging
import time
import uuid
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Dict, Optional

from src.domain.enums import AgentType
from src.domain.exceptions import AgentExecutionError
from src.domain.models import AgentResult, FraudRequest

logger = logging.getLogger(__name__)


class BaseAgent(ABC):
    agent_name: str = "base"
    agent_version: str = "1.0.0"
    agent_type: AgentType = AgentType.ORCHESTRATOR

    def __init__(self, agent_id: Optional[str] = None):
        self._agent_id = agent_id or f"{self.agent_name}_{uuid.uuid4().hex[:8]}"
        self._initialized = False
        self._metadata: Dict[str, Any] = {}

    @property
    def agent_id(self) -> str:
        return self._agent_id

    async def initialize(self) -> None:
        self._initialized = True
        logger.info("Agent %s (%s) initialized", self.agent_name, self._agent_id)

    async def cleanup(self) -> None:
        self._initialized = False
        logger.info("Agent %s (%s) cleaned up", self.agent_name, self._agent_id)

    async def health_check(self) -> bool:
        return self._initialized

    async def process(self, request: FraudRequest, context: Dict[str, Any]) -> AgentResult:
        start_time = time.monotonic()
        try:
            result = await self._process_impl(request, context)
            result.agent_type = self.agent_type
            result.agent_id = self._agent_id
            result.execution_time_ms = round((time.monotonic() - start_time) * 1000, 2)
            return result
        except Exception as e:
            elapsed = round((time.monotonic() - start_time) * 1000, 2)
            logger.exception("Agent %s failed after %.2fms", self.agent_name, elapsed)
            return AgentResult(
                agent_type=self.agent_type,
                agent_id=self._agent_id,
                execution_time_ms=elapsed,
                error=str(e),
                findings={"error": str(e)},
            )

    @abstractmethod
    async def _process_impl(self, request: FraudRequest, context: Dict[str, Any]) -> AgentResult:
        ...
