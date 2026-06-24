from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Dict, List, Optional

from src.domain.enums import PolicyType, PolicyStatus, AuditEventType, ReviewStatus
from src.domain.models import (
    PolicyRule,
    PolicyDocument,
    AuditEntry,
    HumanReviewCase,
    FraudRequest,
    FraudResponse,
)


class PolicyRepository(ABC):
    @abstractmethod
    async def create_policy(self, policy: PolicyRule) -> PolicyRule:
        ...

    @abstractmethod
    async def get_policy(self, policy_id: str) -> Optional[PolicyRule]:
        ...

    @abstractmethod
    async def update_policy(self, policy: PolicyRule) -> PolicyRule:
        ...

    @abstractmethod
    async def deactivate_policy(self, policy_id: str) -> None:
        ...

    @abstractmethod
    async def list_policies(
        self,
        policy_type: Optional[PolicyType] = None,
        status: Optional[PolicyStatus] = None,
        active_only: bool = True,
        limit: int = 100,
        offset: int = 0,
    ) -> List[PolicyRule]:
        ...

    @abstractmethod
    async def get_active_policies(
        self, policy_type: Optional[PolicyType] = None
    ) -> List[PolicyRule]:
        ...

    @abstractmethod
    async def get_effective_policies(
        self, jurisdiction: Optional[str] = None
    ) -> List[PolicyRule]:
        ...


class AuditRepository(ABC):
    @abstractmethod
    async def append_entry(self, entry: AuditEntry) -> AuditEntry:
        ...

    @abstractmethod
    async def get_entry(self, entry_id: str) -> Optional[AuditEntry]:
        ...

    @abstractmethod
    async def query_entries(
        self,
        event_type: Optional[AuditEventType] = None,
        request_id: Optional[str] = None,
        user_id: Optional[str] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[AuditEntry]:
        ...

    @abstractmethod
    async def get_chain_for_request(self, request_id: str) -> List[AuditEntry]:
        ...

    @abstractmethod
    async def verify_chain_integrity(self) -> bool:
        ...

    @abstractmethod
    async def get_stats(
        self, start_time: datetime, end_time: datetime
    ) -> Dict[str, Any]:
        ...


class HumanReviewRepository(ABC):
    @abstractmethod
    async def create_case(self, case: HumanReviewCase) -> HumanReviewCase:
        ...

    @abstractmethod
    async def get_case(self, case_id: str) -> Optional[HumanReviewCase]:
        ...

    @abstractmethod
    async def update_case(self, case: HumanReviewCase) -> HumanReviewCase:
        ...

    @abstractmethod
    async def list_cases(
        self,
        status: Optional[ReviewStatus] = None,
        assigned_to: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[HumanReviewCase]:
        ...

    @abstractmethod
    async def assign_case(self, case_id: str, reviewer: str) -> HumanReviewCase:
        ...

    @abstractmethod
    async def get_pending_count(self) -> int:
        ...

    @abstractmethod
    async def get_overdue_cases(self, timeout_minutes: int) -> List[HumanReviewCase]:
        ...


class FraudCaseRepository(ABC):
    @abstractmethod
    async def save_request(self, request: FraudRequest) -> FraudRequest:
        ...

    @abstractmethod
    async def save_response(self, response: FraudResponse) -> FraudResponse:
        ...

    @abstractmethod
    async def get_request(self, request_id: str) -> Optional[FraudRequest]:
        ...

    @abstractmethod
    async def get_response(self, request_id: str) -> Optional[FraudResponse]:
        ...

    @abstractmethod
    async def get_user_history(
        self, user_id: str, limit: int = 50
    ) -> List[FraudRequest]:
        ...


class MetricsRepository(ABC):
    @abstractmethod
    async def increment_counter(self, metric_name: str, tags: Dict[str, str]) -> None:
        ...

    @abstractmethod
    async def record_gauge(self, metric_name: str, value: float, tags: Dict[str, str]) -> None:
        ...

    @abstractmethod
    async def record_histogram(
        self, metric_name: str, value: float, tags: Dict[str, str]
    ) -> None:
        ...

    @abstractmethod
    async def get_metric(self, metric_name: str, tags: Dict[str, str]) -> Optional[float]:
        ...
