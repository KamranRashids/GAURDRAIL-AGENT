from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from src.domain.enums import (
    AuditEventType,
    PolicyStatus,
    PolicyType,
    ReviewStatus,
)
from src.domain.exceptions import AuditLogError, ResourceNotFoundError
from src.domain.models import (
    AuditEntry,
    FraudRequest,
    FraudResponse,
    HumanReviewCase,
    PolicyRule,
)
from src.infrastructure.database.models import (
    SQLAuditEntry,
    SQLFraudRequest,
    SQLFraudResponse,
    SQLHumanReviewCase,
    SQLPolicyRule,
)
from src.ports.repositories import (
    AuditRepository,
    FraudCaseRepository,
    HumanReviewRepository,
    MetricsRepository,
    PolicyRepository,
)


class SQLAuditRepository(AuditRepository):
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def append_entry(self, entry: AuditEntry) -> AuditEntry:
        last_entry = await self._get_last_entry()
        previous_hash = last_entry.immutable_hash if last_entry else None

        entry_with_chain = entry.model_copy(
            update={"previous_hash": previous_hash, "immutable_hash": None}
        )
        current_hash = self._compute_hash(entry_with_chain)
        entry_with_hash = entry_with_chain.model_copy(
            update={"immutable_hash": current_hash}
        )

        db_entry = SQLAuditEntry.from_domain(entry_with_hash)
        self._session.add(db_entry)
        await self._session.flush()
        return entry_with_hash

    async def get_entry(self, entry_id: str) -> Optional[AuditEntry]:
        stmt = select(SQLAuditEntry).where(
            SQLAuditEntry.entry_id == entry_id
        )
        result = await self._session.execute(stmt)
        db_entry = result.scalar_one_or_none()
        return db_entry.to_domain() if db_entry else None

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
        stmt = select(SQLAuditEntry).order_by(SQLAuditEntry.timestamp.desc())

        if event_type is not None:
            stmt = stmt.where(SQLAuditEntry.event_type == event_type.value)
        if request_id is not None:
            stmt = stmt.where(SQLAuditEntry.request_id == request_id)
        if user_id is not None:
            stmt = stmt.where(SQLAuditEntry.user_id == user_id)
        if start_time is not None:
            stmt = stmt.where(SQLAuditEntry.timestamp >= start_time)
        if end_time is not None:
            stmt = stmt.where(SQLAuditEntry.timestamp <= end_time)

        stmt = stmt.offset(offset).limit(limit)
        result = await self._session.execute(stmt)
        return [row.to_domain() for row in result.scalars().all()]

    async def get_chain_for_request(self, request_id: str) -> List[AuditEntry]:
        stmt = (
            select(SQLAuditEntry)
            .where(SQLAuditEntry.request_id == request_id)
            .order_by(SQLAuditEntry.timestamp.asc())
        )
        result = await self._session.execute(stmt)
        return [row.to_domain() for row in result.scalars().all()]

    async def verify_chain_integrity(self) -> bool:
        stmt = (
            select(SQLAuditEntry)
            .where(SQLAuditEntry.immutable_hash.isnot(None))
            .order_by(SQLAuditEntry.timestamp.asc())
        )
        result = await self._session.execute(stmt)
        entries = list(result.scalars().all())

        for i, entry in enumerate(entries):
            domain_entry = entry.to_domain()

            expected_previous = entries[i - 1].immutable_hash if i > 0 else None
            if domain_entry.previous_hash != expected_previous:
                return False

            verify_entry = domain_entry.model_copy(
                update={"immutable_hash": None}
            )
            expected_hash = self._compute_hash(verify_entry)
            if domain_entry.immutable_hash != expected_hash:
                return False

        return True

    async def get_stats(
        self, start_time: datetime, end_time: datetime
    ) -> Dict[str, Any]:
        stmt = select(SQLAuditEntry).where(
            SQLAuditEntry.timestamp.between(start_time, end_time)
        )
        result = await self._session.execute(stmt)
        entries = list(result.scalars().all())

        event_counts: Dict[str, int] = {}
        for e in entries:
            event_counts[e.event_type] = event_counts.get(e.event_type, 0) + 1

        return {
            "total_entries": len(entries),
            "event_counts": event_counts,
            "start_time": start_time.isoformat(),
            "end_time": end_time.isoformat(),
        }

    async def _get_last_entry(self) -> Optional[SQLAuditEntry]:
        stmt = (
            select(SQLAuditEntry)
            .where(SQLAuditEntry.immutable_hash.isnot(None))
            .order_by(SQLAuditEntry.timestamp.desc())
            .limit(1)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one_or_none()

    def _compute_hash(self, entry: AuditEntry) -> str:
        data = {
            "entry_id": entry.entry_id,
            "event_type": entry.event_type.value if entry.event_type else None,
            "timestamp": entry.timestamp.isoformat() if entry.timestamp else None,
            "request_id": entry.request_id,
            "user_id": entry.user_id,
            "action": entry.action,
            "risk_score": entry.risk_score,
            "previous_hash": entry.previous_hash,
        }
        raw = json.dumps(data, sort_keys=True, default=str).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()


class SQLHumanReviewRepository(HumanReviewRepository):
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create_case(self, case: HumanReviewCase) -> HumanReviewCase:
        db_case = SQLHumanReviewCase.from_domain(case)
        self._session.add(db_case)
        await self._session.flush()
        return db_case.to_domain()

    async def get_case(self, case_id: str) -> Optional[HumanReviewCase]:
        stmt = select(SQLHumanReviewCase).where(
            SQLHumanReviewCase.case_id == case_id
        )
        result = await self._session.execute(stmt)
        db_case = result.scalar_one_or_none()
        return db_case.to_domain() if db_case else None

    async def update_case(self, case: HumanReviewCase) -> HumanReviewCase:
        stmt = select(SQLHumanReviewCase).where(
            SQLHumanReviewCase.case_id == case.case_id
        )
        result = await self._session.execute(stmt)
        db_case = result.scalar_one_or_none()
        if db_case is None:
            raise ResourceNotFoundError("HumanReviewCase", case.case_id)

        updated = SQLHumanReviewCase.from_domain(case)
        for column in SQLHumanReviewCase.__table__.columns:
            if column.name != "case_id":
                setattr(db_case, column.name, getattr(updated, column.name))

        await self._session.flush()
        return db_case.to_domain()

    async def list_cases(
        self,
        status: Optional[ReviewStatus] = None,
        assigned_to: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[HumanReviewCase]:
        stmt = select(SQLHumanReviewCase).order_by(
            SQLHumanReviewCase.created_at.desc()
        )

        if status is not None:
            stmt = stmt.where(SQLHumanReviewCase.status == status.value)
        if assigned_to is not None:
            stmt = stmt.where(
                SQLHumanReviewCase.assigned_to == assigned_to
            )

        stmt = stmt.offset(offset).limit(limit)
        result = await self._session.execute(stmt)
        return [row.to_domain() for row in result.scalars().all()]

    async def assign_case(
        self, case_id: str, reviewer: str
    ) -> HumanReviewCase:
        stmt = select(SQLHumanReviewCase).where(
            SQLHumanReviewCase.case_id == case_id
        )
        result = await self._session.execute(stmt)
        db_case = result.scalar_one_or_none()
        if db_case is None:
            raise ResourceNotFoundError("HumanReviewCase", case_id)

        db_case.assigned_to = reviewer
        db_case.assigned_at = datetime.utcnow()
        db_case.status = ReviewStatus.ASSIGNED.value
        await self._session.flush()
        return db_case.to_domain()

    async def get_pending_count(self) -> int:
        stmt = (
            select(func.count(SQLHumanReviewCase.case_id))
            .where(SQLHumanReviewCase.status == ReviewStatus.PENDING.value)
        )
        result = await self._session.execute(stmt)
        return result.scalar_one()

    async def get_overdue_cases(
        self, timeout_minutes: int
    ) -> List[HumanReviewCase]:
        cutoff = datetime.utcnow()
        stmt = (
            select(SQLHumanReviewCase)
            .where(
                SQLHumanReviewCase.timeout_at.isnot(None),
                SQLHumanReviewCase.timeout_at < cutoff,
                SQLHumanReviewCase.status.in_(
                    [
                        ReviewStatus.PENDING.value,
                        ReviewStatus.ASSIGNED.value,
                        ReviewStatus.IN_REVIEW.value,
                    ]
                ),
            )
            .order_by(SQLHumanReviewCase.timeout_at.asc())
        )
        result = await self._session.execute(stmt)
        return [row.to_domain() for row in result.scalars().all()]


class SQLFraudCaseRepository(FraudCaseRepository):
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def save_request(self, request: FraudRequest) -> FraudRequest:
        db_request = SQLFraudRequest.from_domain(request)
        self._session.add(db_request)
        await self._session.flush()
        return db_request.to_domain()

    async def save_response(self, response: FraudResponse) -> FraudResponse:
        db_response = SQLFraudResponse.from_domain(response)
        self._session.add(db_response)
        await self._session.flush()
        return db_response.to_domain()

    async def get_request(
        self, request_id: str
    ) -> Optional[FraudRequest]:
        stmt = select(SQLFraudRequest).where(
            SQLFraudRequest.request_id == request_id
        )
        result = await self._session.execute(stmt)
        db_request = result.scalar_one_or_none()
        return db_request.to_domain() if db_request else None

    async def get_response(
        self, request_id: str
    ) -> Optional[FraudResponse]:
        stmt = select(SQLFraudResponse).where(
            SQLFraudResponse.request_id == request_id
        )
        result = await self._session.execute(stmt)
        db_response = result.scalar_one_or_none()
        return db_response.to_domain() if db_response else None

    async def get_user_history(
        self, user_id: str, limit: int = 50
    ) -> List[FraudRequest]:
        stmt = (
            select(SQLFraudRequest)
            .where(SQLFraudRequest.user_id == user_id)
            .order_by(SQLFraudRequest.timestamp.desc())
            .limit(limit)
        )
        result = await self._session.execute(stmt)
        return [row.to_domain() for row in result.scalars().all()]


class SQLPolicyRepository(PolicyRepository):
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create_policy(self, policy: PolicyRule) -> PolicyRule:
        db_policy = SQLPolicyRule.from_domain(policy)
        self._session.add(db_policy)
        await self._session.flush()
        return db_policy.to_domain()

    async def get_policy(self, policy_id: str) -> Optional[PolicyRule]:
        stmt = select(SQLPolicyRule).where(
            SQLPolicyRule.policy_id == policy_id
        )
        result = await self._session.execute(stmt)
        db_policy = result.scalar_one_or_none()
        return db_policy.to_domain() if db_policy else None

    async def update_policy(self, policy: PolicyRule) -> PolicyRule:
        stmt = select(SQLPolicyRule).where(
            SQLPolicyRule.policy_id == policy.policy_id
        )
        result = await self._session.execute(stmt)
        db_policy = result.scalar_one_or_none()
        if db_policy is None:
            raise ResourceNotFoundError("PolicyRule", policy.policy_id)

        updated = SQLPolicyRule.from_domain(policy)
        for column in SQLPolicyRule.__table__.columns:
            if column.name not in ("policy_id", "created_at"):
                setattr(db_policy, column.name, getattr(updated, column.name))

        await self._session.flush()
        return db_policy.to_domain()

    async def deactivate_policy(self, policy_id: str) -> None:
        stmt = select(SQLPolicyRule).where(
            SQLPolicyRule.policy_id == policy_id
        )
        result = await self._session.execute(stmt)
        db_policy = result.scalar_one_or_none()
        if db_policy is None:
            raise ResourceNotFoundError("PolicyRule", policy_id)

        db_policy.status = PolicyStatus.INACTIVE.value
        await self._session.flush()

    async def list_policies(
        self,
        policy_type: Optional[PolicyType] = None,
        status: Optional[PolicyStatus] = None,
        active_only: bool = True,
        limit: int = 100,
        offset: int = 0,
    ) -> List[PolicyRule]:
        stmt = select(SQLPolicyRule).order_by(
            SQLPolicyRule.priority.desc(),
            SQLPolicyRule.created_at.desc(),
        )

        if policy_type is not None:
            stmt = stmt.where(
                SQLPolicyRule.policy_type == policy_type.value
            )
        if status is not None:
            stmt = stmt.where(SQLPolicyRule.status == status.value)
        elif active_only:
            stmt = stmt.where(SQLPolicyRule.status == PolicyStatus.ACTIVE.value)

        stmt = stmt.offset(offset).limit(limit)
        result = await self._session.execute(stmt)
        return [row.to_domain() for row in result.scalars().all()]

    async def get_active_policies(
        self, policy_type: Optional[PolicyType] = None
    ) -> List[PolicyRule]:
        return await self.list_policies(
            policy_type=policy_type, active_only=True
        )

    async def get_effective_policies(
        self, jurisdiction: Optional[str] = None
    ) -> List[PolicyRule]:
        now = datetime.utcnow()
        stmt = (
            select(SQLPolicyRule)
            .where(
                SQLPolicyRule.status == PolicyStatus.ACTIVE.value,
                SQLPolicyRule.effective_date.is_(None)
                | (SQLPolicyRule.effective_date <= now),
                SQLPolicyRule.expiry_date.is_(None)
                | (SQLPolicyRule.expiry_date >= now),
            )
            .order_by(
                SQLPolicyRule.priority.desc(),
                SQLPolicyRule.created_at.desc(),
            )
        )

        if jurisdiction is not None:
            stmt = stmt.where(
                SQLPolicyRule.jurisdiction == jurisdiction
            )

        result = await self._session.execute(stmt)
        return [row.to_domain() for row in result.scalars().all()]


class MemoryMetricsRepository(MetricsRepository):
    def __init__(self) -> None:
        self._counters: Dict[str, float] = {}
        self._gauges: Dict[str, float] = {}
        self._histograms: Dict[str, List[float]] = {}

    def _key(self, metric_name: str, tags: Dict[str, str]) -> str:
        tag_str = ",".join(f"{k}={v}" for k, v in sorted(tags.items()))
        return f"{metric_name}:{tag_str}" if tag_str else metric_name

    async def increment_counter(
        self, metric_name: str, tags: Dict[str, str]
    ) -> None:
        key = self._key(metric_name, tags)
        self._counters[key] = self._counters.get(key, 0.0) + 1.0

    async def record_gauge(
        self, metric_name: str, value: float, tags: Dict[str, str]
    ) -> None:
        key = self._key(metric_name, tags)
        self._gauges[key] = value

    async def record_histogram(
        self, metric_name: str, value: float, tags: Dict[str, str]
    ) -> None:
        key = self._key(metric_name, tags)
        if key not in self._histograms:
            self._histograms[key] = []
        self._histograms[key].append(value)

    async def get_metric(
        self, metric_name: str, tags: Dict[str, str]
    ) -> Optional[float]:
        key = self._key(metric_name, tags)
        return self._counters.get(key) or self._gauges.get(key)
