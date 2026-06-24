from __future__ import annotations

import asyncio
import hashlib
import logging
import time
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from src.config import settings
from src.domain.enums import PolicyType, PolicyStatus
from src.domain.exceptions import (
    PolicyViolationError,
    ResourceNotFoundError,
    ValidationError,
)
from src.domain.models import PolicyRule
from src.ports.repositories import PolicyRepository
from src.ports.services import PolicyService

logger = logging.getLogger(__name__)


class PolicyEngine(PolicyService):
    def __init__(
        self,
        repository: Optional[PolicyRepository] = None,
        auto_reload_seconds: Optional[int] = None,
    ):
        self._repository = repository
        self._cache: Dict[str, PolicyRule] = {}
        self._cache_by_type: Dict[PolicyType, List[str]] = {
            pt: [] for pt in PolicyType
        }
        self._cache_lock = asyncio.Lock()
        self._reload_task: Optional[asyncio.Task] = None
        self._auto_reload_seconds = auto_reload_seconds or settings.policy_auto_reload_seconds
        self._loaded_at: Optional[datetime] = None

    async def start(self):
        await self._load_all_policies()
        if self._auto_reload_seconds > 0:
            self._reload_task = asyncio.create_task(self._auto_reload_loop())

    async def stop(self):
        if self._reload_task is not None:
            self._reload_task.cancel()
            try:
                await self._reload_task
            except asyncio.CancelledError:
                pass

    async def _auto_reload_loop(self):
        while True:
            try:
                await asyncio.sleep(self._auto_reload_seconds)
                await self._load_all_policies()
                logger.info("Policies auto-reloaded (%d policies)", len(self._cache))
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error("Policy auto-reload failed: %s", e)

    async def _load_all_policies(self):
        async with self._cache_lock:
            if self._repository is not None:
                try:
                    policies = await self._repository.list_policies(
                        active_only=False, limit=10000
                    )
                except Exception as e:
                    logger.error("Failed to load policies from repository: %s", e)
                    return
            else:
                policies = list(self._cache.values())

            new_cache: Dict[str, PolicyRule] = {}
            new_cache_by_type: Dict[PolicyType, List[str]] = {
                pt: [] for pt in PolicyType
            }

            for policy in policies:
                new_cache[policy.policy_id] = policy
                new_cache_by_type[policy.policy_type].append(policy.policy_id)

            self._cache = new_cache
            self._cache_by_type = new_cache_by_type
            self._loaded_at = datetime.now(timezone.utc)

    async def get_relevant_policies(
        self, context: Dict[str, Any]
    ) -> List[PolicyRule]:
        policy_type_filter = context.get("policy_type")
        jurisdiction = context.get("jurisdiction")

        candidates = await self._get_candidates(policy_type_filter)

        matched = []
        for policy in candidates:
            if not policy.is_active:
                continue
            if jurisdiction and policy.jurisdiction and policy.jurisdiction != jurisdiction:
                continue
            if policy.policy_type == PolicyType.HUMAN_REVIEW:
                matched.append(policy)
                continue
            try:
                if await self.evaluate_policy(policy, context):
                    matched.append(policy)
            except Exception as e:
                logger.warning(
                    "Policy evaluation failed for %s: %s", policy.policy_id, e
                )

        matched.sort(key=lambda p: (-p.priority, p.version), reverse=False)
        matched.sort(key=lambda p: -p.priority)

        return matched

    async def _get_candidates(
        self, policy_type: Optional[PolicyType]
    ) -> List[PolicyRule]:
        async with self._cache_lock:
            if policy_type is not None:
                ids = self._cache_by_type.get(policy_type, [])
            else:
                ids = list(self._cache.keys())

            candidates = []
            for pid in ids:
                policy = self._cache.get(pid)
                if policy is not None:
                    candidates.append(policy)
            return candidates

    async def evaluate_policy(
        self, policy: PolicyRule, context: Dict[str, Any]
    ) -> bool:
        conditions = policy.conditions
        if not conditions:
            return True

        rule = conditions.get("rule", "")
        if not rule:
            return True

        expression = rule.strip()
        if not expression:
            return True

        try:
            result = self._evaluate_expression(expression, context)
            if isinstance(result, bool):
                return result
            return False
        except Exception as e:
            logger.warning("Expression evaluation error for policy %s: %s", policy.policy_id, e)
            return False

    def _evaluate_expression(self, expression: str, context: Dict[str, Any]) -> bool:
        try:
            safe_context = {}
            for k, v in context.items():
                if isinstance(v, (str, int, float, bool, list, dict, tuple, set, type(None))):
                    safe_context[k] = v

            code = compile(expression, "<policy>", "eval")
            allowed_names = {
                "True": True,
                "False": False,
                "None": None,
                "abs": abs,
                "all": all,
                "any": any,
                "bool": bool,
                "dict": dict,
                "float": float,
                "int": int,
                "len": len,
                "list": list,
                "max": max,
                "min": min,
                "round": round,
                "set": set,
                "sorted": sorted,
                "str": str,
                "sum": sum,
                "tuple": tuple,
                "zip": zip,
                "range": range,
                "isinstance": isinstance,
            }
            allowed_names.update(safe_context)
            result = eval(code, {"__builtins__": {}}, allowed_names)
            return bool(result)
        except Exception:
            return False

    async def get_policy_by_id(
        self, policy_id: str
    ) -> Optional[PolicyRule]:
        async with self._cache_lock:
            policy = self._cache.get(policy_id)
            if policy is not None:
                return policy

        if self._repository is not None:
            try:
                return await self._repository.get_policy(policy_id)
            except Exception:
                return None
        return None

    async def create_policy(self, policy: PolicyRule) -> PolicyRule:
        self._validate_policy(policy)

        if self._repository is not None:
            try:
                policy = await self._repository.create_policy(policy)
            except Exception as e:
                raise ValidationError(f"Failed to create policy: {e}") from e

        async with self._cache_lock:
            self._cache[policy.policy_id] = policy
            self._cache_by_type[policy.policy_type].append(policy.policy_id)

        return policy

    async def update_policy(self, policy: PolicyRule) -> PolicyRule:
        self._validate_policy(policy)

        existing = await self.get_policy_by_id(policy.policy_id)
        if existing is None:
            raise ResourceNotFoundError("Policy", policy.policy_id)

        if self._repository is not None:
            try:
                policy = await self._repository.update_policy(policy)
            except Exception as e:
                raise ValidationError(f"Failed to update policy: {e}") from e

        async with self._cache_lock:
            old_type = existing.policy_type
            if old_type != policy.policy_type:
                old_list = self._cache_by_type.get(old_type, [])
                if policy.policy_id in old_list:
                    old_list.remove(policy.policy_id)
                self._cache_by_type[policy.policy_type].append(policy.policy_id)
            self._cache[policy.policy_id] = policy

        return policy

    async def deactivate_policy(self, policy_id: str) -> None:
        policy = await self.get_policy_by_id(policy_id)
        if policy is None:
            raise ResourceNotFoundError("Policy", policy_id)

        policy.status = PolicyStatus.INACTIVE

        if self._repository is not None:
            try:
                await self._repository.deactivate_policy(policy_id)
            except Exception as e:
                raise ValidationError(f"Failed to deactivate policy: {e}") from e

        async with self._cache_lock:
            self._cache[policy_id] = policy

    async def delete_policy(self, policy_id: str) -> None:
        async with self._cache_lock:
            policy = self._cache.get(policy_id)
            if policy is not None:
                del self._cache[policy_id]
                type_list = self._cache_by_type.get(policy.policy_type, [])
                if policy_id in type_list:
                    type_list.remove(policy_id)

    async def list_policies(
        self,
        policy_type: Optional[PolicyType] = None,
        status: Optional[PolicyStatus] = None,
        active_only: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> List[PolicyRule]:
        async with self._cache_lock:
            if policy_type is not None:
                ids = self._cache_by_type.get(policy_type, [])
            else:
                ids = list(self._cache.keys())

            results = []
            for pid in ids:
                policy = self._cache.get(pid)
                if policy is None:
                    continue
                if status is not None and policy.status != status:
                    continue
                if active_only and not policy.is_active:
                    continue
                results.append(policy)

        results.sort(key=lambda p: (-p.priority, p.version))
        return results[offset : offset + limit]

    async def get_policies_by_jurisdiction(
        self, jurisdiction: str, active_only: bool = True
    ) -> List[PolicyRule]:
        async with self._cache_lock:
            results = []
            for policy in self._cache.values():
                if policy.jurisdiction != jurisdiction:
                    continue
                if active_only and not policy.is_active:
                    continue
                results.append(policy)
        results.sort(key=lambda p: (-p.priority, p.version))
        return results

    async def get_policies_by_type(
        self, policy_type: PolicyType, active_only: bool = True
    ) -> List[PolicyRule]:
        async with self._cache_lock:
            ids = self._cache_by_type.get(policy_type, [])
            results = []
            for pid in ids:
                policy = self._cache.get(pid)
                if policy is None:
                    continue
                if active_only and not policy.is_active:
                    continue
                results.append(policy)
        results.sort(key=lambda p: (-p.priority, p.version))
        return results

    async def reload_policies(self) -> int:
        await self._load_all_policies()
        return len(self._cache)

    async def check_policy_conflicts(
        self, policies: List[PolicyRule]
    ) -> List[Dict[str, Any]]:
        conflicts = []
        for i, a in enumerate(policies):
            for b in policies[i + 1 :]:
                if a.jurisdiction and b.jurisdiction and a.jurisdiction != b.jurisdiction:
                    continue
                if a.policy_type != b.policy_type:
                    continue
                if a.conditions and b.conditions:
                    if self._conditions_conflict(a.conditions, b.conditions):
                        conflicts.append(
                            {
                                "policy_a": a.policy_id,
                                "policy_b": b.policy_id,
                                "type": "condition_overlap",
                                "severity": "medium",
                            }
                        )
        return conflicts

    def _conditions_conflict(
        self, conditions_a: Dict[str, Any], conditions_b: Dict[str, Any]
    ) -> bool:
        rule_a = str(conditions_a.get("rule", ""))
        rule_b = str(conditions_b.get("rule", ""))
        if not rule_a or not rule_b:
            return False

        vars_a = set(re.findall(r"\b([a-zA-Z_]\w*)\b", rule_a)) - {
            "True",
            "False",
            "None",
            "and",
            "or",
            "not",
            "in",
            "is",
        }
        vars_b = set(re.findall(r"\b([a-zA-Z_]\w*)\b", rule_b)) - {
            "True",
            "False",
            "None",
            "and",
            "or",
            "not",
            "in",
            "is",
        }

        common_vars = vars_a & vars_b
        return len(common_vars) > 0

    def _validate_policy(self, policy: PolicyRule):
        if not policy.policy_id:
            raise ValidationError("Policy ID is required")
        if not policy.name:
            raise ValidationError("Policy name is required")
        if policy.priority < 0:
            raise ValidationError("Priority must be non-negative")
        if policy.conditions:
            rule = policy.conditions.get("rule", "")
            if rule and not self._validate_expression_syntax(rule):
                raise ValidationError(f"Invalid condition expression: {rule}")

    def _validate_expression_syntax(self, expression: str) -> bool:
        try:
            compile(expression, "<validate>", "eval")
            return True
        except SyntaxError:
            return False

    async def get_cache_stats(self) -> Dict[str, Any]:
        async with self._cache_lock:
            return {
                "total_policies": len(self._cache),
                "policies_by_type": {
                    pt.name: len(ids) for pt, ids in self._cache_by_type.items()
                },
                "loaded_at": self._loaded_at.isoformat() if self._loaded_at else None,
                "auto_reload_seconds": self._auto_reload_seconds,
            }

    async def get_relevant_policies_sync(
        self, context: Dict[str, Any]
    ) -> List[PolicyRule]:
        return await self.get_relevant_policies(context)
