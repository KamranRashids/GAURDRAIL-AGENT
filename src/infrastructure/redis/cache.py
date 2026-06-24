from __future__ import annotations

import asyncio
import time
from collections import OrderedDict
from typing import Any, Callable, Dict, Optional, Tuple


class TTLEntry:
    def __init__(self, value: Any, ttl: Optional[float] = None) -> None:
        self.value = value
        self.expires_at: Optional[float] = (
            time.monotonic() + ttl if ttl is not None else None
        )

    @property
    def is_expired(self) -> bool:
        if self.expires_at is None:
            return False
        return time.monotonic() > self.expires_at


class MemoryCache:
    def __init__(self, max_size: int = 1000, default_ttl: int = 300) -> None:
        self._max_size: int = max_size
        self._default_ttl: int = default_ttl
        self._cache: OrderedDict[str, TTLEntry] = OrderedDict()
        self._lock: asyncio.Lock = asyncio.Lock()
        self._hits: int = 0
        self._misses: int = 0

    async def get(
        self, key: str, default: Any = None
    ) -> Any:
        async with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                self._misses += 1
                return default

            if entry.is_expired:
                del self._cache[key]
                self._misses += 1
                return default

            self._cache.move_to_end(key)
            self._hits += 1
            return entry.value

    async def set(
        self,
        key: str,
        value: Any,
        ttl: Optional[int] = None,
    ) -> None:
        async with self._lock:
            if len(self._cache) >= self._max_size and key not in self._cache:
                self._evict_lru()

            ttl = ttl if ttl is not None else self._default_ttl
            self._cache[key] = TTLEntry(value, ttl=float(ttl))
            self._cache.move_to_end(key)

    async def delete(self, key: str) -> bool:
        async with self._lock:
            if key in self._cache:
                del self._cache[key]
                return True
            return False

    async def exists(self, key: str) -> bool:
        async with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                return False
            if entry.is_expired:
                del self._cache[key]
                return False
            return True

    async def clear(self) -> None:
        async with self._lock:
            self._cache.clear()
            self._hits = 0
            self._misses = 0

    async def get_or_set(
        self,
        key: str,
        factory: Callable[[], Any],
        ttl: Optional[int] = None,
    ) -> Any:
        value = await self.get(key)
        if value is not None:
            return value

        value = await self._call_factory(factory)
        await self.set(key, value, ttl=ttl)
        return value

    async def get_or_set_coroutine(
        self,
        key: str,
        factory: Callable[[], Any],
        ttl: Optional[int] = None,
    ) -> Any:
        value = await self.get(key)
        if value is not None:
            return value

        value = await factory()
        await self.set(key, value, ttl=ttl)
        return value

    async def get_stats(self) -> Dict[str, Any]:
        async with self._lock:
            total = self._hits + self._misses
            return {
                "size": len(self._cache),
                "max_size": self._max_size,
                "hits": self._hits,
                "misses": self._misses,
                "hit_rate": round(self._hits / total, 4) if total > 0 else 0.0,
            }

    async def cleanup_expired(self) -> int:
        removed = 0
        async with self._lock:
            expired_keys = [
                k for k, v in self._cache.items() if v.is_expired
            ]
            for k in expired_keys:
                del self._cache[k]
                removed += 1
        return removed

    async def get_many(self, keys: list) -> Dict[str, Any]:
        results: Dict[str, Any] = {}
        for key in keys:
            value = await self.get(key)
            if value is not None:
                results[key] = value
        return results

    async def set_many(
        self, mapping: Dict[str, Any], ttl: Optional[int] = None
    ) -> None:
        for key, value in mapping.items():
            await self.set(key, value, ttl=ttl)

    async def _call_factory(self, factory: Callable[[], Any]) -> Any:
        result = factory()
        if asyncio.iscoroutine(result):
            return await result
        return result

    def _evict_lru(self) -> None:
        while len(self._cache) >= self._max_size:
            self._cache.popitem(last=False)

    @property
    def size(self) -> int:
        return len(self._cache)
