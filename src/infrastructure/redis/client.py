from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Set

from src.config import settings

logger = logging.getLogger(__name__)

try:
    from redis.asyncio import Redis as AsyncRedis
    from redis.asyncio.connection import ConnectionPool
    from redis.exceptions import RedisError, ConnectionError as RedisConnectionError

    REDIS_AVAILABLE = True
except ImportError:
    REDIS_AVAILABLE = False

    class AsyncRedis:  # type: ignore[no-redef]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            raise ImportError("redis is not installed")

    class RedisError(Exception):
        ...

    class RedisConnectionError(Exception):
        ...


class RedisClient:
    def __init__(self) -> None:
        self._client: Optional[AsyncRedis] = None
        self._available: bool = REDIS_AVAILABLE
        self._namespace: str = "gaurdrail:"

    async def startup(self) -> None:
        if not self._available:
            logger.warning("Redis client not available. Cache operations disabled.")
            return

        try:
            pool = ConnectionPool.from_url(
                str(settings.redis_url),
                max_connections=50,
                decode_responses=True,
                socket_connect_timeout=5,
                socket_timeout=5,
            )
            self._client = AsyncRedis(connection_pool=pool)
            await self._client.ping()
            logger.info("Connected to Redis at %s", settings.redis_url)
        except Exception as e:
            logger.warning(
                "Failed to connect to Redis at %s: %s. Running in degraded mode.",
                settings.redis_url,
                e,
            )
            self._available = False
            self._client = None

    async def shutdown(self) -> None:
        if self._client is not None:
            try:
                await self._client.close()
            finally:
                self._client = None
                self._available = False

    async def health_check(self) -> bool:
        if not self._available or self._client is None:
            return False
        try:
            result = await self._client.ping()
            return bool(result)
        except Exception:
            return False

    def _key(self, key: str) -> str:
        return f"{self._namespace}{key}"

    async def get(self, key: str, default: Any = None) -> Any:
        if not self._available or self._client is None:
            return default
        try:
            value = await self._client.get(self._key(key))
            return value if value is not None else default
        except RedisError as e:
            logger.warning("Redis get error for key %s: %s", key, e)
            return default

    async def set(
        self,
        key: str,
        value: Any,
        ttl: Optional[int] = None,
    ) -> bool:
        if not self._available or self._client is None:
            return False
        try:
            ttl = ttl if ttl is not None else settings.redis_ttl_default
            await self._client.setex(self._key(key), ttl, value)
            return True
        except RedisError as e:
            logger.warning("Redis set error for key %s: %s", key, e)
            return False

    async def delete(self, key: str) -> bool:
        if not self._available or self._client is None:
            return False
        try:
            result = await self._client.delete(self._key(key))
            return bool(result)
        except RedisError as e:
            logger.warning("Redis delete error for key %s: %s", key, e)
            return False

    async def exists(self, key: str) -> bool:
        if not self._available or self._client is None:
            return False
        try:
            result = await self._client.exists(self._key(key))
            return bool(result)
        except RedisError:
            return False

    async def expire(self, key: str, ttl: int) -> bool:
        if not self._available or self._client is None:
            return False
        try:
            return bool(await self._client.expire(self._key(key), ttl))
        except RedisError as e:
            logger.warning("Redis expire error for key %s: %s", key, e)
            return False

    async def rate_limit(
        self,
        key: str,
        max_requests: int,
        window_seconds: int,
    ) -> bool:
        if not self._available or self._client is None:
            return True
        try:
            redis_key = self._key(f"ratelimit:{key}")
            current = await self._client.incr(redis_key)
            if current == 1:
                await self._client.expire(redis_key, window_seconds)
            return current <= max_requests
        except RedisError as e:
            logger.warning("Redis rate limit error: %s", e)
            return True

    async def set_session(
        self,
        session_id: str,
        data: Dict[str, Any],
        ttl: int = 3600,
    ) -> bool:
        return await self.set(f"session:{session_id}", str(data), ttl=ttl)

    async def get_session(self, session_id: str) -> Optional[str]:
        return await self.get(f"session:{session_id}")

    async def delete_session(self, session_id: str) -> bool:
        return await self.delete(f"session:{session_id}")

    async def get_keys_by_pattern(self, pattern: str) -> List[str]:
        if not self._available or self._client is None:
            return []
        try:
            cursor = 0
            keys: List[str] = []
            while True:
                cursor, batch = await self._client.scan(
                    cursor=cursor,
                    match=self._key(pattern),
                    count=100,
                )
                keys.extend(batch)
                if cursor == 0:
                    break
            return keys
        except RedisError as e:
            logger.warning("Redis scan error: %s", e)
            return []

    @property
    def is_available(self) -> bool:
        return self._available and self._client is not None

    async def flush_all(self) -> bool:
        if not self._available or self._client is None:
            return False
        try:
            keys = await self.get_keys_by_pattern("*")
            if keys:
                await self._client.delete(*keys)
            return True
        except RedisError as e:
            logger.warning("Redis flush error: %s", e)
            return False


redis_client = RedisClient()
