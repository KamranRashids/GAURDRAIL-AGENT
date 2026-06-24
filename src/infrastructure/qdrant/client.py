from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from tenacity import (
    after_log,
    before_log,
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

from src.config import settings

logger = logging.getLogger(__name__)

try:
    from qdrant_client import AsyncQdrantClient
    from qdrant_client.http import models as qdrant_models
    from qdrant_client.http.exceptions import ResponseHandlingException

    QDRANT_AVAILABLE = True
except ImportError:
    QDRANT_AVAILABLE = False

    class AsyncQdrantClient:  # type: ignore[no-redef]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            raise ImportError("qdrant_client is not installed")

    class qdrant_models:  # type: ignore[no-redef]
        class Distance:
            COSINE = "COSINE"

        class VectorParams:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                ...

        class CreateCollection:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                ...

        class CollectionInfo:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                ...


def _is_qdrant_error(exc: BaseException) -> bool:
    if not QDRANT_AVAILABLE:
        return False
    return isinstance(exc, ResponseHandlingException)


class QdrantClientWrapper:
    def __init__(self) -> None:
        self._client: Optional[AsyncQdrantClient] = None
        self._available: bool = QDRANT_AVAILABLE

    async def startup(self) -> None:
        if not self._available:
            logger.warning("Qdrant client not available. Vector operations disabled.")
            return

        try:
            self._client = AsyncQdrantClient(
                url=settings.qdrant_url,
                timeout=30,
            )
            await self._client.get_collections()
            logger.info("Connected to Qdrant at %s", settings.qdrant_url)
        except Exception as e:
            logger.warning(
                "Failed to connect to Qdrant at %s: %s. Running in degraded mode.",
                settings.qdrant_url,
                e,
            )
            self._available = False
            self._client = None

    async def shutdown(self) -> None:
        if self._client is not None:
            try:
                await self._client.close()
            except Exception as e:
                logger.warning("Error closing Qdrant client: %s", e)
            finally:
                self._client = None
                self._available = False

    async def health_check(self) -> bool:
        if not self._available or self._client is None:
            return False
        try:
            await self._client.get_collections()
            return True
        except Exception:
            return False

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=1, max=10),
        retry=retry_if_exception_type(
            _get_qdrant_exception_type()
        ),
        before=before_log(logger, logging.DEBUG),
        after=after_log(logger, logging.DEBUG),
        reraise=True,
    )
    async def create_collection(
        self,
        collection_name: str,
        vector_size: int = 384,
        distance: str = "Cosine",
    ) -> bool:
        if not self._available or self._client is None:
            logger.warning(
                "Qdrant unavailable. Cannot create collection %s.", collection_name
            )
            return False

        try:
            exists = await self._client.collection_exists(collection_name)
            if exists:
                logger.info("Collection %s already exists.", collection_name)
                return True

            await self._client.create_collection(
                collection_name=collection_name,
                vectors_config=qdrant_models.VectorParams(
                    size=vector_size,
                    distance=getattr(qdrant_models.Distance, distance.upper()),
                ),
            )
            logger.info("Created Qdrant collection: %s", collection_name)
            return True
        except Exception as e:
            logger.error("Failed to create collection %s: %s", collection_name, e)
            raise

    async def upsert_vectors(
        self,
        collection_name: str,
        points: List[Dict[str, Any]],
    ) -> bool:
        if not self._available or self._client is None:
            logger.warning("Qdrant unavailable. Cannot upsert vectors.")
            return False

        try:
            await self._client.upsert(
                collection_name=collection_name,
                points=[
                    qdrant_models.PointStruct(
                        id=p["id"],
                        vector=p.get("vector", []),
                        payload=p.get("payload", {}),
                    )
                    for p in points
                ],
            )
            return True
        except Exception as e:
            logger.error("Failed to upsert vectors: %s", e)
            return False

    async def search_vectors(
        self,
        collection_name: str,
        vector: List[float],
        top_k: int = 10,
        score_threshold: Optional[float] = None,
        filter_conditions: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        if not self._available or self._client is None:
            logger.warning("Qdrant unavailable. Cannot search vectors.")
            return []

        try:
            qdrant_filter = None
            if filter_conditions:
                conditions = [
                    qdrant_models.FieldCondition(
                        key=k,
                        match=qdrant_models.MatchValue(value=v),
                    )
                    for k, v in filter_conditions.items()
                ]
                qdrant_filter = qdrant_models.Filter(must=conditions)

            results = await self._client.search(
                collection_name=collection_name,
                query_vector=vector,
                limit=top_k,
                score_threshold=score_threshold,
                query_filter=qdrant_filter,
            )

            return [
                {
                    "id": str(r.id),
                    "score": r.score,
                    "payload": r.payload or {},
                    "version": r.version,
                }
                for r in results
            ]
        except Exception as e:
            logger.error("Failed to search vectors: %s", e)
            return []

    async def delete_vectors(
        self,
        collection_name: str,
        point_ids: List[str],
    ) -> bool:
        if not self._available or self._client is None:
            logger.warning("Qdrant unavailable. Cannot delete vectors.")
            return False

        try:
            await self._client.delete(
                collection_name=collection_name,
                points_selector=qdrant_models.PointIdsList(
                    points=[int(pid) if pid.isdigit() else pid for pid in point_ids]
                ),
            )
            return True
        except Exception as e:
            logger.error("Failed to delete vectors: %s", e)
            return False

    @property
    def is_available(self) -> bool:
        return self._available and self._client is not None


def _get_qdrant_exception_type() -> type:
    if QDRANT_AVAILABLE:
        return ResponseHandlingException  # type: ignore[return-value]
    return Exception


qdrant_client = QdrantClientWrapper()
