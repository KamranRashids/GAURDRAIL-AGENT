from __future__ import annotations

import logging
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from src.config import settings
from src.domain.enums import PolicyType
from src.domain.models import PolicyDocument
from src.infrastructure.qdrant.client import qdrant_client

logger = logging.getLogger(__name__)


class PolicyVectorStore:
    def __init__(self) -> None:
        self._collection_name: str = settings.qdrant_collection_policies

    async def initialize(self) -> None:
        await qdrant_client.create_collection(
            collection_name=self._collection_name,
            vector_size=settings.qdrant_vector_size,
            distance="Cosine",
        )

    async def store_policy(
        self,
        policy: PolicyDocument,
        embedding: List[float],
    ) -> str:
        doc_id = policy.doc_id
        point = {
            "id": str(uuid.uuid5(uuid.NAMESPACE_DNS, doc_id)),
            "vector": embedding,
            "payload": {
                "doc_id": doc_id,
                "policy_type": policy.policy_type.value,
                "title": policy.title,
                "content": policy.content,
                "version": policy.version,
                "jurisdiction": policy.jurisdiction or "",
                "regulation": policy.regulation or "",
                "tags": policy.tags,
                "created_at": policy.created_at.isoformat(),
                "updated_at": policy.updated_at.isoformat(),
                "metadata": policy.metadata,
            },
        }

        success = await qdrant_client.upsert_vectors(
            collection_name=self._collection_name,
            points=[point],
        )
        if not success:
            logger.error("Failed to store policy embedding for %s", doc_id)
        return doc_id

    async def search_policies(
        self,
        query_embedding: List[float],
        top_k: int = 5,
        score_threshold: Optional[float] = None,
        policy_type: Optional[PolicyType] = None,
    ) -> List[Dict[str, Any]]:
        filter_conditions: Optional[Dict[str, Any]] = None
        if policy_type is not None:
            filter_conditions = {"policy_type": policy_type.value}

        results = await qdrant_client.search_vectors(
            collection_name=self._collection_name,
            vector=query_embedding,
            top_k=top_k,
            score_threshold=score_threshold,
            filter_conditions=filter_conditions,
        )
        return results

    async def get_policy_by_id(self, doc_id: str) -> Optional[Dict[str, Any]]:
        scroll_id = str(uuid.uuid5(uuid.NAMESPACE_DNS, doc_id))

        if not qdrant_client.is_available:
            logger.warning("Qdrant unavailable. Cannot retrieve policy by ID.")
            return None

        try:
            from qdrant_client.http import models as qdrant_models

            results = await qdrant_client._client.scroll(
                collection_name=self._collection_name,
                scroll_filter=qdrant_models.Filter(
                    must=[
                        qdrant_models.FieldCondition(
                            key="doc_id",
                            match=qdrant_models.MatchValue(value=doc_id),
                        )
                    ]
                ),
                limit=1,
            )

            if results and results[0]:
                point = results[0][0]
                return {
                    "id": str(point.id),
                    "score": 1.0,
                    "payload": point.payload or {},
                }
            return None
        except Exception as e:
            logger.error("Failed to scroll for policy %s: %s", doc_id, e)
            return None

    async def delete_policy(self, doc_id: str) -> bool:
        point_id = str(uuid.uuid5(uuid.NAMESPACE_DNS, doc_id))
        return await qdrant_client.delete_vectors(
            collection_name=self._collection_name,
            point_ids=[point_id],
        )

    async def update_policy(
        self,
        policy: PolicyDocument,
        embedding: List[float],
    ) -> str:
        await self.delete_policy(policy.doc_id)
        return await self.store_policy(policy, embedding)

    async def count_policies(self) -> int:
        if not qdrant_client.is_available:
            return 0
        try:
            collection_info = await qdrant_client._client.get_collection(
                collection_name=self._collection_name
            )
            if collection_info and collection_info.points_count:
                return collection_info.points_count
            return 0
        except Exception as e:
            logger.error("Failed to get collection info: %s", e)
            return 0


policy_vector_store = PolicyVectorStore()
