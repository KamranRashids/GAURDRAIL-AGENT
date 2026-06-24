from __future__ import annotations

import logging
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, Field

from src.domain.enums import PolicyType
from src.domain.exceptions import ResourceNotFoundError
from src.domain.models import PolicyDocument, PolicyRule
from src.services.policy.policy_embeddings import EmbeddingService
from src.config import settings

logger = logging.getLogger(__name__)


class Citation(BaseModel):
    doc_id: str
    title: str
    content_snippet: str
    score: float
    policy_type: PolicyType
    version: str
    jurisdiction: Optional[str] = None
    regulation: Optional[str] = None
    relevance_explanation: str = ""


class RAGResult(BaseModel):
    query: str
    results: List[Citation]
    total_found: int
    search_type: str = "hybrid"
    processing_time_ms: float = 0.0


class PolicyRAGService:
    def __init__(
        self,
        embedding_service: EmbeddingService,
        qdrant_client: Optional[Any] = None,
        collection_name: Optional[str] = None,
    ):
        self._embedding_service = embedding_service
        self._qdrant_client = qdrant_client
        self._collection_name = collection_name or settings.qdrant_collection_policies
        self._local_index: Dict[str, PolicyDocument] = {}
        self._local_embeddings: Dict[str, List[float]] = {}

    async def _ensure_collection(self):
        if self._qdrant_client is None:
            return
        from qdrant_client.http import models

        collections = await self._qdrant_client.get_collections()
        names = [c.name for c in collections.collections]
        if self._collection_name not in names:
            from qdrant_client.http.models import VectorParams, Distance

            await self._qdrant_client.create_collection(
                collection_name=self._collection_name,
                vectors_config=VectorParams(
                    size=self._embedding_service.dimension,
                    distance=Distance.COSINE,
                ),
            )

    async def index_document(
        self, document: PolicyDocument
    ) -> PolicyDocument:
        embedding = await self._embedding_service.create_embedding(document.content)
        document.embedding = embedding
        self._local_index[document.doc_id] = document
        self._local_embeddings[document.doc_id] = embedding

        if self._qdrant_client is not None:
            await self._ensure_collection()
            from qdrant_client.http.models import PointStruct

            payload = document.model_dump()
            payload.pop("embedding", None)
            await self._qdrant_client.upsert(
                collection_name=self._collection_name,
                points=[
                    PointStruct(
                        id=hash(document.doc_id) % (2**63),
                        vector=embedding,
                        payload=payload,
                    )
                ],
            )

        return document

    async def index_documents(
        self, documents: List[PolicyDocument]
    ) -> List[PolicyDocument]:
        texts = [doc.content for doc in documents]
        embeddings = await self._embedding_service.create_embeddings(texts)

        for doc, emb in zip(documents, embeddings):
            doc.embedding = emb
            self._local_index[doc.doc_id] = doc
            self._local_embeddings[doc.doc_id] = emb

        if self._qdrant_client is not None:
            await self._ensure_collection()
            from qdrant_client.http.models import PointStruct

            points = []
            for doc, emb in zip(documents, embeddings):
                payload = doc.model_dump()
                payload.pop("embedding", None)
                points.append(
                    PointStruct(
                        id=hash(doc.doc_id) % (2**63),
                        vector=emb,
                        payload=payload,
                    )
                )

            for i in range(0, len(points), 100):
                batch = points[i : i + 100]
                await self._qdrant_client.upsert(
                    collection_name=self._collection_name,
                    points=batch,
                )

        return documents

    async def search(
        self,
        query: str,
        top_k: int = 5,
        min_score: float = 0.7,
        policy_type: Optional[PolicyType] = None,
        jurisdiction: Optional[str] = None,
        hybrid: bool = True,
    ) -> RAGResult:
        import time

        start = time.monotonic()
        query_embedding = await self._embedding_service.create_embedding(query)

        results: List[Tuple[PolicyDocument, float]] = []

        if self._qdrant_client is not None and hybrid:
            try:
                results = await self._vector_search(
                    query_embedding, top_k * 2, policy_type, jurisdiction
                )
            except Exception as e:
                logger.warning("Qdrant search failed, falling back to local: %s", e)
                results = await self._local_search(
                    query_embedding, top_k * 2, policy_type, jurisdiction
                )
        else:
            results = await self._local_search(
                query_embedding, top_k * 2, policy_type, jurisdiction
            )

        if hybrid:
            keyword_results = await self._keyword_search(
                query, top_k, policy_type, jurisdiction
            )
            seen_ids = {r[0].doc_id for r in results}
            for doc, score in keyword_results:
                if doc.doc_id not in seen_ids:
                    results.append((doc, score * 0.8))
                    seen_ids.add(doc.doc_id)

        results.sort(key=lambda x: x[1], reverse=True)
        results = [r for r in results if r[1] >= min_score][:top_k]

        citations = []
        for doc, score in results:
            snippet = doc.content[:300]
            if len(doc.content) > 300:
                snippet = snippet[: snippet.rfind(" ")] + "..."

            citations.append(
                Citation(
                    doc_id=doc.doc_id,
                    title=doc.title,
                    content_snippet=snippet,
                    score=round(score, 4),
                    policy_type=doc.policy_type,
                    version=doc.version,
                    jurisdiction=doc.jurisdiction,
                    regulation=doc.regulation,
                    relevance_explanation=f"Matched policy '{doc.title}' (v{doc.version}) with similarity {score:.2%}",
                )
            )

        elapsed = (time.monotonic() - start) * 1000

        return RAGResult(
            query=query,
            results=citations,
            total_found=len(citations),
            search_type="hybrid" if hybrid else "vector",
            processing_time_ms=round(elapsed, 2),
        )

    async def _vector_search(
        self,
        query_embedding: List[float],
        top_k: int,
        policy_type: Optional[PolicyType] = None,
        jurisdiction: Optional[str] = None,
    ) -> List[Tuple[PolicyDocument, float]]:
        from qdrant_client.http.models import Filter, FieldCondition, MatchValue

        must_conditions = []
        if policy_type is not None:
            must_conditions.append(
                FieldCondition(
                    key="policy_type",
                    match=MatchValue(value=policy_type.value),
                )
            )
        if jurisdiction is not None:
            must_conditions.append(
                FieldCondition(
                    key="jurisdiction",
                    match=MatchValue(value=jurisdiction),
                )
            )

        search_filter = Filter(must=must_conditions) if must_conditions else None

        hits = await self._qdrant_client.search(
            collection_name=self._collection_name,
            query_vector=query_embedding,
            limit=top_k,
            query_filter=search_filter,
        )

        results = []
        for hit in hits:
            doc = PolicyDocument(**hit.payload)
            results.append((doc, hit.score))

        return results

    async def _local_search(
        self,
        query_embedding: List[float],
        top_k: int,
        policy_type: Optional[PolicyType] = None,
        jurisdiction: Optional[str] = None,
    ) -> List[Tuple[PolicyDocument, float]]:
        if not self._local_embeddings:
            return []

        candidates: List[Tuple[str, List[float]]] = list(self._local_embeddings.items())
        similarities = await self._embedding_service.compute_similarities(
            query_embedding, [emb for _, emb in candidates]
        )

        results = []
        for rank, (orig_idx, score) in enumerate(similarities):
            if rank >= top_k:
                break
            doc_id = candidates[orig_idx][0]
            doc = self._local_index.get(doc_id)
            if doc is None:
                continue
            if policy_type is not None and doc.policy_type != policy_type:
                continue
            if jurisdiction is not None and doc.jurisdiction != jurisdiction:
                continue
            results.append((doc, score))

        return results

    async def _keyword_search(
        self,
        query: str,
        top_k: int,
        policy_type: Optional[PolicyType] = None,
        jurisdiction: Optional[str] = None,
    ) -> List[Tuple[PolicyDocument, float]]:
        query_lower = query.lower()
        terms = set(query_lower.split())

        scored: List[Tuple[PolicyDocument, float]] = []
        for doc in self._local_index.values():
            if policy_type is not None and doc.policy_type != policy_type:
                continue
            if jurisdiction is not None and doc.jurisdiction != jurisdiction:
                continue

            content_lower = doc.content.lower()
            title_lower = doc.title.lower()
            tag_lower = " ".join(doc.tags).lower()

            match_count = sum(1 for t in terms if t in content_lower or t in title_lower or t in tag_lower)
            if match_count > 0:
                score = match_count / len(terms) if terms else 0
                scored.append((doc, score))

        scored.sort(key=lambda x: x[1], reverse=True)
        return scored[:top_k]

    async def remove_document(self, doc_id: str) -> bool:
        removed_local = False
        if doc_id in self._local_index:
            del self._local_index[doc_id]
            removed_local = True
        if doc_id in self._local_embeddings:
            del self._local_embeddings[doc_id]

        if self._qdrant_client is not None:
            try:
                from qdrant_client.http.models import Filter, FieldCondition, MatchValue

                await self._qdrant_client.delete(
                    collection_name=self._collection_name,
                    points_selector=Filter(
                        must=[
                            FieldCondition(
                                key="doc_id",
                                match=MatchValue(value=doc_id),
                            )
                        ]
                    ),
                )
                return True
            except Exception as e:
                logger.error("Failed to delete document from Qdrant: %s", e)
                return removed_local

        return removed_local

    async def update_document(self, document: PolicyDocument) -> PolicyDocument:
        await self.remove_document(document.doc_id)
        return await self.index_document(document)

    async def get_document(self, doc_id: str) -> Optional[PolicyDocument]:
        return self._local_index.get(doc_id)

    async def list_documents(
        self,
        policy_type: Optional[PolicyType] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[PolicyDocument]:
        docs = list(self._local_index.values())
        if policy_type is not None:
            docs = [d for d in docs if d.policy_type == policy_type]
        docs.sort(key=lambda d: d.created_at, reverse=True)
        return docs[offset : offset + limit]

    async def get_citations(
        self, query: str, policies: List[PolicyRule], top_k: int = 3
    ) -> List[Citation]:
        rag_result = await self.search(query, top_k=top_k)
        return rag_result.results

    async def health_check(self) -> Dict[str, Any]:
        status = {"qdrant": False, "embedding": False, "local_index": len(self._local_index)}

        if self._qdrant_client is not None:
            try:
                await self._qdrant_client.get_collections()
                status["qdrant"] = True
            except Exception:
                status["qdrant"] = False

        try:
            await self._embedding_service.create_embedding("health check")
            status["embedding"] = True
        except Exception:
            status["embedding"] = False

        return status
