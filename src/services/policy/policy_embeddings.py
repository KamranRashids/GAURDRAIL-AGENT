from __future__ import annotations

import hashlib
from typing import Dict, List, Optional, Tuple

import numpy as np

from src.config import settings


class EmbeddingService:
    def __init__(
        self,
        model_name: str = "all-MiniLM-L6-v2",
        cache_size: int = 10000,
        batch_size: int = 32,
    ):
        self._model_name = model_name
        self._model = None
        self._cache: Dict[str, List[float]] = {}
        self._cache_size = cache_size
        self._batch_size = batch_size
        self._dimension: int = settings.qdrant_vector_size

    async def _load_model(self):
        if self._model is not None:
            return
        try:
            from sentence_transformers import SentenceTransformer

            self._model = SentenceTransformer(self._model_name)
            self._dimension = self._model.get_sentence_embedding_dimension()
        except ImportError:
            self._model = None

    def _cache_key(self, text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    def _normalize(self, vector: List[float]) -> List[float]:
        arr = np.array(vector, dtype=np.float64)
        norm = np.linalg.norm(arr)
        if norm == 0:
            return [0.0] * len(vector)
        return (arr / norm).tolist()

    def _manage_cache(self, key: str, vector: List[float]):
        if len(self._cache) >= self._cache_size:
            oldest = next(iter(self._cache))
            del self._cache[oldest]
        self._cache[key] = vector

    async def create_embedding(self, text: str) -> List[float]:
        cache_key = self._cache_key(text)
        cached = self._cache.get(cache_key)
        if cached is not None:
            return cached

        await self._load_model()

        if self._model is not None:
            embeddings = self._model.encode([text], normalize_embeddings=True)
            vector = embeddings[0].tolist()
        else:
            vector = self._fallback_embedding(text)

        normalized = self._normalize(vector)
        self._manage_cache(cache_key, normalized)
        return normalized

    async def create_embeddings(self, texts: List[str]) -> List[List[float]]:
        results: List[List[float]] = []
        uncached_texts: List[str] = []
        uncached_indices: List[int] = []

        for i, text in enumerate(texts):
            cache_key = self._cache_key(text)
            cached = self._cache.get(cache_key)
            if cached is not None:
                results.append(cached)
            else:
                results.append([])
                uncached_texts.append(text)
                uncached_indices.append(i)

        if not uncached_texts:
            return results

        await self._load_model()

        if self._model is not None:
            all_embeddings = []
            for start in range(0, len(uncached_texts), self._batch_size):
                batch = uncached_texts[start : start + self._batch_size]
                embeddings = self._model.encode(batch, normalize_embeddings=True)
                all_embeddings.extend(embeddings.tolist())
        else:
            all_embeddings = [self._fallback_embedding(t) for t in uncached_texts]

        for idx, vec in zip(uncached_indices, all_embeddings):
            normalized = self._normalize(vec)
            results[idx] = normalized
            self._manage_cache(self._cache_key(texts[idx]), normalized)

        return results

    def _fallback_embedding(self, text: str) -> List[float]:
        import hashlib

        seed = int(hashlib.md5(text.encode("utf-8")).hexdigest()[:8], 16)
        rng = np.random.default_rng(seed)
        vec = rng.uniform(-1.0, 1.0, self._dimension).tolist()
        return self._normalize(vec)

    async def compute_similarity(
        self, embedding_a: List[float], embedding_b: List[float]
    ) -> float:
        a = np.array(embedding_a, dtype=np.float64)
        b = np.array(embedding_b, dtype=np.float64)
        dot = float(np.dot(a, b))
        return max(-1.0, min(1.0, dot))

    async def compute_similarities(
        self, query: List[float], candidates: List[List[float]]
    ) -> List[Tuple[int, float]]:
        query_arr = np.array(query, dtype=np.float64)
        candidates_arr = np.array(candidates, dtype=np.float64)
        if candidates_arr.ndim == 1:
            candidates_arr = candidates_arr.reshape(1, -1)
        norms = np.linalg.norm(candidates_arr, axis=1, keepdims=True)
        norms = np.where(norms == 0, 1.0, norms)
        similarities = np.dot(candidates_arr, query_arr) / norms.flatten()
        results = [(i, float(s)) for i, s in enumerate(similarities)]
        results.sort(key=lambda x: x[1], reverse=True)
        return results

    @property
    def dimension(self) -> int:
        return self._dimension

    @property
    def model_name(self) -> str:
        return self._model_name

    async def clear_cache(self):
        self._cache.clear()
