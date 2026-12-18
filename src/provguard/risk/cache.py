"""Content-hash keyed LRU feature cache and incremental session taint cache."""

from __future__ import annotations

import hashlib
from collections import OrderedDict
from threading import Lock
from typing import Any

from provguard.provenance.dag import ProvenanceDAG
from provguard.provenance.labels import IntegrityKind
from provguard.risk.types import CachedSegmentContentFeatures


def compute_segment_content_key(segment_text: str, representation: str) -> str:
    """Compute SHA-256 cache key over segment text + representation."""
    payload = f"{representation}\x00{segment_text}".encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()


class FeatureCache:
    """Thread-safe bounded LRU cache for ingest-time segment content features."""

    def __init__(self, maxsize: int = 4096) -> None:
        if maxsize <= 0:
            raise ValueError("FeatureCache maxsize must be positive")
        self._maxsize = maxsize
        self._store: OrderedDict[str, CachedSegmentContentFeatures] = OrderedDict()
        self._lock = Lock()
        self._hits = 0
        self._misses = 0

    def get(self, key: str) -> CachedSegmentContentFeatures | None:
        """Return cached features and refresh LRU position, or None on miss."""
        with self._lock:
            item = self._store.get(key)
            if item is None:
                self._misses += 1
                return None
            self._store.move_to_end(key)
            self._hits += 1
            return item

    def put(self, key: str, value: CachedSegmentContentFeatures) -> None:
        """Insert or update cached features under content-hash key."""
        with self._lock:
            if key in self._store:
                self._store.move_to_end(key)
                self._store[key] = value
                return
            self._store[key] = value
            if len(self._store) > self._maxsize:
                self._store.popitem(last=False)

    def clear(self) -> None:
        """Clear cache entries and reset hit/miss counters."""
        with self._lock:
            self._store.clear()
            self._hits = 0
            self._misses = 0

    @property
    def hits(self) -> int:
        with self._lock:
            return self._hits

    @property
    def misses(self) -> int:
        with self._lock:
            return self._misses

    @property
    def hit_rate(self) -> float:
        with self._lock:
            total = self._hits + self._misses
            return (self._hits / total) if total > 0 else 0.0

    def __len__(self) -> int:
        with self._lock:
            return len(self._store)


class IncrementalTaintCache:
    """Memoizes shortest untrusted hop distance & taint source sets per ProvenanceDAG node."""

    def __init__(self) -> None:
        # Keyed by (id(dag), node_id) -> (min_untrusted_hops, untrusted_sources)
        self._memo: dict[tuple[int, str], tuple[int | None, frozenset[str]]] = {}

    def clear(self) -> None:
        self._memo.clear()

    def get_taint_info(self, dag: ProvenanceDAG, node_id: str) -> tuple[int | None, frozenset[str]]:
        """Return (shortest_hops_from_untrusted_root, untrusted_source_ids) incrementally."""
        dag_key = id(dag)
        cache_key = (dag_key, node_id)
        if cache_key in self._memo:
            return self._memo[cache_key]

        try:
            node = dag.get_node(node_id)
        except Exception:
            return None, frozenset()

        if not node.parent_ids:
            if node.label.integrity.kind == IntegrityKind.UNTRUSTED:
                res: tuple[int | None, frozenset[str]] = (0, node.label.source_set)
            else:
                res = (None, frozenset())
            self._memo[cache_key] = res
            return res

        best_hops: int | None = None
        sources: set[str] = set()
        if node.label.integrity.kind == IntegrityKind.UNTRUSTED:
            sources.update(node.label.source_set)

        for pid in node.parent_ids:
            p_hops, p_sources = self.get_taint_info(dag, pid)
            sources.update(p_sources)
            if p_hops is not None:
                cand = p_hops + 1
                best_hops = cand if best_hops is None else min(best_hops, cand)

        if best_hops is None and node.label.integrity.kind == IntegrityKind.UNTRUSTED:
            best_hops = 0

        res = (best_hops, frozenset(sources))
        self._memo[cache_key] = res
        return res


_DEFAULT_FEATURE_CACHE = FeatureCache(maxsize=4096)


def get_default_feature_cache() -> FeatureCache:
    """Return the process-wide default segment feature cache."""
    return _DEFAULT_FEATURE_CACHE


def cached_result_dict(cache: FeatureCache) -> dict[str, Any]:
    """Return small telemetry summary for benchmarks and audit logs."""
    return {
        "size": len(cache),
        "hits": cache.hits,
        "misses": cache.misses,
        "hit_rate": round(cache.hit_rate, 6),
    }
