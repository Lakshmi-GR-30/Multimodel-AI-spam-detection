from __future__ import annotations

import threading
from typing import Optional

from cachetools import TTLCache

from config import get_settings
from services.url_intelligence import UrlAnalysisItem


class UrlAnalysisCache:
    """Thread-safe 15-minute in-memory TTL cache for inspected URL results."""

    def __init__(self, maxsize: int = 1024, ttl_seconds: Optional[int] = None) -> None:
        ttl = ttl_seconds if ttl_seconds is not None else get_settings().url_cache_ttl_seconds
        self._cache: TTLCache[str, UrlAnalysisItem] = TTLCache(maxsize=maxsize, ttl=ttl)
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    @staticmethod
    def _normalize_key(url: str) -> str:
        return (url or "").strip().lower()

    def get(self, url: str) -> Optional[UrlAnalysisItem]:
        key = self._normalize_key(url)
        with self._lock:
            item = self._cache.get(key)
            if item is not None:
                self.hits += 1
                return item.model_copy(deep=True)
            self.misses += 1
            return None

    def set(self, url: str, item: UrlAnalysisItem) -> None:
        key = self._normalize_key(url)
        with self._lock:
            self._cache[key] = item.model_copy(deep=True)

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()
            self.hits = 0
            self.misses = 0

    def __len__(self) -> int:
        with self._lock:
            return len(self._cache)


_GLOBAL_URL_CACHE: Optional[UrlAnalysisCache] = None
_CACHE_INIT_LOCK = threading.Lock()


def get_url_cache() -> UrlAnalysisCache:
    global _GLOBAL_URL_CACHE
    if _GLOBAL_URL_CACHE is None:
        with _CACHE_INIT_LOCK:
            if _GLOBAL_URL_CACHE is None:
                _GLOBAL_URL_CACHE = UrlAnalysisCache()
    return _GLOBAL_URL_CACHE
