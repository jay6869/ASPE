"""Thin Redis wrapper used for AI response caching."""
import hashlib
import json
from typing import Any, Optional

import redis

from app.core.config import get_settings

settings = get_settings()
_client = redis.Redis.from_url(settings.redis_url, decode_responses=True)


def cache_key(namespace: str, payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, default=str)
    digest = hashlib.sha256(raw.encode()).hexdigest()[:32]
    return f"aspe:{namespace}:{digest}"


def get_cached(key: str) -> Optional[Any]:
    value = _client.get(key)
    return json.loads(value) if value else None


def set_cached(key: str, value: Any, ttl: Optional[int] = None) -> None:
    _client.setex(key, ttl or settings.ai_cache_ttl, json.dumps(value, default=str))
