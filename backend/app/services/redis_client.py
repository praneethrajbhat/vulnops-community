"""Shared Redis client for app-level keys (upload progress), from settings.

P0 S20: replaces two hard-coded redis.Redis(host="localhost", port=6379, db=1)
clients. Uses CELERY_BROKER_URL (production default: redis://localhost:6379/1,
i.e. unchanged); the dev sandbox points it at a private Unix socket.
"""
from functools import lru_cache

import redis

from app.config import get_settings


@lru_cache()
def get_redis() -> redis.Redis:
    url = get_settings().CELERY_BROKER_URL
    if url.startswith("redis+socket://"):
        return redis.Redis(unix_socket_path=url[len("redis+socket://"):].split("?", 1)[0],
                           decode_responses=True)
    return redis.Redis.from_url(url, decode_responses=True)
