"""Konfigurasi dari environment variable. Semua rahasia hanya dibaca dari env, tidak pernah di-hardcode."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass
from functools import lru_cache

DEFAULT_ROUTER_NETWORKS = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10"


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Environment variable {name} wajib diisi (lihat .env.example)")
    return value


@dataclass(frozen=True)
class Settings:
    database_url: str
    jwt_secret: str
    credential_keys: str
    token_ttl_minutes: int
    collector_enabled: bool
    poll_interval_s: int
    poll_workers: int
    router_timeout_s: float
    retention_days: int
    allowed_router_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]


def parse_networks(raw: str):
    return tuple(ipaddress.ip_network(n.strip()) for n in raw.split(",") if n.strip())


@lru_cache
def get_settings() -> Settings:
    jwt_secret = _required("JWT_SECRET")
    if len(jwt_secret) < 32:
        raise RuntimeError("JWT_SECRET minimal 32 karakter")
    return Settings(
        database_url=_required("DATABASE_URL"),
        jwt_secret=jwt_secret,
        credential_keys=_required("CREDENTIAL_KEYS"),
        token_ttl_minutes=int(os.environ.get("TOKEN_TTL_MINUTES", "720")),
        collector_enabled=os.environ.get("COLLECTOR_ENABLED", "true").lower() == "true",
        poll_interval_s=int(os.environ.get("POLL_INTERVAL_S", "60")),
        poll_workers=int(os.environ.get("POLL_WORKERS", "20")),
        router_timeout_s=float(os.environ.get("ROUTER_TIMEOUT_S", "10")),
        retention_days=int(os.environ.get("RETENTION_DAYS", "90")),
        allowed_router_networks=parse_networks(
            os.environ.get("ALLOWED_ROUTER_NETWORKS", DEFAULT_ROUTER_NETWORKS)
        ),
    )
