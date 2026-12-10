"""Storage package module."""
from __future__ import annotations

from vpn_core.storage.base import atomic_write_json, safe_read_json, io_lock
from vpn_core.storage.config import (
    UserConfigManager,
    generate_random_username,
    generate_random_password,
    bounded_int,
    normalize_discovery_countries,
)

__all__ = [
    "atomic_write_json",
    "safe_read_json",
    "io_lock",
    "UserConfigManager",
    "generate_random_username",
    "generate_random_password",
    "bounded_int",
    "normalize_discovery_countries",
]
