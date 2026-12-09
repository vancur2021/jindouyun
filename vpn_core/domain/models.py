"""Domain entities and value objects."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class Node:
    """VPN 节点领域模型"""
    id: str
    ip: str
    country: str
    country_name: str = ""
    ping: int = 999
    speed: int = 0
    score: int = 0
    ip_type: str = "unknown"
    purity_score: int = -1
    composite_score: float = 0.0
    active: bool = False
    blacklisted_until: float = 0.0
    last_verified: float = 0.0
    operator: str = ""
    openvpn_config: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Node":
        valid_keys = cls.__dataclass_fields__.keys()
        filtered = {k: v for k, v in data.items() if k in valid_keys}
        return cls(**filtered)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def is_usable(self, now: float) -> bool:
        return self.blacklisted_until <= now and self.ping < 1000


@dataclass
class ProbeBudget:
    """探针并发与预算管理"""
    max_workers: int = 5
    concurrency_limit: int = 3
    remaining_budget: int = 100
