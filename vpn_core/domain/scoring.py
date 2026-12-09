"""Domain scoring and priority algorithms."""
from __future__ import annotations

import time
from typing import Any, Callable


def parse_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def uptime_bucket(uptime_ms: int) -> int:
    if uptime_ms >= 7 * 24 * 3600 * 1000:
        return 0
    if uptime_ms >= 24 * 3600 * 1000:
        return 1
    if uptime_ms >= 6 * 3600 * 1000:
        return 2
    if uptime_ms > 0:
        return 3
    return 4


def compute_node_composite_score(
    node: dict[str, Any],
    purity_cache: dict[str, Any] | None = None,
    load_purity_cache_fn: Callable[[], dict[str, Any]] | None = None,
) -> int:
    """计算单个 VPN 节点的综合健康度得分 (0 - 100 分)。
    
    维度分布:
      - 连通性状态: 30 分
      - 延迟时效: 25 分
      - IP 纯净度: 25 分
      - 节点存活时长: 10 分
      - IP 类型属性: 10 分
    """
    if not node:
        return 0

    is_active = bool(node.get("active"))
    probe_status = str(node.get("probe_status") or "not_checked").lower()
    probed_at = float(node.get("probed_at", 0) or 0)
    now_ts = time.time()
    if is_active:
        status_score = 30
    elif probe_status == "available":
        status_score = 20 if (probed_at > 0 and now_ts - probed_at > 600) else 30
    elif probe_status == "unavailable":
        status_score = 0
    else:
        status_score = 15

    lat = parse_int(node.get("latency_ms")) or parse_int(node.get("ping")) or 0
    if status_score > 0 and lat > 0:
        if lat <= 30:
            latency_score = 25
        elif lat <= 60:
            latency_score = 22
        elif lat <= 100:
            latency_score = 18
        elif lat <= 150:
            latency_score = 14
        elif lat <= 250:
            latency_score = 9
        else:
            latency_score = 4
    elif status_score == 0:
        latency_score = 0
    else:
        latency_score = 2

    purity_obj = node.get("purity")
    purity_score_val = None
    if isinstance(purity_obj, dict):
        p_val = purity_obj.get("score")
        if isinstance(p_val, (int, float)):
            purity_score_val = int(p_val)
    if purity_score_val is None:
        ip = str(node.get("ip") or node.get("remote_host") or "")
        if ip:
            if purity_cache is not None:
                cache = purity_cache
            elif load_purity_cache_fn is not None:
                cache = load_purity_cache_fn()
            else:
                cache = {}
            cached_entry = cache.get(ip)
            if isinstance(cached_entry, dict):
                c_val = cached_entry.get("score")
                if isinstance(c_val, (int, float)):
                    purity_score_val = int(c_val)

    if purity_score_val is not None:
        purity_score = max(0, min(25, round(purity_score_val * 0.25)))
    else:
        purity_score = 15

    uptime_ms = parse_int(node.get("uptime_ms")) or 0
    if uptime_ms >= 7 * 24 * 3600 * 1000:
        uptime_score = 10
    elif uptime_ms >= 24 * 3600 * 1000:
        uptime_score = 8
    elif uptime_ms >= 6 * 3600 * 1000:
        uptime_score = 5
    elif uptime_ms > 0:
        uptime_score = 3
    else:
        uptime_score = 1

    ip_type = str(node.get("ip_type") or "").lower()
    if ip_type in ("residential", "mobile"):
        type_score = 10
    elif ip_type == "hosting":
        type_score = 6
    else:
        type_score = 5

    total = status_score + latency_score + purity_score + uptime_score + type_score
    if probe_status == "unavailable" and not is_active:
        total = min(25, total)

    return max(0, min(100, total))
