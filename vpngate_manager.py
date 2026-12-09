#!/usr/bin/env python3
from __future__ import annotations

import base64
import contextlib
import csv
import json
import os
import queue
import re
import secrets
import select
import shlex
import signal
import socket
import subprocess
import threading
import time
import urllib.parse
import urllib.request
from collections import deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
import concurrent.futures
import sys
import uuid

class DualStackHTTPServer(ThreadingHTTPServer):
    def __init__(self, server_address, RequestHandlerClass, bind_and_activate=True):
        host, port = server_address
        if ":" in host or host == "":
            self.address_family = socket.AF_INET6
        else:
            self.address_family = socket.AF_INET
        
        try:
            super().__init__(server_address, RequestHandlerClass, bind_and_activate)
        except OSError as e:
            if self.address_family == socket.AF_INET6:
                fallback_host = "0.0.0.0" if host in ("::", "") else "127.0.0.1"
                print(f"[警告] 绑定 Web 管理后台 IPv6 {host}:{port} 失败 ({e})，正在尝试回退至 IPv4 {fallback_host} ...", flush=True)
                # 关闭第一次失败时可能已创建的 socket
                try:
                    self.socket.close()
                except Exception:
                    pass
                self.address_family = socket.AF_INET
                super().__init__((fallback_host, port), RequestHandlerClass, bind_and_activate)
            else:
                raise e

    def server_bind(self):
        if self.address_family == socket.AF_INET6:
            try:
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except OSError:
                pass
        super().server_bind()

import vpn_utils
import proxy_server
import snapshot_utils

def env_int(name: str, default: int, min_value: int | None = None, max_value: int | None = None) -> int:
    raw = os.environ.get(name)
    try:
        value = int(raw) if raw not in (None, "") else default
    except (TypeError, ValueError):
        print(f"[配置警告] 环境变量 {name}={raw!r} 不是有效整数，使用默认值 {default}", flush=True)
        value = default
    if min_value is not None and value < min_value:
        print(f"[配置警告] 环境变量 {name}={value} 小于允许值 {min_value}，使用默认值 {default}", flush=True)
        return default
    if max_value is not None and value > max_value:
        print(f"[配置警告] 环境变量 {name}={value} 大于允许值 {max_value}，使用默认值 {default}", flush=True)
        return default
    return value

def bounded_int(value: Any, default: int, min_value: int | None = None, max_value: int | None = None) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    if min_value is not None and parsed < min_value:
        return default
    if max_value is not None and parsed > max_value:
        return default
    return parsed

def ports_conflict(web_port: Any, proxy_port: Any) -> bool:
    try:
        return int(web_port) == int(proxy_port)
    except (TypeError, ValueError):
        return False

API_HTTPS_URL = os.environ.get("VPNGATE_API_HTTPS_URL", "https://www.vpngate.net/api/iphone/").strip()
API_HTTP_URL = os.environ.get("VPNGATE_API_HTTP_URL", "http://www.vpngate.net/api/iphone/").strip()
MIRROR_HTTPS_URL = os.environ.get(
    "VPNGATE_MIRROR_HTTPS_URL",
    "https://baoweise-bot.github.io/aimili-vpngate/vpngate.csv",
).strip()
MIRROR_HTTP_URL = os.environ.get(
    "VPNGATE_MIRROR_HTTP_URL",
    "http://baoweise-bot.github.io/aimili-vpngate/vpngate.csv",
).strip()
MIRROR_META_URL = os.environ.get(
    "VPNGATE_MIRROR_META_URL",
    "https://baoweise-bot.github.io/aimili-vpngate/vpngate.meta.json",
).strip()
# Kept as the primary URL for diagnostics and backwards-compatible state output.
API_URL = API_HTTPS_URL
FETCH_INTERVAL_SECONDS = env_int("FETCH_INTERVAL_SECONDS", 600, 1)
CHECK_INTERVAL_SECONDS = env_int("CHECK_INTERVAL_SECONDS", 1260, 1)
TARGET_VALID_NODES = env_int("TARGET_VALID_NODES", 3, 1)
MAX_SCAN_ROWS = env_int("MAX_SCAN_ROWS", 300, 1)
MAX_NODE_POOL_SIZE = env_int("MAX_NODE_POOL_SIZE", 1000, 50, 5000)
API_FETCH_TIMEOUT_SECONDS = env_int("API_FETCH_TIMEOUT_SECONDS", 10, 1, 60)
API_SOURCE_DEADLINE_SECONDS = env_int("API_SOURCE_DEADLINE_SECONDS", 6, 2, 30)
OPENVPN_TEST_TIMEOUT_SECONDS = env_int("OPENVPN_TEST_TIMEOUT_SECONDS", 35, 1)
OPENVPN_PROBE_TIMEOUT_SECONDS = env_int("OPENVPN_PROBE_TIMEOUT_SECONDS", 9, 3, 35)
MANUAL_TEST_NODE_LIMIT = env_int("MANUAL_TEST_NODE_LIMIT", 5, 1, 20)
BATCH_TEST_ASYNC_LIMIT = env_int("BATCH_TEST_ASYNC_LIMIT", 1000, 1, 5000)
INITIAL_CONNECT_TEST_LIMIT = env_int("INITIAL_CONNECT_TEST_LIMIT", 10, 1, 50)
NODE_PROBE_WORKERS = env_int("NODE_PROBE_WORKERS", 5, 1, 20)
PROXY_FAILURE_THRESHOLD = env_int("PROXY_FAILURE_THRESHOLD", 3, 1, 10)
SWITCH_PREFLIGHT_MAX_AGE_SECONDS = env_int("SWITCH_PREFLIGHT_MAX_AGE_SECONDS", 180, 0, 3600)
OPENVPN_CMD = os.environ.get("OPENVPN_CMD", "openvpn")
OPENVPN_AUTH_USER = os.environ.get("OPENVPN_AUTH_USER", "vpn")
OPENVPN_AUTH_PASS = os.environ.get("OPENVPN_AUTH_PASS", "vpn")
LOCAL_PROXY_HOST = os.environ.get("LOCAL_PROXY_HOST", "127.0.0.1")
LOCAL_PROXY_PORT = env_int("LOCAL_PROXY_PORT", 7928, 1, 65535)
UI_HOST = os.environ.get("UI_HOST", "::")
UI_PORT = env_int("UI_PORT", 8787, 1, 65535)
INVALID_BACKOFF_SECONDS = env_int("INVALID_BACKOFF_SECONDS", 30 * 60, 1)
DEPLOYMENT_MODE = os.environ.get("DEPLOYMENT_MODE", "source").strip().lower()
if DEPLOYMENT_MODE not in {"source", "docker"}:
    DEPLOYMENT_MODE = "source"
DEPLOYMENT_MODE_LABEL = "Docker 容器" if DEPLOYMENT_MODE == "docker" else "Python 源码"
UPDATE_COMMAND = (
    "docker compose pull && docker compose up -d"
    if DEPLOYMENT_MODE == "docker"
    else "ml update"
)

ROOT_DIR = Path(sys.executable).resolve().parent if globals().get("__compiled__") else Path(__file__).resolve().parent
DEFAULT_APP_VERSION = "1.0.3"
try:
    _version_text = (ROOT_DIR / "VERSION").read_text(encoding="utf-8").strip()
except OSError:
    _version_text = DEFAULT_APP_VERSION
APP_VERSION = _version_text if re.fullmatch(r"\d+\.\d+(?:\.\d+)?", _version_text) else DEFAULT_APP_VERSION
APP_VERSION_LABEL = f"V{APP_VERSION} 筋斗云版"
GITHUB_REPOSITORY = "cncabc-sketch/jindouyun"
GITHUB_REPOSITORY_URL = f"https://github.com/{GITHUB_REPOSITORY}"
GITHUB_MAIN_BRANCH_URL = f"{GITHUB_REPOSITORY_URL}/tree/main"
GITHUB_LATEST_RELEASE_API = f"https://api.github.com/repos/{GITHUB_REPOSITORY}/releases/latest"
DATA_DIR = Path(os.environ["VPNGATE_DATA_DIR"]).resolve() if os.environ.get("VPNGATE_DATA_DIR") else ROOT_DIR / "vpngate_data"
CONFIG_DIR = DATA_DIR / "configs"
NODES_FILE = DATA_DIR / "nodes.json"
STATE_FILE = DATA_DIR / "state.json"
AUTH_FILE = DATA_DIR / "vpngate_auth.txt"
UPSTREAM_PROXY_AUTH_FILE = DATA_DIR / "upstream_proxy_auth.txt"
BLACKLIST_FILE = DATA_DIR / "blacklist.json"
API_CACHE_FILE = DATA_DIR / "api_snapshot.csv"
API_CACHE_META_FILE = DATA_DIR / "api_snapshot.meta.json"
BUNDLED_SNAPSHOT_FILE = ROOT_DIR / "mirror" / "vpngate.csv"
WEB_LOG_MAX_ENTRIES = 500

lock = threading.RLock()
maintenance_lock = threading.Lock()
connection_attempt_lock = threading.Lock()
background_refill_lock = threading.Lock()
background_refill_cancel_event = threading.Event()
background_refill_thread: threading.Thread | None = None
active_sessions: dict[str, float] = {}
active_openvpn_process: subprocess.Popen[str] | None = None
pending_openvpn_process: subprocess.Popen[str] | None = None
active_connection_cancel_event: threading.Event | None = None
connection_epoch = 0
active_openvpn_node_id = ""
pending_connect_node_id = ""
is_connecting = False
last_active_ping_time = 0.0
last_active_latency = 0
consecutive_proxy_failures = 0
last_proxy_failure_node_id = ""

last_collector_heartbeat = 0.0
last_checker_heartbeat = 0.0
last_pinger_heartbeat = 0.0
server_start_time = time.time()
ip_enrichment_wakeup = threading.Event()
probing_nodes_lock = threading.Lock()
probing_node_ids: set[str] = set()
probing_owners: dict[str, str] = {}
batch_test_lock = threading.Lock()
batch_test_cancel_event = threading.Event()
batch_test_thread: threading.Thread | None = None
batch_test_status: dict[str, Any] = {"running": False, "done": 0, "total": 0, "message": ""}

IP_ENRICHMENT_FIELDS = (
    "owner",
    "asn",
    "as_name",
    "location",
    "ip_type",
    "quality",
    "is_proxy",
    "is_hosting",
    "is_mobile",
    "ip_type_reason",
    "ip_type_confidence",
    "ip_type_sources",
    "geo_country_short",
)

class ConnectionCancelled(RuntimeError):
    pass

class SourceDeadlineExceeded(TimeoutError):
    pass

def purge_expired_sessions(now: float | None = None) -> int:
    current_time = time.time() if now is None else now
    with lock:
        expired_tokens = [
            token for token, expires_at in active_sessions.items()
            if expires_at <= current_time
        ]
        for token in expired_tokens:
            active_sessions.pop(token, None)
    return len(expired_tokens)

def ensure_dirs() -> None:
    DATA_DIR.mkdir(exist_ok=True, parents=True)
    CONFIG_DIR.mkdir(exist_ok=True, parents=True)
    if not AUTH_FILE.exists():
        AUTH_FILE.write_text(f"{OPENVPN_AUTH_USER}\n{OPENVPN_AUTH_PASS}\n", encoding="utf-8")
        try:
            AUTH_FILE.chmod(0o600)
        except OSError:
            pass

def upstream_proxy_auth_file() -> str | None:
    username, password = vpn_utils.get_upstream_proxy_auth()
    if username is None:
        return None
    try:
        DATA_DIR.mkdir(exist_ok=True, parents=True)
        UPSTREAM_PROXY_AUTH_FILE.write_text(f"{username}\n{password or ''}\n", encoding="utf-8")
        try:
            UPSTREAM_PROXY_AUTH_FILE.chmod(0o600)
        except OSError:
            pass
        return str(UPSTREAM_PROXY_AUTH_FILE)
    except Exception as exc:
        print(f"[上游代理认证] 写入认证文件失败: {exc}", flush=True)
        return None

def write_json(path: Path, data: Any) -> None:
    with lock:
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        if path.name in ("ui_auth.json", "scamalytics_config.json"):
            try:
                tmp.chmod(0o600)
            except OSError:
                pass
        tmp.replace(path)
        if path.name in ("ui_auth.json", "scamalytics_config.json"):
            try:
                path.chmod(0o600)
            except OSError:
                pass

def read_json(path: Path, default: Any) -> Any:
    with lock:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return default

import hashlib

def generate_random_password() -> str:
    import string
    chars = string.ascii_letters + string.digits
    while True:
        pwd = "".join(secrets.choice(chars) for _ in range(12))
        # Ensure it contains at least one lowercase, one uppercase, and one digit
        has_lower = any(c.islower() for c in pwd)
        has_upper = any(c.isupper() for c in pwd)
        has_digit = any(c.isdigit() for c in pwd)
        if has_lower and has_upper and has_digit:
            return pwd

def generate_random_username() -> str:
    import string
    chars = string.ascii_letters + string.digits
    while True:
        uname = "".join(secrets.choice(chars) for _ in range(12))
        # Ensure it starts with a letter and contains at least one lowercase, one uppercase, and one digit
        if uname[0].isalpha():
            has_lower = any(c.islower() for c in uname)
            has_upper = any(c.isupper() for c in uname)
            has_digit = any(c.isdigit() for c in uname)
            if has_lower and has_upper and has_digit:
                return uname

def normalize_discovery_countries(value: Any) -> list[str]:
    if not isinstance(value, (list, tuple, set)):
        return []
    normalized: list[str] = []
    seen: set[str] = set()
    for item in value:
        code = str(item or "").strip().upper()
        if not re.fullmatch(r"[A-Z]{2}", code) or code in seen:
            continue
        normalized.append(code)
        seen.add(code)
        if len(normalized) >= 250:
            break
    return normalized

def normalize_proxy_mode(value) -> str:
    mode = str(value or "both").strip().lower()
    return mode if mode in ("both", "http", "socks5") else "both"


class PurityQuotaError(Exception):
    """A purity data source's free quota is exhausted."""


PURITY_CACHE_FILE = DATA_DIR / "purity_cache.json"
PURITY_CACHE_TTL_SECONDS = 7 * 24 * 3600
PURITY_BATCH_LIMIT = 20

# Scamalytics (optional, fraud-score based purity source). Credentials
# come from the welcome email; users can paste them in the panel
# (网关设置与自检 → IP 纯净度数据源), which stores them in
# DATA_DIR/scamalytics_config.json, or set the SCAMALYTICS_API_USER /
# SCAMALYTICS_API_KEY / SCAMALYTICS_API_HOST environment variables for
# headless deployments. The free plan allows 5,000 credits/month; the
# local daily cap keeps a margin.
SCAMALYTICS_API_USER = os.environ.get("SCAMALYTICS_API_USER", "").strip()
SCAMALYTICS_API_KEY = os.environ.get("SCAMALYTICS_API_KEY", "").strip()
SCAMALYTICS_API_HOST = os.environ.get("SCAMALYTICS_API_HOST", "api.scamalytics.com").strip() or "api.scamalytics.com"
SCAMALYTICS_DAILY_LIMIT = 150
PURITY_QUOTA_FILE = DATA_DIR / "purity_quota.json"
SCAMALYTICS_CONFIG_FILE = DATA_DIR / "scamalytics_config.json"


def scamalytics_settings() -> dict:
    """Effective Scamalytics settings; the panel-saved config wins.

    Each field falls back independently, so a panel config that only
    overrides the host still uses the env user/key.
    """
    user = SCAMALYTICS_API_USER
    key = SCAMALYTICS_API_KEY
    host = SCAMALYTICS_API_HOST
    source = "env" if (user and key) else "none"
    saved = read_json(SCAMALYTICS_CONFIG_FILE, {})
    if isinstance(saved, dict) and saved:
        panel_creds = bool(str(saved.get("user") or "").strip() or str(saved.get("key") or "").strip())
        user = str(saved.get("user") or user).strip()
        key = str(saved.get("key") or key).strip()
        host = str(saved.get("host") or host).strip() or host
        if panel_creds and user and key:
            source = "panel"
    return {"user": user, "key": key, "host": host, "source": source}


def scamalytics_configured() -> bool:
    settings = scamalytics_settings()
    return bool(settings["user"] and settings["key"])


def mask_secret(value: str) -> str:
    """Display-safe mask for a secret: bullet run plus the last 4 chars."""
    if not value:
        return ""
    return "••••" + value[-4:] if len(value) > 4 else "••••"


def scamalytics_quota_used_today() -> int:
    today = time.strftime("%Y-%m-%d")
    data = read_json(PURITY_QUOTA_FILE, {})
    if isinstance(data, dict) and data.get("date") == today:
        try:
            return int(data.get("scamalytics") or 0)
        except (TypeError, ValueError):
            return 0
    return 0


def purity_entry_fresh(entry: Any, now_ts: int) -> bool:
    """Whether a cached purity entry can still be trusted.

    Fresh means inside the 7-day TTL. When a Scamalytics key is
    configured, entries scored by another source count as stale so the
    panel re-scores them with the fraud-score source instead of keeping
    the old proxycheck.io scores (whose proxy flag capped most VPNGate
    nodes at 30).
    """
    if not isinstance(entry, dict):
        return False
    if now_ts - int(entry.get("checked_at") or 0) >= PURITY_CACHE_TTL_SECONDS:
        return False
    if scamalytics_configured() and entry.get("source") != "scamalytics":
        return False
    return True


def _scamalytics_quota_take() -> bool:
    """Consume one slot of today's local Scamalytics budget."""
    today = time.strftime("%Y-%m-%d")
    count = 0
    try:
        if PURITY_QUOTA_FILE.exists():
            data = json.loads(PURITY_QUOTA_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("date") == today:
                count = int(data.get("scamalytics") or 0)
    except Exception:
        count = 0
    if count >= SCAMALYTICS_DAILY_LIMIT:
        return False
    try:
        DATA_DIR.mkdir(exist_ok=True, parents=True)
        PURITY_QUOTA_FILE.write_text(
            json.dumps({"date": today, "scamalytics": count + 1}), encoding="utf-8"
        )
    except Exception:
        pass
    return True


def purity_label(score: int) -> str:
    if score >= 90:
        return "纯净"
    if score >= 70:
        return "良好"
    if score >= 50:
        return "一般"
    return "高风险"


def load_purity_cache() -> dict:
    try:
        if PURITY_CACHE_FILE.exists():
            data = json.loads(PURITY_CACHE_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {}


def save_purity_cache(cache: dict) -> None:
    try:
        DATA_DIR.mkdir(exist_ok=True, parents=True)
        PURITY_CACHE_FILE.write_text(json.dumps(cache, ensure_ascii=False), encoding="utf-8")
    except Exception as exc:
        print(f"[纯净度] 缓存写入失败: {exc}", flush=True)


def _purity_http_get_json(url: str, timeout: int = 12) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "aimilivpn-purity/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def check_ip_purity_scamalytics(ip: str) -> dict:
    """Scamalytics v3 fraud score: purity = 100 - fraud score.

    The fraud score measures abuse history, which discriminates well
    between VPNGate nodes; proxycheck.io's "seen running a proxy" flag
    does not (nearly every volunteer node has been seen, so they all
    capped at 30). The API key travels in the query string, so HTTP
    errors are re-raised sanitised: the request URL must never leak
    into a message the panel can display.
    """
    if not _scamalytics_quota_take():
        raise PurityQuotaError("Scamalytics 今日检测额度已用完")
    settings = scamalytics_settings()
    url = (
        f"https://{settings['host']}/v3/{settings['user']}/"
        f"?key={settings['key']}&ip={ip}"
    )
    try:
        data = _purity_http_get_json(url)
    except Exception:
        raise RuntimeError("Scamalytics 查询失败") from None
    body = data.get("scamalytics") if isinstance(data, dict) else None
    if not isinstance(body, dict) or body.get("status") != "ok":
        raise RuntimeError("Scamalytics 返回异常")
    fraud = body.get("scamalytics_score")
    fraud = int(fraud) if isinstance(fraud, (int, float)) else 0
    fraud = max(0, min(100, fraud))
    score = 100 - fraud
    proxy_info = body.get("scamalytics_proxy") or {}
    is_datacenter = bool(proxy_info.get("is_datacenter"))
    is_vpn = bool(proxy_info.get("is_vpn"))
    is_resproxy = bool(proxy_info.get("is_resproxy"))
    if is_datacenter:
        type_cn = "机房/企业"
    elif is_vpn:
        type_cn = "VPN"
    else:
        type_cn = "住宅IP"
    return {
        "score": score,
        "label": purity_label(score),
        "type": type_cn,
        "risk": fraud,
        "proxy": is_datacenter or is_vpn or is_resproxy,
        "source": "scamalytics",
        "checked_at": int(time.time()),
    }


def check_ip_purity_proxycheck(ip: str) -> dict:
    """proxycheck.io v2, no key. 100 queries/day per source IP.

    Fallback source. The seen/port parameters are deliberately not
    used: asking "was this IP seen running a proxy recently" flags
    nearly every VPNGate node and floods the panel with capped scores.
    """
    data = _purity_http_get_json(
        f"https://proxycheck.io/v2/{ip}?vpn=1&asn=1&risk=1"
    )
    if data.get("status") == "denied":
        raise PurityQuotaError(str(data.get("message") or "proxycheck.io 今日免费额度用完"))
    if data.get("status") != "ok":
        raise RuntimeError(f"proxycheck.io 返回异常: {data.get('status')}")
    entry = data.get(ip) or {}
    risk = entry.get("risk")
    risk = int(risk) if isinstance(risk, (int, float)) else 0
    risk = max(0, min(100, risk))
    proxy = str(entry.get("proxy") or "no").strip().lower() == "yes"
    score = 100 - risk
    if proxy:
        score = min(score, 30)
    raw_type = str(entry.get("type") or "")
    type_cn = {
        "Residential": "住宅IP",
        "Business": "机房/企业",
        "VPN": "VPN",
        "TOR": "Tor",
        "Compromised Server": "被控服务器",
        "Attacker": "攻击源",
    }.get(raw_type, raw_type or "未知")
    return {
        "score": score,
        "label": purity_label(score),
        "type": type_cn,
        "risk": risk,
        "proxy": proxy,
        "source": "proxycheck.io",
        "checked_at": int(time.time()),
    }


def check_ip_purity_ipapi(ip: str) -> dict:
    """ip-api.com fallback (no key). Only proxy/hosting booleans."""
    data = _purity_http_get_json(
        f"http://ip-api.com/json/{ip}?fields=status,proxy,hosting,mobile"
    )
    if data.get("status") != "success":
        raise RuntimeError(f"ip-api.com 返回异常: {data.get('status')}")
    proxy = bool(data.get("proxy"))
    hosting = bool(data.get("hosting"))
    if proxy:
        score, label, type_cn = 20, "高风险", "代理"
    elif hosting:
        score, label, type_cn = 50, "一般", "机房"
    else:
        score, label, type_cn = 100, "纯净", "住宅/普通"
    return {
        "score": score,
        "label": label,
        "type": type_cn,
        "risk": 100 - score,
        "proxy": proxy,
        "source": "ip-api.com",
        "checked_at": int(time.time()),
    }


def check_ip_purity(ip: str) -> dict:
    """Scamalytics first when a key is configured (fraud-score based);
    proxycheck.io next (has a real risk score); ip-api.com last resort.
    A Scamalytics failure or exhausted local budget falls through to
    proxycheck.io silently; proxycheck.io's own quota error still
    propagates so callers stop hammering for the day."""
    if scamalytics_configured():
        try:
            return check_ip_purity_scamalytics(ip)
        except Exception:
            pass
    try:
        return check_ip_purity_proxycheck(ip)
    except PurityQuotaError:
        raise
    except Exception:
        return check_ip_purity_ipapi(ip)


def write_proxy_env_file(username: str, password: str, mode: str = "both") -> None:
    """Persist proxy auth + public bind into /etc/default/aimilivpn (read by systemd EnvironmentFile)."""
    env_path = Path("/etc/default/aimilivpn")
    env_path.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    if env_path.exists():
        lines = env_path.read_text(encoding="utf-8").splitlines()
    values = {"LOCAL_PROXY_HOST": "0.0.0.0", "LOCAL_PROXY_USER": username, "LOCAL_PROXY_PASS": password, "LOCAL_PROXY_MODE": normalize_proxy_mode(mode)}
    seen: set[str] = set()
    out: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            out.append(line)
            continue
        key = stripped.split("=", 1)[0].strip()
        if key in values:
            out.append(f"{key}={values[key]}")
            seen.add(key)
        else:
            out.append(line)
    for key, val in values.items():
        if key not in seen:
            out.append(f"{key}={val}")
    env_path.write_text("\n".join(out) + "\n", encoding="utf-8")
    try:
        env_path.chmod(0o600)
    except OSError:
        pass

def load_ui_config() -> dict[str, Any]:
    with lock:
        auth_file = DATA_DIR / "ui_auth.json"
        config = {
            "username": "",
            "secret_path": "EJsW2EeBo9lY",
            "password": "",
            "host": UI_HOST,
            "port": UI_PORT,
            "proxy_port": LOCAL_PROXY_PORT,
            "routing_mode": "auto",
            "force_country": "",
            "routing_ip_type": "all",
            "probe_concurrency": 3,
            "connection_enabled": True,
            "fixed_node_id": "",
            "favorite_node_ids": [],
            "fav_fail_fallback": False,
            "discovery_countries": [],
            "auto_check_enabled": True,
            "check_interval_minutes": bounded_int(round(CHECK_INTERVAL_SECONDS / 60), 20, 1, 120),
            "auto_fetch_enabled": True,
            "fetch_interval_minutes": bounded_int(round(FETCH_INTERVAL_SECONDS / 60), 60, 1, 120),
            "proxy_user": "",
            "proxy_pass": "",
            "proxy_mode": "both",
            "dispatch_mode": "auto",
        }
        updated = False
        if auth_file.exists():
            try:
                auth_file.chmod(0o600)
            except OSError:
                pass
            try:
                data = json.loads(auth_file.read_text(encoding="utf-8"))
                for key, val in data.items():
                    config[key] = val
                for key in ["host", "port", "proxy_port", "routing_mode", "force_country", "routing_ip_type", "probe_concurrency", "connection_enabled", "fixed_node_id", "favorite_node_ids", "fav_fail_fallback", "discovery_countries", "auto_check_enabled", "check_interval_minutes", "auto_fetch_enabled", "fetch_interval_minutes", "dispatch_mode"]:
                    if key not in data:
                        updated = True
            except Exception:
                pass
        
        if not config.get("username"):
            config["username"] = generate_random_username()
            updated = True
            
        if not config.get("password"):
            config["password"] = generate_random_password()
            updated = True

        normalized_port = bounded_int(config.get("port"), UI_PORT, 1, 65535)
        if normalized_port != config.get("port"):
            config["port"] = normalized_port
            updated = True

        normalized_proxy_port = bounded_int(config.get("proxy_port"), LOCAL_PROXY_PORT, 1024, 65535)
        if normalized_proxy_port == normalized_port:
            fallback_proxy_port = LOCAL_PROXY_PORT if LOCAL_PROXY_PORT != normalized_port else 7928
            if fallback_proxy_port == normalized_port:
                fallback_proxy_port = 7929
            normalized_proxy_port = fallback_proxy_port
        if normalized_proxy_port != config.get("proxy_port"):
            config["proxy_port"] = normalized_proxy_port
            updated = True

        normalized_probe_concurrency = bounded_int(config.get("probe_concurrency"), 3, 1, 10)
        if normalized_probe_concurrency != config.get("probe_concurrency"):
            config["probe_concurrency"] = normalized_probe_concurrency
            updated = True

        normalized_discovery_countries = normalize_discovery_countries(config.get("discovery_countries"))
        if normalized_discovery_countries != config.get("discovery_countries"):
            config["discovery_countries"] = normalized_discovery_countries
            updated = True

        normalized_auto_check = bool(config.get("auto_check_enabled", True))
        if normalized_auto_check is not config.get("auto_check_enabled"):
            config["auto_check_enabled"] = normalized_auto_check
            updated = True

        default_check_mins = bounded_int(round(CHECK_INTERVAL_SECONDS / 60), 20, 1, 120)
        normalized_check_mins = bounded_int(config.get("check_interval_minutes"), default_check_mins, 1, 120)
        if normalized_check_mins != config.get("check_interval_minutes"):
            config["check_interval_minutes"] = normalized_check_mins
            updated = True

        normalized_auto_fetch = bool(config.get("auto_fetch_enabled", True))
        if normalized_auto_fetch is not config.get("auto_fetch_enabled"):
            config["auto_fetch_enabled"] = normalized_auto_fetch
            updated = True

        default_fetch_mins = bounded_int(round(FETCH_INTERVAL_SECONDS / 60), 60, 1, 120)
        normalized_fetch_mins = bounded_int(config.get("fetch_interval_minutes"), default_fetch_mins, 1, 120)
        if normalized_fetch_mins != config.get("fetch_interval_minutes"):
            config["fetch_interval_minutes"] = normalized_fetch_mins
            updated = True
            
        if not auth_file.exists() or updated:
            try:
                DATA_DIR.mkdir(exist_ok=True, parents=True)
                write_json(auth_file, config)
            except Exception:
                pass
                
        return config

def normalize_dispatch_mode(value: Any, routing_mode: str = "auto") -> str:
    raw = str(value or "").strip().lower()
    if raw in ("manual", "fixed_ip", "fixed"):
        return "manual"
    if raw in ("auto", "automatic"):
        return "auto"
    if routing_mode == "fixed_ip":
        return "manual"
    return "auto"

def is_auto_dispatch(ui_cfg: dict[str, Any] | None = None) -> bool:
    cfg = load_ui_config() if ui_cfg is None else ui_cfg
    routing_mode = str(cfg.get("routing_mode") or "auto")
    if routing_mode == "fixed_ip":
        return False
    dispatch_mode = normalize_dispatch_mode(cfg.get("dispatch_mode"), routing_mode)
    return dispatch_mode == "auto"

def effective_check_schedule(ui_cfg: dict[str, Any] | None = None) -> tuple[bool, int]:
    cfg = load_ui_config() if ui_cfg is None else ui_cfg
    enabled = bool(cfg.get("auto_check_enabled", True))
    if CHECK_INTERVAL_SECONDS < 60:
        return enabled, CHECK_INTERVAL_SECONDS
    default_mins = bounded_int(round(CHECK_INTERVAL_SECONDS / 60), 20, 1, 120)
    mins = bounded_int(cfg.get("check_interval_minutes"), default_mins, 1, 120)
    return enabled, mins * 60

def effective_fetch_schedule(ui_cfg: dict[str, Any] | None = None) -> tuple[bool, int]:
    cfg = load_ui_config() if ui_cfg is None else ui_cfg
    enabled = bool(cfg.get("auto_fetch_enabled", True))
    if FETCH_INTERVAL_SECONDS < 60:
        return enabled, FETCH_INTERVAL_SECONDS
    default_mins = bounded_int(round(FETCH_INTERVAL_SECONDS / 60), 60, 1, 120)
    mins = bounded_int(cfg.get("fetch_interval_minutes"), default_mins, 1, 120)
    return enabled, mins * 60

def persist_discovery_countries(value: Any) -> list[str]:
    if not isinstance(value, list):
        raise ValueError("国家筛选范围必须是国家代码列表")
    countries = normalize_discovery_countries(value)
    ui_cfg = load_ui_config()
    ui_cfg["discovery_countries"] = countries
    auth_file = DATA_DIR / "ui_auth.json"
    with lock:
        DATA_DIR.mkdir(exist_ok=True, parents=True)
        write_json(auth_file, ui_cfg)
    return countries

# 初始化时优先从 ui_auth.json 加载保存的代理出站端口和网页端口配置以覆盖环境变量
try:
    _init_cfg = load_ui_config()
    if "proxy_port" in _init_cfg:
        LOCAL_PROXY_PORT = bounded_int(_init_cfg["proxy_port"], LOCAL_PROXY_PORT, 1024, 65535)
    if "port" in _init_cfg:
        UI_PORT = bounded_int(_init_cfg["port"], UI_PORT, 1, 65535)
    if "host" in _init_cfg:
        UI_HOST = _init_cfg["host"]
    if _init_cfg.get("proxy_user") and _init_cfg.get("proxy_pass"):
        os.environ.setdefault("LOCAL_PROXY_USER", str(_init_cfg["proxy_user"]))
        os.environ.setdefault("LOCAL_PROXY_PASS", str(_init_cfg["proxy_pass"]))
    if _init_cfg.get("proxy_mode"):
        os.environ.setdefault("LOCAL_PROXY_MODE", normalize_proxy_mode(_init_cfg["proxy_mode"]))
except Exception:
    pass

def get_session_token(password: str, username: str = "admin") -> str:
    salt = "aimilivpn_secure_salt_2026"
    return hashlib.sha256((username + ":" + password + salt).encode("utf-8")).hexdigest()

_last_cleanup_time = 0.0

def cleanup_old_logs(logs_dir: Path) -> None:
    global _last_cleanup_time
    now = time.time()
    with lock:
        if now - _last_cleanup_time < 3600:
            return
        _last_cleanup_time = now
    try:
        three_days_sec = 3 * 24 * 60 * 60
        for path in logs_dir.glob("*.json"):
            match = re.match(r"^(\d{4}-\d{2}-\d{2})\.json$", path.name)
            if match:
                date_str = match.group(1)
                try:
                    file_time = time.mktime(time.strptime(date_str, "%Y-%m-%d"))
                    today_str = time.strftime("%Y-%m-%d", time.localtime())
                    today_time = time.mktime(time.strptime(today_str, "%Y-%m-%d"))
                    if today_time - file_time >= three_days_sec:
                        with lock:
                            path.unlink()
                        print(f"[清理] 已删除3天前的旧日志文件: {path.name}", flush=True)
                except Exception:
                    if now - path.stat().st_mtime > three_days_sec:
                        with lock:
                            path.unlink()
    except Exception as e:
        print(f"[清理错误] 清理旧日志失败: {e}", flush=True)

def read_recent_log_entries(log_file: Path, limit: int = WEB_LOG_MAX_ENTRIES) -> list[dict[str, Any]]:
    if limit <= 0 or not log_file.exists():
        return []
    entries: deque[dict[str, Any]] = deque(maxlen=limit)
    with open(log_file, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except (TypeError, ValueError):
                continue
            if isinstance(entry, dict):
                entries.append(entry)
    return list(entries)

def log_to_json(level: str, module: str, message: str) -> None:
    try:
        logs_dir = DATA_DIR / "logs"
        logs_dir.mkdir(exist_ok=True, parents=True)
        date_str = time.strftime("%Y-%m-%d", time.localtime())
        log_file = logs_dir / f"{date_str}.json"
        entry = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
            "level": level,
            "module": module,
            "message": message
        }
        with lock:
            with open(log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        cleanup_old_logs(logs_dir)
    except Exception as e:
        print(f"[Log Error] Failed to write JSON log: {e}", flush=True)

def set_state(**updates: Any) -> None:
    # Keep the read-modify-write transaction atomic across background threads.
    with lock:
        state = get_state()
        state.update(updates)
        write_json(STATE_FILE, state)

def read_nodes() -> list[dict[str, Any]]:
    raw = read_json(NODES_FILE, [])
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, dict)]

def get_state() -> dict[str, Any]:
    global active_openvpn_node_id, is_connecting
    state = read_json(STATE_FILE, {})
    state.pop("password", None)
    state["active_openvpn_node_id"] = active_openvpn_node_id
    state["is_connecting"] = is_connecting
    state["maintenance_running"] = maintenance_lock.locked()
    state.setdefault("api_url", API_URL)
    state.setdefault("mirror_url", MIRROR_HTTPS_URL)
    state.setdefault("last_fetch_source", "")
    state.setdefault("target_valid_nodes", TARGET_VALID_NODES)
    state.setdefault("fetch_interval_seconds", FETCH_INTERVAL_SECONDS)
    state.setdefault("check_interval_seconds", CHECK_INTERVAL_SECONDS)
    _proxy_display = f"[{LOCAL_PROXY_HOST}]" if ":" in LOCAL_PROXY_HOST else LOCAL_PROXY_HOST
    state["local_proxy"] = f"http://{_proxy_display}:{LOCAL_PROXY_PORT}"
    _proxy_user, _proxy_pass = proxy_server.get_proxy_credentials()
    state["proxy_auth_enabled"] = bool(_proxy_user is not None and _proxy_pass is not None)
    state["proxy_user"] = _proxy_user or ""
    state["proxy_host"] = LOCAL_PROXY_HOST
    state["proxy_mode"] = normalize_proxy_mode(load_ui_config().get("proxy_mode"))
    state.setdefault("last_fetch_status", "not_started")
    state.setdefault("last_check_message", "")
    state.setdefault("pending_node_id", "")
    state.setdefault("tunnel_ready", False)
    state.setdefault("proxy_ready", bool(state.get("proxy_ok", False)))
    state.setdefault("blacklisted_nodes", 0)
    state["app_version"] = APP_VERSION
    state["app_version_label"] = APP_VERSION_LABEL
    state["deployment_mode"] = DEPLOYMENT_MODE
    state["deployment_mode_label"] = DEPLOYMENT_MODE_LABEL
    
    # Pre-populate settings inputs in UI
    ui_cfg = load_ui_config()
    state["username"] = ui_cfg.get("username", "admin")
    state["port"] = ui_cfg.get("port", 8787)
    state["secret_path"] = ui_cfg.get("secret_path", "EJsW2EeBo9lY")
    state["password_set"] = bool(ui_cfg.get("password"))
    state["proxy_port"] = ui_cfg.get("proxy_port", 7928)
    state["routing_mode"] = ui_cfg.get("routing_mode", "auto")
    state["dispatch_mode"] = normalize_dispatch_mode(ui_cfg.get("dispatch_mode"), str(ui_cfg.get("routing_mode") or "auto"))
    state["is_auto_dispatch"] = is_auto_dispatch(ui_cfg)
    state["force_country"] = ui_cfg.get("force_country", "")
    state["routing_ip_type"] = ui_cfg.get("routing_ip_type", "all")
    state["probe_concurrency"] = ui_cfg.get("probe_concurrency", 3)
    state["connection_enabled"] = ui_cfg.get("connection_enabled", True)
    state["fixed_node_id"] = ui_cfg.get("fixed_node_id", "")
    state["favorite_node_ids"] = ui_cfg.get("favorite_node_ids", [])
    state["discovery_countries"] = normalize_discovery_countries(ui_cfg.get("discovery_countries"))
    auto_check_enabled, effective_check_secs = effective_check_schedule(ui_cfg)
    state["auto_check_enabled"] = auto_check_enabled
    state["check_interval_minutes"] = bounded_int(ui_cfg.get("check_interval_minutes"), max(1, round(effective_check_secs / 60)), 1, 120)
    state["check_interval_seconds"] = effective_check_secs
    auto_fetch_enabled, effective_fetch_secs = effective_fetch_schedule(ui_cfg)
    state["auto_fetch_enabled"] = auto_fetch_enabled
    state["fetch_interval_minutes"] = bounded_int(ui_cfg.get("fetch_interval_minutes"), max(1, round(effective_fetch_secs / 60)), 1, 120)
    state["fetch_interval_seconds"] = effective_fetch_secs
    state["fav_fail_fallback"] = False
    with batch_test_lock:
        state["batch_test_running"] = bool(batch_test_status.get("running"))
        state["batch_test_done"] = int(batch_test_status.get("done") or 0)
        state["batch_test_total"] = int(batch_test_status.get("total") or 0)
        state["batch_test_message"] = str(batch_test_status.get("message") or "")
    
    return state

def safe_name(value: str) -> str:
    value = re.sub(r"[^A-Za-z0-9_.-]+", "_", value.strip())
    return value.strip("._") or "node"

def clear_active_connection_state(message: str) -> None:
    stop_active_openvpn()
    with lock:
        nodes = read_nodes()
        for item in nodes:
            item["active"] = False
        write_json(NODES_FILE, nodes)
    set_state(
        active_openvpn_node_id="",
        is_connecting=False,
        pending_node_id="",
        active_node_latency="无活动连接",
        proxy_ok=False,
        tunnel_ready=False,
        proxy_ready=False,
        proxy_ip="-",
        proxy_latency_ms=0,
        proxy_error=message,
        last_check_message=message,
    )

def parse_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0

def proxy_basic_auth_header(username: str, password: str) -> str:
    token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return f"Proxy-Authorization: Basic {token}\r\n"

def recv_exact_from_socket(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise RuntimeError("Unexpected EOF while reading proxy response")
        data += chunk
    return data

def read_http_response_head(sock: socket.socket, limit: int = 65536) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
        if len(data) > limit:
            raise RuntimeError("Proxy response header too large")
    if b"\r\n\r\n" not in data:
        raise RuntimeError("Incomplete HTTP proxy response header")
    return data

def socks5_address_bytes(host: str) -> tuple[int, bytes]:
    try:
        return 1, socket.inet_aton(host)
    except OSError:
        pass
    try:
        return 4, socket.inet_pton(socket.AF_INET6, host)
    except OSError:
        pass
    host_bytes = host.encode("idna")
    if len(host_bytes) > 255:
        raise RuntimeError("SOCKS5 target host name is too long")
    return 3, bytes([len(host_bytes)]) + host_bytes

def read_socks5_connect_reply(sock: socket.socket) -> None:
    header = recv_exact_from_socket(sock, 4)
    if header[0] != 5:
        raise RuntimeError("Invalid SOCKS5 reply version")
    atyp = header[3]
    if atyp == 1:
        recv_exact_from_socket(sock, 4)
    elif atyp == 3:
        domain_len = recv_exact_from_socket(sock, 1)[0]
        recv_exact_from_socket(sock, domain_len)
    elif atyp == 4:
        recv_exact_from_socket(sock, 16)
    else:
        raise RuntimeError(f"Invalid SOCKS5 reply address type: {atyp}")
    recv_exact_from_socket(sock, 2)
    if header[1] != 0:
        raise RuntimeError(f"SOCKS5 connection request rejected, code={header[1]}")

def format_host_port(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host and not host.startswith("[") else f"{host}:{port}"

def fetch_api_text_via_proxy(url: str, ptype: str, phost: str, pport: int, use_ssl_verify: bool = True) -> str:
    import socket
    import ssl
    import urllib.parse

    parsed = urllib.parse.urlsplit(url)
    domain = parsed.hostname or "www.vpngate.net"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    is_https = parsed.scheme == "https"
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    is_ipv6 = ":" in phost
    af = socket.AF_INET6 if is_ipv6 else socket.AF_INET
    s = None
    try:
        s = socket.socket(af, socket.SOCK_STREAM)
        s.settimeout(API_FETCH_TIMEOUT_SECONDS)
        s.connect((phost, pport))
        proxy_user, proxy_pass = vpn_utils.get_upstream_proxy_auth()
        if ptype == "socks":
            # SOCKS5 Handshake
            if proxy_user is not None:
                s.sendall(b"\x05\x02\x00\x02")
            else:
                s.sendall(b"\x05\x01\x00")
            resp = recv_exact_from_socket(s, 2)
            if len(resp) < 2 or resp[0] != 5:
                raise RuntimeError("SOCKS5 authentication failed or unsupported")
            if resp[1] == 2:
                if proxy_user is None:
                    raise RuntimeError("SOCKS5 proxy requires username/password authentication")
                user_bytes = proxy_user.encode("utf-8")
                pass_bytes = (proxy_pass or "").encode("utf-8")
                if len(user_bytes) > 255 or len(pass_bytes) > 255:
                    raise RuntimeError("SOCKS5 proxy credentials are too long")
                s.sendall(b"\x01" + bytes([len(user_bytes)]) + user_bytes + bytes([len(pass_bytes)]) + pass_bytes)
                auth_resp = recv_exact_from_socket(s, 2)
                if len(auth_resp) < 2 or auth_resp[1] != 0:
                    raise RuntimeError("SOCKS5 username/password authentication failed")
            elif resp[1] != 0:
                raise RuntimeError("SOCKS5 authentication method unsupported")
            # SOCKS5 Connect
            atyp, addr_bytes = socks5_address_bytes(domain)
            req = b"\x05\x01\x00" + bytes([atyp]) + addr_bytes + port.to_bytes(2, 'big')
            s.sendall(req)
            read_socks5_connect_reply(s)
            # If HTTPS, wrap socket with SSL
            if is_https:
                ctx = ssl.create_default_context() if use_ssl_verify else ssl._create_unverified_context()
                s = ctx.wrap_socket(s, server_hostname=domain)
        else: # http proxy
            if is_https:
                # HTTP CONNECT tunnel
                authority = format_host_port(domain, port)
                auth_header = proxy_basic_auth_header(proxy_user, proxy_pass or "") if proxy_user is not None else ""
                req_str = f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: Mozilla/5.0 vpngate-openvpn-manager/2.0\r\n{auth_header}Proxy-Connection: Keep-Alive\r\n\r\n"
                s.sendall(req_str.encode('ascii'))
                resp = read_http_response_head(s)
                status_line = resp.split(b"\r\n", 1)[0].decode("utf-8", errors="replace")
                status_parts = status_line.split()
                status_code = int(status_parts[1]) if len(status_parts) >= 2 and status_parts[1].isdigit() else 0
                if status_code != 200:
                    raise RuntimeError(f"HTTP CONNECT tunnel failed: {status_line}")
                # Wrap socket with SSL
                ctx = ssl.create_default_context() if use_ssl_verify else ssl._create_unverified_context()
                s = ctx.wrap_socket(s, server_hostname=domain)
            else:
                # Direct HTTP request through proxy: request URI must be absolute
                pass

        # Send HTTP GET request
        if ptype == "http" and not is_https:
            request_uri = url
        else:
            request_uri = path
            
        req_headers = (
            f"GET {request_uri} HTTP/1.1\r\n"
            f"Host: {domain}\r\n"
            f"User-Agent: Mozilla/5.0 vpngate-openvpn-manager/2.0\r\n"
            f"Accept: text/plain,*/*\r\n"
            f"{proxy_basic_auth_header(proxy_user, proxy_pass or '') if ptype == 'http' and not is_https and proxy_user is not None else ''}"
            f"Connection: close\r\n\r\n"
        )
        s.sendall(req_headers.encode('utf-8'))

        # Read response
        response_data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            response_data += chunk
            if len(response_data) > snapshot_utils.MAX_SNAPSHOT_BYTES + 65536:
                raise RuntimeError("API response exceeds the maximum allowed size")
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass

    # Parse HTTP response
    header_end = response_data.find(b"\r\n\r\n")
    if header_end == -1:
        raise RuntimeError("Invalid HTTP response format")
    
    headers_part = response_data[:header_end].decode('utf-8', errors='replace')
    body_part = response_data[header_end+4:]

    # Check for HTTP status code
    lines = headers_part.splitlines()
    if not lines:
        raise RuntimeError("Empty response headers")
    status_line = lines[0]
    status_parts = status_line.split()
    if len(status_parts) >= 2:
        try:
            status_code = int(status_parts[1])
            if status_code != 200:
                raise RuntimeError(f"HTTP Server returned status {status_code}: {status_line}")
        except ValueError:
            pass

    # Handle chunked transfer encoding
    is_chunked = False
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            if k.strip().lower() == "transfer-encoding" and "chunked" in v.lower():
                is_chunked = True
                break

    if is_chunked:
        decoded = b""
        idx = 0
        while idx < len(body_part):
            c_end = body_part.find(b"\r\n", idx)
            if c_end == -1:
                break
            chunk_size_str = body_part[idx:c_end].split(b";")[0].strip()
            try:
                chunk_size = int(chunk_size_str, 16)
            except ValueError:
                break
            if chunk_size == 0:
                break
            idx = c_end + 2
            decoded += body_part[idx : idx + chunk_size]
            idx += chunk_size + 2
        body_part = decoded

    return body_part.decode('utf-8', errors='replace')

def fetch_api_text(url: str | None = None, use_ssl_verify: bool = True) -> str:
    if url is None:
        url = API_URL
    
    ptype, phost, pport = vpn_utils.get_upstream_proxy()
    if ptype and phost and pport:
        try:
            print(f"[fetch_api_text] 监测到上游代理 ({ptype}://{phost}:{pport})，尝试通过代理获取 API...", flush=True)
            return fetch_api_text_via_proxy(url, ptype, phost, pport, use_ssl_verify)
        except Exception as e:
            print(f"[fetch_api_text] 通过代理获取 API 失败: {e}，尝试使用直连/默认系统代理...", flush=True)
            log_to_json("WARNING", "Main", f"使用代理 {ptype}://{phost}:{pport} 获取 API 失败: {e}")

    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"Mozilla/5.0 JindouYun/{APP_VERSION}",
            "Accept": "text/plain,*/*",
        },
    )
    def read_limited(response: Any) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = response.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > snapshot_utils.MAX_SNAPSHOT_BYTES:
                raise RuntimeError("API response exceeds the maximum allowed size")
            chunks.append(chunk)
        return b"".join(chunks)

    if url.startswith("https://") and not use_ssl_verify:
        import ssl
        ctx = ssl._create_unverified_context()
        with urllib.request.urlopen(request, timeout=API_FETCH_TIMEOUT_SECONDS, context=ctx) as response:
            return read_limited(response).decode("utf-8", errors="replace")
    else:
        with urllib.request.urlopen(request, timeout=API_FETCH_TIMEOUT_SECONDS) as response:
            return read_limited(response).decode("utf-8", errors="replace")

def fetch_api_text_with_deadline(
    url: str,
    use_ssl_verify: bool = True,
    deadline_seconds: int | None = None,
) -> str:
    deadline = deadline_seconds or API_SOURCE_DEADLINE_SECONDS
    result_queue: queue.Queue[tuple[bool, Any]] = queue.Queue(maxsize=1)

    def worker() -> None:
        try:
            result_queue.put((True, fetch_api_text(url, use_ssl_verify)))
        except BaseException as exc:
            result_queue.put((False, exc))

    threading.Thread(target=worker, daemon=True).start()
    try:
        ok, value = result_queue.get(timeout=deadline)
    except queue.Empty as exc:
        raise SourceDeadlineExceeded(f"节点源超过 {deadline} 秒总时限") from exc
    if ok:
        return str(value)
    raise value

def parse_release_version(value: Any) -> tuple[int, int, int]:
    match = re.search(r"(?i)(?:^|[^a-z0-9])v?(\d+)(?:\.(\d+))?(?:\.(\d+))?", str(value or "").strip())
    if not match:
        raise ValueError("GitHub Release 版本号格式无效")
    return tuple(int(part or 0) for part in match.groups())

def check_latest_release() -> dict[str, Any]:
    payload = json.loads(fetch_api_text(GITHUB_LATEST_RELEASE_API, True))
    if not isinstance(payload, dict):
        raise ValueError("GitHub Release API 返回格式无效")
    if payload.get("draft") or payload.get("prerelease"):
        raise ValueError("GitHub 最新版本不是正式版")

    latest_tag = str(payload.get("tag_name") or "").strip()
    latest_version = parse_release_version(latest_tag)
    current_version = parse_release_version(APP_VERSION)
    release_url = f"{GITHUB_REPOSITORY_URL}/releases/tag/{urllib.parse.quote(latest_tag, safe='')}"

    return {
        "ok": True,
        "current_version": APP_VERSION,
        "current_version_label": APP_VERSION_LABEL,
        "latest_version": ".".join(str(part) for part in latest_version),
        "latest_tag": latest_tag,
        "latest_name": str(payload.get("name") or latest_tag),
        "published_at": str(payload.get("published_at") or ""),
        "update_available": latest_version > current_version,
        "release_url": release_url,
        "main_branch_url": GITHUB_MAIN_BRANCH_URL,
        "deployment_mode": DEPLOYMENT_MODE,
        "deployment_mode_label": DEPLOYMENT_MODE_LABEL,
        "update_command": UPDATE_COMMAND,
    }

def is_certificate_verification_error(exc: BaseException) -> bool:
    import ssl

    current: BaseException | None = exc
    seen: set[int] = set()
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, ssl.SSLCertVerificationError):
            return True
        reason = getattr(current, "reason", None)
        cause = getattr(current, "__cause__", None)
        current = reason if isinstance(reason, BaseException) else cause
    return False

def parse_vpngate_rows(text: str) -> list[dict[str, str]]:
    return snapshot_utils.parse_and_validate_snapshot(text, max_rows=MAX_SCAN_ROWS)

def decode_config(encoded: str) -> str:
    return snapshot_utils.decode_config(encoded)

def load_blacklist() -> dict[str, dict[str, Any]]:
    now = time.time()
    raw = read_json(BLACKLIST_FILE, {})
    if not isinstance(raw, dict):
        return {}
    cleaned: dict[str, dict[str, Any]] = {}
    changed = False
    for key, entry in raw.items():
        if not isinstance(entry, dict):
            changed = True
            continue
        until = float(entry.get("until", 0) or 0)
        if until and until > now:
            cleaned[str(key)] = entry
        else:
            changed = True
    if changed:
        write_json(BLACKLIST_FILE, cleaned)
    return cleaned

def mark_blacklisted(node: dict[str, Any], message: str) -> None:
    node_id = str(node.get("id") or "").strip()
    if not node_id:
        return
    with lock:
        blacklist = load_blacklist()
        now = time.time()
        blacklist[node_id] = {
            "id": node_id,
            "ip": node.get("ip") or node.get("remote_host") or "",
            "country": node.get("country", ""),
            "reason": message,
            "marked_at": now,
            "until": now + INVALID_BACKOFF_SECONDS,
        }
        write_json(BLACKLIST_FILE, blacklist)

def _blacklist_entries_for_nodes(
    nodes_to_block: list[dict[str, Any]],
    reason_prefix: str = "节点不可用，合并去重后剔除",
) -> int:
    if not nodes_to_block:
        return 0
    with lock:
        blacklist = load_blacklist()
        now = time.time()
        added = 0
        for node in nodes_to_block:
            node_id = str(node.get("id") or "").strip()
            if not node_id:
                continue
            detail = str(node.get("probe_message") or "").strip()
            reason = f"{reason_prefix}: {detail}" if detail else reason_prefix
            blacklist[node_id] = {
                "id": node_id,
                "ip": node.get("ip") or node.get("remote_host") or "",
                "country": node.get("country", ""),
                "reason": reason[:300],
                "marked_at": now,
                "until": now + INVALID_BACKOFF_SECONDS,
            }
            added += 1
        if added:
            write_json(BLACKLIST_FILE, blacklist)
        return added

def _preserve_existing_node_metadata(
    target: dict[str, Any],
    previous: dict[str, Any],
    now: float,
    active_probing_ids: set[str] | None = None,
) -> None:
    for key in [
        "probe_status",
        "probe_message",
        "latency_ms",
        "probed_at",
        "purity",
        *IP_ENRICHMENT_FIELDS,
    ]:
        if key in previous and previous.get(key) not in (None, ""):
            target[key] = previous.get(key)
    status = str(target.get("probe_status") or "not_checked").lower()
    probed_at = float(target.get("probed_at", 0) or 0)
    if status == "testing" and (not active_probing_ids or target.get("id") not in active_probing_ids):
        target["probe_status"] = "not_checked"
        target["probe_message"] = ""
    elif status == "available" and (probed_at <= 0 or (now - probed_at > 600)):
        target["probe_status"] = "not_checked"
        target["probe_message"] = "待复测（上次探测已超10分钟）"

def merge_nodes_pool(
    current_nodes: list[dict[str, Any]],
    candidates: list[dict[str, Any]],
    active_node_id: str = "",
    discovery_countries: list[str] | None = None,
    favorite_ids: set[str] | None = None,
    blacklist: dict[str, dict[str, Any]] | None = None,
    active_probing_ids: set[str] | None = None,
    protected_node_ids: set[str] | None = None,
    now_ts: float | None = None,
    max_pool_size: int = MAX_NODE_POOL_SIZE,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    now = time.time() if now_ts is None else now_ts
    selected_countries = set(normalize_discovery_countries(discovery_countries or []))
    fav_set = favorite_ids or set()
    active_blacklist = blacklist if blacklist is not None else {}
    protected_set = set(protected_node_ids or ())
    if active_node_id:
        protected_set.add(active_node_id)

    active_node: dict[str, Any] | None = None
    protected_old_nodes: dict[str, dict[str, Any]] = {}
    unavailable_old_nodes: list[dict[str, Any]] = []
    unavailable_old_ids: set[str] = set()
    kept_old_by_id: dict[str, dict[str, Any]] = {}

    for prev in current_nodes:
        if not isinstance(prev, dict):
            continue
        nid = str(prev.get("id") or "").strip()
        if not nid:
            continue
        if active_node_id and nid == active_node_id:
            active_node = dict(prev)
            continue
        if nid in protected_set:
            protected_old_nodes[nid] = dict(prev)
            continue
        prev_status = str(prev.get("probe_status") or "not_checked").lower()
        if prev_status == "unavailable":
            unavailable_old_nodes.append(prev)
            unavailable_old_ids.add(nid)
            continue
        bl_entry = active_blacklist.get(nid)
        if bl_entry and float(bl_entry.get("until", 0) or 0) > now:
            continue
        if selected_countries:
            code = str(prev.get("country_short") or "").strip().upper()
            if code not in selected_countries:
                continue
        kept_copy = dict(prev)
        _preserve_existing_node_metadata(kept_copy, prev, now, active_probing_ids)
        kept_old_by_id[nid] = kept_copy

    merged_by_id: dict[str, dict[str, Any]] = {}
    if active_node:
        merged_by_id[str(active_node["id"])] = active_node
    for pid, pnode in protected_old_nodes.items():
        if pid not in merged_by_id:
            merged_by_id[pid] = pnode

    added_count = 0
    updated_count = 0
    pruned_duplicate_ids: set[str] = set(unavailable_old_ids)

    for cand in candidates:
        if not isinstance(cand, dict):
            continue
        cid = str(cand.get("id") or "").strip()
        if not cid:
            continue
        if active_node_id and cid == active_node_id and active_node:
            for meta_key in ("score", "ping", "speed", "sessions", "uptime_ms", "fetched_at", "config_text"):
                if cand.get(meta_key) not in (None, ""):
                    active_node[meta_key] = cand.get(meta_key)
            continue
        if cid in protected_set:
            continue
        if cid in unavailable_old_ids:
            pruned_duplicate_ids.add(cid)
            continue
        bl_entry = active_blacklist.get(cid)
        if bl_entry and float(bl_entry.get("until", 0) or 0) > now:
            continue
        if selected_countries:
            cand_code = str(cand.get("country_short") or "").strip().upper()
            if cand_code not in selected_countries:
                continue
        if cid in kept_old_by_id:
            previous = kept_old_by_id.pop(cid)
            merged_cand = dict(cand)
            _preserve_existing_node_metadata(merged_cand, previous, now, active_probing_ids)
            merged_by_id[cid] = merged_cand
            updated_count += 1
        elif cid not in merged_by_id:
            merged_by_id[cid] = dict(cand)
            added_count += 1

    kept_only_count = 0
    for oid, old_node in kept_old_by_id.items():
        if oid not in merged_by_id:
            merged_by_id[oid] = old_node
            kept_only_count += 1

    merged = [
        n for n in merged_by_id.values()
        if (n.get("id") in protected_set)
        or str(n.get("probe_status") or "not_checked").lower() != "unavailable"
    ]
    merged = sort_all_nodes(merged)
    if len(merged) > max_pool_size:
        def _retention_key(node: dict[str, Any]) -> tuple[int, int, int, float, int]:
            nid = str(node.get("id") or "")
            is_act = 0 if (nid in protected_set) or node.get("active") else 1
            is_avail = 0 if str(node.get("probe_status") or "").lower() == "available" else 1
            is_fav = 0 if nid in fav_set else 1
            fetched_at = float(node.get("fetched_at", 0) or 0)
            c_score = parse_int(node.get("composite_score"))
            return (is_act, is_avail, is_fav, -fetched_at, -c_score)
        merged.sort(key=_retention_key)
        merged = sort_all_nodes(merged[:max_pool_size])

    stats = {
        "added": added_count,
        "updated": updated_count,
        "kept": kept_only_count,
        "pruned_unavailable": len(pruned_duplicate_ids),
        "pruned_nodes": unavailable_old_nodes,
    }
    return merged, stats

def _sync_pool_config_files(merged_nodes: list[dict[str, Any]]) -> None:
    CONFIG_DIR.mkdir(exist_ok=True, parents=True)
    keep_filenames: set[str] = set()
    for node in merged_nodes:
        cfg_file = node.get("config_file")
        cfg_text = node.get("config_text")
        if not cfg_file:
            continue
        config_path = Path(cfg_file)
        keep_filenames.add(config_path.name)
        if cfg_text:
            try:
                existing_text = config_path.read_text(encoding="utf-8") if config_path.exists() else None
                if existing_text != cfg_text:
                    config_path.write_text(cfg_text, encoding="utf-8")
            except Exception:
                pass
    try:
        for existing in CONFIG_DIR.glob("*.ovpn"):
            if existing.name.startswith(".test_"):
                continue
            if existing.name not in keep_filenames:
                try:
                    existing.unlink()
                except OSError:
                    pass
    except OSError:
        pass

def row_to_node(row: dict[str, str], config_text: str) -> dict[str, Any]:
    ip = row.get("IP", "")
    country_short = row.get("CountryShort", "")
    remote_host, remote_port, proto = vpn_utils.parse_remote(config_text, ip)
    node_id = safe_name("_".join([country_short or "XX", ip or remote_host, str(remote_port), proto]))
    config_path = CONFIG_DIR / f"{node_id}.ovpn"
    
    country_long = row.get("CountryLong", "")
    country_zh = vpn_utils.COUNTRY_TRANSLATIONS.get(country_long, vpn_utils.COUNTRY_TRANSLATIONS.get(country_long.strip(), country_long))
    return {
        "id": node_id,
        "country": country_zh,
        "country_short": country_short,
        "host_name": row.get("HostName", ""),
        "ip": ip,
        "score": parse_int(row.get("Score")),
        "ping": parse_int(row.get("Ping")),
        "speed": parse_int(row.get("Speed")),
        "sessions": parse_int(row.get("NumVpnSessions")),
        # VPNGate-reported continuous uptime of the volunteer server (ms).
        # Longer-lived nodes are far less likely to vanish mid-session, so
        # this feeds both the panel's 存活 column and node selection order.
        "uptime_ms": parse_int(row.get("Uptime")),
        "owner": "",
        "asn": "",
        "as_name": "",
        "location": "",
        "ip_type": "",
        "quality": "",
        "latency_ms": 0,
        "config_file": str(config_path),
        "config_text": config_text,
        "proto": proto,
        "remote_host": remote_host,
        "remote_port": remote_port,
        "fetched_at": time.time(),
        "probe_status": "not_checked",
        "probe_message": "",
        "probed_at": 0,
    }

def api_network_sources() -> list[tuple[str, str]]:
    configured = [
        ("official_https", API_HTTPS_URL),
        ("official_http", API_HTTP_URL),
        ("github_pages_https", MIRROR_HTTPS_URL),
        ("github_pages_http_redirect_https", MIRROR_HTTP_URL),
    ]
    sources: list[tuple[str, str]] = []
    seen: set[str] = set()
    for label, url in configured:
        normalized = str(url or "").strip()
        if not normalized or normalized in seen:
            continue
        if not normalized.startswith(("https://", "http://")):
            print(f"[配置警告] 忽略不支持的节点源 URL: {normalized}", flush=True)
            continue
        seen.add(normalized)
        sources.append((label, normalized))
    return sources

def read_snapshot_file(path: Path) -> str:
    size = path.stat().st_size
    if size <= 0 or size > snapshot_utils.MAX_SNAPSHOT_BYTES:
        raise ValueError(f"本地快照大小无效: {size}")
    return path.read_bytes().decode("utf-8", errors="strict")

def cache_api_snapshot(text: str, source: str) -> None:
    validated_rows = snapshot_utils.parse_and_validate_snapshot(text, max_rows=MAX_SCAN_ROWS)
    encoded = text.encode("utf-8")
    with lock:
        DATA_DIR.mkdir(exist_ok=True, parents=True)
        tmp = API_CACHE_FILE.with_suffix(API_CACHE_FILE.suffix + ".tmp")
        tmp.write_bytes(encoded)
        tmp.replace(API_CACHE_FILE)
        write_json(
            API_CACHE_META_FILE,
            {
                "source": source,
                "cached_at": time.time(),
                "row_count": len(validated_rows),
                "byte_count": len(encoded),
                "sha256": hashlib.sha256(encoded).hexdigest(),
            },
        )

def read_mirror_freshness() -> tuple[float, str]:
    if not MIRROR_META_URL:
        return 0.0, ""
    try:
        raw = fetch_api_text_with_deadline(MIRROR_META_URL, True, deadline_seconds=2)
        meta = json.loads(raw)
        generated_at = float(meta.get("generated_at", 0) or 0)
        if generated_at <= 0:
            return 0.0, ""
        age_seconds = max(0, int(time.time() - generated_at))
        if age_seconds < 3600:
            age_text = f"{max(1, age_seconds // 60)} 分钟"
        else:
            age_text = f"{age_seconds / 3600:.1f} 小时"
        return generated_at, f"镜像生成于 {age_text}前"
    except Exception as exc:
        print(f"[镜像元数据] 读取失败: {exc}", flush=True)
        return 0.0, "镜像生成时间未知"

def rows_to_candidates(
    rows: list[dict[str, str]],
    blacklist: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    seen_ips: set[str] = set()
    for row in rows[:MAX_SCAN_ROWS]:
        ip = row.get("IP", "")
        if not ip or ip in seen_ips:
            continue
        try:
            config_text = decode_config(row.get("OpenVPN_ConfigData_Base64", ""))
            snapshot_utils.validate_openvpn_config(config_text)
            node = row_to_node(row, config_text)
        except Exception as row_exc:
            print(f"[fetch_candidates] 跳过损坏或不安全的节点配置记录: {row_exc}", flush=True)
            log_to_json("WARNING", "Main", f"跳过损坏或不安全的节点配置记录: {row_exc}")
            continue
        entry = blacklist.get(node["id"])
        if entry and float(entry.get("until", 0) or 0) > time.time():
            continue
        candidates.append(node)
        seen_ips.add(ip)
    return candidates

def filter_candidates_by_discovery_countries(
    candidates: list[dict[str, Any]],
    country_codes: Any,
) -> list[dict[str, Any]]:
    selected = set(normalize_discovery_countries(country_codes))
    if not selected:
        return candidates
    return [
        candidate
        for candidate in candidates
        if str(candidate.get("country_short") or "").strip().upper() in selected
    ]

def summarize_available_countries(
    candidates: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Countries present in the UNFILTERED candidate list.

    The country dropdown must be built from this, not from the filtered node
    list: otherwise a discovery filter locks itself in, because only the
    already-filtered countries remain choosable.
    """
    grouped: dict[str, dict[str, Any]] = {}
    for node in candidates or []:
        code = str(node.get("country_short") or "").strip().upper()
        if not re.fullmatch(r"[A-Z]{2}", code):
            continue
        name = str(node.get("country") or code).strip() or code
        entry = grouped.setdefault(code, {"code": code, "name": name, "count": 0})
        entry["count"] += 1
    return [grouped[k] for k in sorted(grouped, key=lambda c: (grouped[c]["name"], c))]


def fetch_candidates() -> list[dict[str, Any]]:
    blacklist = load_blacklist()
    discovery_countries = normalize_discovery_countries(
        load_ui_config().get("discovery_countries")
    )
    last_err: Exception | None = None
    log_to_json("INFO", "Main", "开始按官方、GitHub Pages、本地缓存顺序拉取节点列表...")

    for source_name, url in api_network_sources():
        try:
            msg = f"尝试节点源 {source_name}: {url}"
            print(f"[fetch_candidates] {msg}", flush=True)
            log_to_json("INFO", "Main", msg)
            api_text = fetch_api_text_with_deadline(url, True)
            rows = parse_vpngate_rows(api_text)
            candidates = rows_to_candidates(rows, blacklist)
            if not candidates:
                raise ValueError("节点源通过格式校验，但没有未被屏蔽的候选节点")

            # Plain HTTP remains available for older machines, but never replaces
            # the last snapshot obtained through an authenticated HTTPS channel.
            if url.startswith("https://"):
                cache_api_snapshot(api_text, source_name)

            filtered_candidates = filter_candidates_by_discovery_countries(
                candidates,
                discovery_countries,
            )
            scope_message = (
                f"按国家范围 {', '.join(discovery_countries)} 筛选后保留 {len(filtered_candidates)} 个"
                if discovery_countries
                else f"保留全部 {len(filtered_candidates)} 个"
            )
            mirror_generated_at = 0.0
            mirror_freshness = ""
            if source_name.startswith("github_pages"):
                mirror_generated_at, mirror_freshness = read_mirror_freshness()
            source_note = f"，{mirror_freshness}" if mirror_freshness else ""

            set_state(
                last_fetch_at=time.time(),
                last_fetch_status="ok",
                last_fetch_source=source_name,
                last_fetch_message=(
                    f"从 {source_name} 成功获取 {len(candidates)} 个候选节点，{scope_message}{source_note}。"
                ),
                mirror_generated_at=mirror_generated_at,
                mirror_freshness=mirror_freshness,
                blacklisted_nodes=len(blacklist),
                available_countries=summarize_available_countries(candidates),
            )
            log_to_json(
                "INFO",
                "Main",
                f"节点源 {source_name} 获取成功，共 {len(candidates)} 个候选节点，{scope_message}",
            )
            return filtered_candidates
        except Exception as e:
            last_err = e
            print(f"[fetch_candidates] 节点源 {source_name} 失败: {e}", flush=True)
            log_to_json("WARNING", "Main", f"节点源 {source_name} 失败: {e}")

    local_sources = [("local_cache", API_CACHE_FILE)]
    if BUNDLED_SNAPSHOT_FILE != API_CACHE_FILE:
        local_sources.append(("bundled_initial", BUNDLED_SNAPSHOT_FILE))
    for source_name, path in local_sources:
        try:
            if not path.exists():
                continue
            api_text = read_snapshot_file(path)
            rows = parse_vpngate_rows(api_text)
            candidates = rows_to_candidates(rows, blacklist)
            if not candidates:
                raise ValueError("本地快照没有未被屏蔽的候选节点")
            if source_name == "bundled_initial" and not API_CACHE_FILE.exists():
                cache_api_snapshot(api_text, source_name)
            filtered_candidates = filter_candidates_by_discovery_countries(
                candidates,
                discovery_countries,
            )
            scope_message = (
                f"按国家范围 {', '.join(discovery_countries)} 筛选后保留 {len(filtered_candidates)} 个"
                if discovery_countries
                else f"保留全部 {len(filtered_candidates)} 个"
            )
            set_state(
                last_fetch_at=time.time(),
                last_fetch_status="cached",
                last_fetch_source=source_name,
                last_fetch_message=(
                    f"网络节点源不可用，已载入 {source_name} 的 {len(candidates)} 个候选节点，"
                    f"{scope_message}。"
                ),
                blacklisted_nodes=len(blacklist),
                available_countries=summarize_available_countries(candidates),
            )
            log_to_json(
                "WARNING",
                "Main",
                f"网络节点源不可用，使用 {source_name}，共 {len(candidates)} 个候选节点，{scope_message}",
            )
            return filtered_candidates
        except Exception as e:
            last_err = e
            print(f"[fetch_candidates] 本地节点源 {source_name} 失败: {e}", flush=True)
            log_to_json("WARNING", "Main", f"本地节点源 {source_name} 失败: {e}")

    err_code, diag_msg = vpn_utils.diagnose_api_failure(API_URL)
    full_err_msg = f"所有节点源和本地缓存均失败: {last_err} | 诊断结果: {diag_msg}"
    print(f"[错误代码 {err_code}] {full_err_msg}", flush=True)
    log_to_json("ERROR", "Main", f"[错误代码 {err_code}] {full_err_msg}")
    set_state(
        last_fetch_status="error",
        last_fetch_error_code=err_code,
        last_fetch_source="",
        last_fetch_message=diag_msg,
    )
    if last_err:
        raise RuntimeError(diag_msg) from last_err
    raise RuntimeError(diag_msg)

def cached_nodes() -> list[dict[str, Any]]:
    return read_nodes()

_openvpn_version = None

def split_openvpn_command() -> list[str]:
    try:
        return shlex.split(OPENVPN_CMD, posix=(os.name != "nt")) or ["openvpn"]
    except ValueError as exc:
        raise RuntimeError(f"OPENVPN_CMD 配置无法解析: {exc}") from exc

def get_openvpn_version() -> float:
    global _openvpn_version
    if _openvpn_version is not None:
        return _openvpn_version
    try:
        cmd = split_openvpn_command()
        res = subprocess.run(cmd + ["--version"], capture_output=True, text=True, timeout=2)
        match = re.search(r"OpenVPN\s+(\d+\.\d+)", res.stdout or res.stderr)
        if match:
            _openvpn_version = float(match.group(1))
            return _openvpn_version
    except Exception:
        pass
    _openvpn_version = 2.4
    return _openvpn_version

def openvpn_command(config_file: str, route_nopull: bool, dev: str = "tun0", probe_mode: bool = False) -> list[str]:
    command = split_openvpn_command()
    command.extend(
        [
            "--config",
            config_file,
            "--dev",
            dev,
            "--dev-type",
            "tun",
            "--pull-filter",
            "ignore",
            "route-ipv6",
            "--pull-filter",
            "ignore",
            "ifconfig-ipv6",
            "--auth-user-pass",
            str(AUTH_FILE),
            "--auth-nocache",
            "--remote-cert-tls",
            "server",
        ]
    )
    if probe_mode:
        command.extend(
            [
                "--route-delay",
                "0",
                "--connect-retry",
                "1",
                "1",
                "--connect-retry-max",
                "1",
                "--connect-timeout",
                "5",
                "--hand-window",
                "8",
                "--resolv-retry",
                "1",
            ]
        )
    else:
        command.extend(
            [
                "--route-delay",
                "2",
                "--connect-retry-max",
                "1",
                "--connect-timeout",
                "15",
            ]
        )
    
    version = get_openvpn_version()
    if version >= 2.5:
        command.extend(["--data-ciphers", "AES-128-CBC:AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"])
    else:
        command.extend(["--ncp-ciphers", "AES-128-CBC:AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"])

    command.extend(["--verb", "3"])
    
    if os.path.exists("/etc/ssl/certs"):
        command.extend(["--capath", "/etc/ssl/certs"])
    
    try:
        content = Path(config_file).read_text(encoding="utf-8", errors="replace")
        if vpn_utils.is_config_tcp(content):
            ptype, host, port = vpn_utils.get_upstream_proxy()
            auth_file = upstream_proxy_auth_file()
            if ptype == "socks" and host and port:
                command.extend(["--socks-proxy", host, str(port)])
                if auth_file:
                    command.append(auth_file)
            elif ptype == "http" and host and port:
                command.extend(["--http-proxy", host, str(port)])
                if auth_file:
                    command.append(auth_file)
    except Exception:
        pass
        
    if route_nopull:
        command.append("--route-nopull")
    return command

def stop_process(process: subprocess.Popen[str] | None, wait_timeout: float = 8.0) -> None:
    if process is None or process.poll() is not None:
        return
    try:
        process.terminate()
    except OSError:
        return
    try:
        process.wait(timeout=wait_timeout)
    except subprocess.TimeoutExpired:
        try:
            process.kill()
            process.wait(timeout=1.0)
        except (OSError, subprocess.TimeoutExpired):
            pass

def begin_connection_attempt() -> tuple[int, threading.Event]:
    global connection_epoch, active_connection_cancel_event, is_connecting
    if not connection_attempt_lock.acquire(blocking=False):
        raise RuntimeError("当前已有连接切换任务正在运行，请稍后再试")

    cancel_event = threading.Event()
    with lock:
        if is_connecting:
            connection_attempt_lock.release()
            raise RuntimeError("当前已有连接或节点检测任务正在运行，请稍后再试")
        connection_epoch += 1
        token = connection_epoch
        active_connection_cancel_event = cancel_event
        is_connecting = True
    return token, cancel_event

def connection_attempt_is_current(token: int, cancel_event: threading.Event) -> bool:
    with lock:
        return token == connection_epoch and not cancel_event.is_set()

def finish_connection_attempt(token: int, cancel_event: threading.Event) -> None:
    global active_connection_cancel_event, is_connecting
    with lock:
        if active_connection_cancel_event is cancel_event:
            active_connection_cancel_event = None
        if token == connection_epoch:
            is_connecting = False
    connection_attempt_lock.release()

def cancel_pending_connection_attempt() -> None:
    global connection_epoch, pending_openvpn_process, is_connecting
    pending = None
    with lock:
        if active_connection_cancel_event is None:
            return
        connection_epoch += 1
        active_connection_cancel_event.set()
        pending = pending_openvpn_process
        pending_openvpn_process = None
        is_connecting = False
    stop_process(pending)

def kill_existing_openvpn_processes() -> None:
    if not sys.platform.startswith("linux"):
        return
    try:
        own_markers = [
            str(DATA_DIR),
            str(CONFIG_DIR),
            str(AUTH_FILE),
            str(UPSTREAM_PROXY_AUTH_FILE),
        ]
        killed_pids: list[int] = []
        proc_root = Path("/proc")
        if not proc_root.exists():
            return
        for proc_dir in proc_root.iterdir():
            if not proc_dir.name.isdigit():
                continue
            pid = int(proc_dir.name)
            if pid == os.getpid():
                continue
            try:
                raw = (proc_dir / "cmdline").read_bytes()
            except OSError:
                continue
            if not raw:
                continue
            args = [part.decode("utf-8", errors="replace") for part in raw.split(b"\0") if part]
            if not args:
                continue
            cmdline = " ".join(args)
            executable = Path(args[0]).name.lower()
            if "openvpn" not in executable and "openvpn" not in cmdline.lower():
                continue
            if any(marker and marker in cmdline for marker in own_markers):
                try:
                    os.kill(pid, signal.SIGTERM)
                    killed_pids.append(pid)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    print(f"[Cleanup] No permission to terminate OpenVPN PID {pid}", flush=True)
        if killed_pids:
            time.sleep(0.5)
            for pid in killed_pids:
                try:
                    raw = (proc_root / str(pid) / "cmdline").read_bytes()
                    cmdline = " ".join(part.decode("utf-8", errors="replace") for part in raw.split(b"\0") if part)
                    if any(marker and marker in cmdline for marker in own_markers):
                        os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except (OSError, PermissionError):
                    pass
            print(f"[Cleanup] Terminated JindouYun OpenVPN processes: {killed_pids}", flush=True)
    except Exception as e:
        print(f"[Cleanup Error] Failed to kill existing OpenVPN processes: {e}", flush=True)

def update_handshake_status(line_lower: str) -> None:
    status_map = {
        "resolving": ("解析域名", "正在解析服务器域名与 IP 地址..."),
        "udp link local": ("物理连接", "已创建本地套接字，开始尝试发送数据包..."),
        "tcp link local": ("物理连接", "已创建本地套接字，开始尝试发送数据包..."),
        "tls: initial packet": ("证书握手", "已成功发送首包，正在与远程服务器建立 TLS 安全通道..."),
        "verify ok": ("证书校验", "服务器证书校验成功，正在进行身份验证..."),
        "peer connection initiated": ("协商加密", "控制通道已建立，已初始化与服务器的加密对等连接..."),
        "push_request": ("请求配置", "正在向服务器发送 PUSH_REQUEST 请求配置参数与 IP 分配..."),
        "push_reply": ("应用配置", "已接收服务器 PUSH_REPLY，获取到 IP 分配，正在准备配置网卡..."),
        "tun/tap device": ("创建网卡", "正在创建虚拟通道并打开 TUN 虚拟网卡设备..."),
        "do_ifconfig": ("网卡配置", "正在为虚拟网卡配置 IP 地址及相关网络属性..."),
    }
    for key, (short_status, detailed_desc) in status_map.items():
        if key in line_lower:
            set_state(active_node_latency=short_status, last_check_message=detailed_desc)
            break

def run_openvpn_until_ready(
    config_file: str,
    keep_alive: bool,
    route_nopull: bool,
    timeout: int | None = None,
    dev: str = "tun0",
    cancel_event: threading.Event | None = None,
    track_pending: bool = False,
) -> tuple[bool, str, subprocess.Popen[str] | None]:
    global pending_openvpn_process
    probe_mode = not keep_alive
    limit = timeout if timeout is not None else (OPENVPN_PROBE_TIMEOUT_SECONDS if probe_mode else OPENVPN_TEST_TIMEOUT_SECONDS)
    try:
        try:
            cmd = openvpn_command(config_file, route_nopull, dev, probe_mode=probe_mode)
        except TypeError:
            cmd = openvpn_command(config_file, route_nopull, dev)
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=str(ROOT_DIR),
        )
    except FileNotFoundError:
        return False, "[错误代码 2001] [ERR_OVPN_CMD_NOT_FOUND] 未找到 openvpn 命令。原因: 系统未安装 openvpn，或 PATH 环境变量不正确。", None
    except OSError as exc:
        return False, f"[错误代码 2002] [ERR_OVPN_START_FAILED] openvpn 启动失败: {exc}。原因: 系统权限不足或配置冲突。", None

    if track_pending:
        with lock:
            if cancel_event is not None and cancel_event.is_set():
                stop_process(process)
                return False, "连接操作已取消", None
            pending_openvpn_process = process

    lines: queue.Queue[str | None] = queue.Queue()
    startup_done = [False]
    openvpn_logs: list[str] = []

    def reader() -> None:
        assert process.stdout is not None
        for line in process.stdout:
            line_str = line.rstrip()
            if not startup_done[0]:
                openvpn_logs.append(line_str)
                lines.put(line_str)
            else:
                if keep_alive:
                    print(f"[OpenVPN] {line_str}", flush=True)
                    level = "INFO"
                    line_lower = line_str.lower()
                    if "error" in line_lower or "failed" in line_lower or "cannot" in line_lower or "fatal" in line_lower or "permission denied" in line_lower:
                        level = "ERROR"
                    elif "warning" in line_lower or "warn" in line_lower or "deprecated" in line_lower:
                        level = "WARNING"
                    log_to_json(level, "VPN", f"[OpenVPN] {line_str}")
        if not startup_done[0]:
            lines.put(None)

    threading.Thread(target=reader, daemon=True).start()
    started = time.time()
    tail: list[str] = []
    ok = False
    cancelled = False
    message = "OpenVPN did not complete initialization."
    while time.time() - started < limit:
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            message = "连接操作已取消"
            break
        try:
            line = lines.get(timeout=0.5)
        except queue.Empty:
            if process.poll() is not None:
                break
            continue
        if line is None:
            break
        if line:
            tail.append(line)
            tail = tail[-50:]
            if keep_alive:
                print(f"[OpenVPN] {line}", flush=True)
        lower = line.lower()
        if keep_alive:
            update_handshake_status(lower)
        if "initialization sequence completed" in lower:
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                message = "连接操作已取消"
            else:
                ok = True
                message = f"OpenVPN connected in {int((time.time() - started) * 1000)} ms."
            break
        if "auth_failed" in lower or "authentication failed" in lower:
            message = "AUTH_FAILED"
            break
        if "cannot ioctl" in lower or "fatal error" in lower:
            message = line[-220:]
            break
        if probe_mode and any(
            err_tok in lower
            for err_tok in (
                "connection refused",
                "network is unreachable",
                "no route to host",
                "tls key negotiation failed",
                "tls handshake failed",
                "cannot resolve host address",
            )
        ):
            message = line[-220:]
            break
    else:
        message = f"OpenVPN timeout after {limit}s."

    # Bulk write accumulated startup logs
    for line_str in openvpn_logs:
        level = "INFO"
        line_lower = line_str.lower()
        if "error" in line_lower or "failed" in line_lower or "cannot" in line_lower or "fatal" in line_lower or "permission denied" in line_lower:
            level = "ERROR"
        elif "warning" in line_lower or "warn" in line_lower or "deprecated" in line_lower:
            level = "WARNING"
        log_to_json(level, "VPN", f"[OpenVPN] {line_str}")

    if not ok and not cancelled:
        err_code, diag_msg = vpn_utils.diagnose_openvpn_failure(tail)
        message = f"[错误代码 {err_code}] {diag_msg} (原始日志尾部: {tail[-1][-100:] if tail else '无'})"
    startup_done[0] = True
    if not keep_alive or not ok:
        stop_wait = 2.0 if probe_mode else 8.0
        try:
            stop_process(process, wait_timeout=stop_wait)
        except TypeError:
            stop_process(process)
        process = None
    if track_pending:
        with lock:
            if pending_openvpn_process is process or pending_openvpn_process is not None and pending_openvpn_process.poll() is not None:
                pending_openvpn_process = None
    return ok, message, process


def setup_policy_routing(interface: str = "tun0") -> bool:
    try:
        subprocess.run(["ip", "rule", "del", "table", "100"], capture_output=True, timeout=2)
    except Exception:
        pass
    try:
        subprocess.run(["ip", "route", "flush", "table", "100"], capture_output=True, timeout=2)
    except Exception:
        pass
    
    success = False
    for attempt in range(1, 4):
        try:
            subprocess.run(["ip", "route", "add", "default", "dev", interface, "table", "100"], check=True, timeout=2)
            subprocess.run(["ip", "rule", "add", "oif", interface, "table", "100"], check=True, timeout=2)
            # 配置反向路径过滤 rp_filter 为 loose 模式 (2)，防止回包被内核静默丢弃
            for proc_path in ["all", "default", interface]:
                try:
                    subprocess.run(["sysctl", "-w", f"net.ipv4.conf.{proc_path}.rp_filter=2"], capture_output=True, timeout=2)
                except Exception:
                    pass
            print(f"[policy_routing] Enabled policy routing for interface {interface} (attempt {attempt} success)", flush=True)
            success = True
            break
        except Exception as e:
            print(f"[policy_routing] Attempt {attempt} failed to enable policy routing: {e}", flush=True)
            time.sleep(1)
            
    if not success:
        print("[路由配置失败] [错误代码 3003] [ERR_ROUTE_TABLE_ADD_FAILED] 策略路由配置失败。原因: 无法向路由表 100 添加默认路由，这可能会导致通过 VPN 接口的出站路由无法正常解析。请检查系统是否支持策略路由、iproute2 工具是否完整，以及是否具有 root 权限。", flush=True)
        log_to_json("ERROR", "Routing", "[错误代码 3003] [ERR_ROUTE_TABLE_ADD_FAILED] 策略路由配置失败。原因: 无法向路由表 100 添加默认路由")
    return success

def cleanup_policy_routing() -> None:
    try:
        subprocess.run(["ip", "rule", "del", "table", "100"], capture_output=True, timeout=2)
        subprocess.run(["ip", "route", "flush", "table", "100"], capture_output=True, timeout=2)
        print("[policy_routing] Cleared policy routing table 100", flush=True)
    except Exception:
        pass

def stop_active_openvpn() -> None:
    global active_openvpn_process, active_openvpn_node_id
    with lock:
        proc = active_openvpn_process
        active_openvpn_process = None
        node_id = active_openvpn_node_id
        active_openvpn_node_id = ""
        config_to_delete = None
        if node_id:
            nodes = read_nodes()
            node = next((item for item in nodes if item.get("id") == node_id), None)
            if node:
                config_to_delete = node.get("config_file")

    cleanup_policy_routing()
    if proc is not None:
        stop_process(proc)

    if config_to_delete:
        try:
            path = Path(config_to_delete)
            if path.exists():
                path.unlink()
        except Exception:
            pass

def active_openvpn_running() -> bool:
    return active_openvpn_process is not None and active_openvpn_process.poll() is None

def connection_ready_for_ui(state: dict[str, Any] | None = None) -> bool:
    current = get_state() if state is None else state
    return bool(
        active_openvpn_node_id
        and active_openvpn_running()
        and current.get("tunnel_ready")
        and current.get("proxy_ready")
        and current.get("proxy_ok")
        and not current.get("is_connecting")
    )

def compute_node_composite_score(node: dict[str, Any], purity_cache: dict[str, Any] | None = None) -> int:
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
            cache = purity_cache if purity_cache is not None else load_purity_cache()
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

def sort_all_nodes(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    purity_cache = load_purity_cache()
    for n in nodes:
        n["composite_score"] = compute_node_composite_score(n, purity_cache=purity_cache)

    available_nodes = sorted(
        [n for n in nodes if n.get("probe_status") == "available" or n.get("active")],
        key=lambda n: (
            0 if n.get("active") else 1,
            -n.get("composite_score", 0),
            parse_int(n.get("latency_ms")) or 999999,
            -parse_int(n.get("score")),
        )
    )
    untested_nodes = sorted(
        [n for n in nodes if n.get("probe_status") in ("not_checked", "testing") and not n.get("active")],
        key=lambda n: (
            -n.get("composite_score", 0),
            -parse_int(n.get("score")),
            parse_int(n.get("ping")),
        )
    )
    unavailable_nodes = sorted(
        [n for n in nodes if n.get("probe_status") == "unavailable" and not n.get("active")],
        key=lambda n: (
            -n.get("composite_score", 0),
            -parse_int(n.get("score")),
            -float(n.get("probed_at", 0)),
        )
    )
    return available_nodes + untested_nodes + unavailable_nodes

def enrich_stored_nodes() -> int:
    """Enrich every listed IP, then merge only metadata into the latest state."""
    with lock:
        snapshot = read_nodes()
    if not snapshot:
        return 0

    vpn_utils.enrich_ip_info(snapshot)
    enriched_by_id = {
        str(node.get("id") or ""): node
        for node in snapshot
        if node.get("id") and node.get("ip_type")
    }
    if not enriched_by_id:
        return 0

    changed = 0
    with lock:
        current_nodes = read_nodes()
        for current in current_nodes:
            enriched = enriched_by_id.get(str(current.get("id") or ""))
            if not enriched:
                continue
            for field in IP_ENRICHMENT_FIELDS:
                new_value = enriched.get(field, "")
                if current.get(field, "") != new_value:
                    current[field] = new_value
                    changed += 1
        if changed:
            write_json(NODES_FILE, sort_all_nodes(current_nodes))
    return changed

def ip_enrichment_loop() -> None:
    while True:
        nodes_exist = bool(read_nodes())
        if nodes_exist:
            try:
                enrich_stored_nodes()
            except Exception as exc:
                print(f"[IP 类型] 后台批量识别失败: {exc}", flush=True)
                log_to_json("WARNING", "Main", f"后台批量识别 IP 类型失败: {exc}")
        ip_enrichment_wakeup.wait(300 if nodes_exist else 5)
        ip_enrichment_wakeup.clear()

def apply_routing_filters(
    nodes: list[dict[str, Any]],
    ui_cfg: dict[str, Any],
    include_unknown_ip_type: bool = False,
) -> list[dict[str, Any]]:
    candidates = list(nodes)
    routing_mode = ui_cfg.get("routing_mode", "auto")
    target_country = ui_cfg.get("force_country", "")

    if routing_mode == "fixed_region" and target_country:
        candidates = [
            n for n in candidates
            if country_matches(n.get("country"), target_country, n.get("country_short"))
        ]
    elif routing_mode == "favorites":
        fav_ids = set(ui_cfg.get("favorite_node_ids", []))
        candidates = [n for n in candidates if n.get("id") in fav_ids]

    routing_ip_type = ui_cfg.get("routing_ip_type", "all")
    if routing_ip_type == "residential":
        candidates = [
            n for n in candidates
            if (
                n.get("ip_type") in ("residential", "mobile")
                and n.get("ip_type_confidence") in ("medium", "high")
            )
            or (include_unknown_ip_type and not n.get("ip_type"))
        ]
    elif routing_ip_type == "hosting":
        candidates = [
            n for n in candidates
            if n.get("ip_type") == "hosting"
            or (include_unknown_ip_type and not n.get("ip_type"))
        ]

    return candidates

def normalized_country_name(country: Any) -> str:
    value = str(country or "").strip()
    return vpn_utils.COUNTRY_TRANSLATIONS.get(value, value)

def normalize_routing_country(value: Any, nodes: list[dict[str, Any]] | None = None) -> str:
    target = str(value or "").strip()
    if not target:
        return ""
    upper = target.upper()
    if re.fullmatch(r"[A-Z]{2}", upper):
        return upper
    normalized_target = normalized_country_name(target).casefold()
    for node in nodes if nodes is not None else read_nodes():
        code = str(node.get("country_short") or "").strip().upper()
        if not re.fullmatch(r"[A-Z]{2}", code):
            continue
        if normalized_country_name(node.get("country")).casefold() == normalized_target:
            return code
    return target

def country_matches(
    node_country: Any,
    target_country: Any,
    node_country_short: Any = "",
) -> bool:
    target = str(target_country or "").strip()
    if not target:
        return False
    target_upper = target.upper()
    if re.fullmatch(r"[A-Z]{2}", target_upper):
        return str(node_country_short or "").strip().upper() == target_upper
    return normalized_country_name(node_country).casefold() == normalized_country_name(target).casefold()

def probe_priority_key(node: dict[str, Any]) -> tuple[int, int, int, int]:
    ping = parse_int(node.get("ping")) or 999999
    return (
        ping,
        -parse_int(node.get("score")),
        -parse_int(node.get("speed")),
        parse_int(node.get("sessions")),
    )

def current_fixed_node_id(ui_cfg: dict[str, Any]) -> str:
    if active_openvpn_node_id:
        return active_openvpn_node_id
    nodes = read_nodes()
    active_node = next((n for n in nodes if n.get("active") and n.get("id")), None)
    if active_node:
        return str(active_node.get("id") or "")
    return str(ui_cfg.get("fixed_node_id") or "").strip()

def validate_node_allowed_by_routing(node: dict[str, Any], ui_cfg: dict[str, Any]) -> None:
    routing_mode = ui_cfg.get("routing_mode", "auto")
    node_id = str(node.get("id") or "")

    if routing_mode == "fixed_region":
        target_country = ui_cfg.get("force_country", "")
        if target_country and not country_matches(node.get("country"), target_country, node.get("country_short")):
            raise RuntimeError(f"当前已锁定国家【{target_country}】，不能连接其他国家节点")
    elif routing_mode == "favorites":
        fav_ids = set(ui_cfg.get("favorite_node_ids", []))
        if node_id not in fav_ids:
            raise RuntimeError("当前处于仅用收藏模式，不能连接未收藏节点")

    routing_ip_type = ui_cfg.get("routing_ip_type", "all")
    node_ip_type = node.get("ip_type")
    if routing_ip_type == "residential" and node_ip_type not in ("residential", "mobile"):
        raise RuntimeError("当前已锁定住宅 IP 出站，不能连接非住宅节点")
    if routing_ip_type == "hosting" and node_ip_type != "hosting":
        raise RuntimeError("当前已锁定机房 IP 出站，不能连接非机房节点")

def enforce_active_node_allowed_by_routing(ui_cfg: dict[str, Any], reason: str = "路由规则已更新") -> str | None:
    active_id = active_openvpn_node_id
    if not active_id:
        return None

    nodes = read_nodes()
    active_node = next((item for item in nodes if item.get("id") == active_id), None)
    if not active_node:
        clear_active_connection_state(f"{reason}，当前活动节点已不在节点列表中，已断开连接")
        return "当前活动节点已不在节点列表中，已断开连接"

    try:
        validate_node_allowed_by_routing(active_node, ui_cfg)
        return None
    except Exception as exc:
        msg = f"{reason}，当前活动节点 {active_id} 不符合新规则，已断开连接: {exc}"
        print(f"[路由规则] {msg}", flush=True)
        log_to_json("WARNING", "Routing", msg)
        stop_active_openvpn()
        with lock:
            nodes = read_nodes()
            for item in nodes:
                item["active"] = False
            write_json(NODES_FILE, nodes)
        set_state(
            active_openvpn_node_id="",
            active_node_latency="无活动连接",
            proxy_ok=False,
            proxy_ip="-",
            proxy_latency_ms=0,
            proxy_error=msg,
            last_check_message=msg,
        )

        if ui_cfg.get("connection_enabled", True) and ui_cfg.get("routing_mode") != "fixed_ip":
            threading.Thread(target=auto_switch_node, daemon=True).start()
        return msg

def reconnect_fixed_node_if_needed(ui_cfg: dict[str, Any]) -> bool:
    if ui_cfg.get("routing_mode") != "fixed_ip" or active_openvpn_running():
        return False
    with lock:
        if is_connecting:
            return False
    target_id = current_fixed_node_id(ui_cfg)
    if not target_id:
        return False
    nodes = read_nodes()
    if not any(n.get("id") == target_id for n in nodes):
        return False

    print(f"[维护线程] 固定 IP 模式下 OpenVPN 未运行，正在重新拉起同一节点: {target_id}", flush=True)
    try:
        connect_node(target_id)
        return active_openvpn_running()
    except Exception as e:
        print(f"[维护线程] 重新拉起固定节点 {target_id} 失败: {e}", flush=True)
        return False

def probe_concurrency_limit() -> int:
    """Effective background-probe budget (connect_budget).

    Reads the panel setting ``probe_concurrency`` from ui_auth.json on
    every call so a settings change takes effect immediately, including
    for probes that are already queued.  Defaults to 3; values outside
    1..10 fall back to the default (``bounded_int`` semantics).
    """
    try:
        value = load_ui_config().get("probe_concurrency")
    except Exception:
        value = None
    return bounded_int(value, 3, 1, 10)


class ProbeBudget:
    """Shared concurrency budget for probe dials (connect_budget).

    At most ``probe_concurrency_limit()`` probe dials may run at the
    same time across every probing path (node-pool scans, manual node
    tests, purity sweeps); extra probes queue instead of piling
    OpenVPN processes onto small VPS hosts until they stall.  The
    formal connection preflight acquires with priority and is served
    before queued background probes; the keep-alive connection dial
    itself never waits on this budget.
    """

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._in_use = 0
        self._priority_waiters = 0

    @contextlib.contextmanager
    def acquire(self, priority: bool = False):
        with self._cond:
            if priority:
                self._priority_waiters += 1
            try:
                while self._in_use >= probe_concurrency_limit() or (
                    not priority and self._priority_waiters > 0
                ):
                    self._cond.wait(timeout=1.0)
                self._in_use += 1
            finally:
                if priority:
                    self._priority_waiters -= 1
        try:
            yield
        finally:
            with self._cond:
                self._in_use = max(0, self._in_use - 1)
                self._cond.notify_all()

    def in_use(self) -> int:
        with self._cond:
            return self._in_use


probe_budget = ProbeBudget()

active_test_indexes = set()
test_indexes_lock = threading.Lock()

def get_free_test_index() -> int:
    with test_indexes_lock:
        for idx in range(2, 100):
            if idx not in active_test_indexes:
                active_test_indexes.add(idx)
                return idx
        raise RuntimeError("没有可用的 OpenVPN 测试网卡编号，请稍后重试")

def release_test_index(idx: int) -> None:
    with test_indexes_lock:
        active_test_indexes.discard(idx)

def test_config_path(node_id: str) -> Path:
    safe_id = safe_name(node_id)
    return CONFIG_DIR / f".test_{safe_id}_{uuid.uuid4().hex}.ovpn"

def _apply_cached_ip_info(node: dict[str, Any]) -> bool:
    ip = str(node.get("ip") or node.get("remote_host") or "").strip()
    if not ip:
        return False
    try:
        cache = vpn_utils.load_ip_cache()
    except Exception:
        return False
    entry = cache.get(ip) if isinstance(cache, dict) else None
    if not isinstance(entry, dict):
        return False
    if (
        entry.get("classification_version") == vpn_utils.IP_CLASSIFICATION_VERSION
        and time.time() - float(entry.get("cached_at", 0) or 0) < vpn_utils.IP_CACHE_TTL_SECONDS
    ):
        vpn_utils.apply_ip_cache_entry(node, entry)
        return True
    return False

def _measure_ping_compat(host: str, port: int, fallback_ping: int, proto: str) -> int:
    try:
        return vpn_utils.ping_latency_ms(host, port, fallback_ping, proto=proto)
    except TypeError:
        return vpn_utils.ping_latency_ms(host, port, fallback_ping)

def _probe_single_node_core(
    n_info: dict[str, Any],
    priority: bool = False,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    node_id = str(n_info["id"])
    config_text = n_info.get("config_text") or ""
    h = str(n_info.get("remote_host") or n_info.get("ip") or "")
    p = parse_int(n_info.get("remote_port"))
    fallback_ping = parse_int(n_info.get("ping"))
    proto = str(n_info.get("proto") or "")
    if not proto and config_text:
        _, _, proto = vpn_utils.parse_remote(config_text, h)
    proto_lower = str(proto or "").lower()

    if cancel_event is not None and cancel_event.is_set():
        return {
            "id": node_id,
            "cancelled": True,
        }

    temp_path = test_config_path(node_id)
    try:
        CONFIG_DIR.mkdir(exist_ok=True, parents=True)
        temp_path.write_text(config_text, encoding="utf-8")
    except Exception as e:
        return {
            "id": node_id,
            "latency_ms": 0,
            "probe_status": "unavailable",
            "probe_message": f"Failed to write configuration: {e}",
            "probed_at": time.time(),
        }

    latency = 0
    ok = False
    message = ""
    try:
        with probe_budget.acquire(priority=priority):
            if cancel_event is not None and cancel_event.is_set():
                return {"id": node_id, "cancelled": True}

            # Fast TCP pre-check: reject unreachable TCP ports without spawning OpenVPN.
            upstream_ptype = vpn_utils.get_upstream_proxy()[0]
            if "tcp" in proto_lower and not upstream_ptype and p > 0 and h:
                tcp_ms = vpn_utils.tcp_latency_ms(h, p, vpn_utils.get_physical_interface(), timeout=2.0)
                if tcp_ms <= 0:
                    return {
                        "id": node_id,
                        "ip": n_info.get("ip") or h,
                        "remote_host": h,
                        "remote_port": p,
                        "latency_ms": 0,
                        "probe_status": "unavailable",
                        "probe_message": "[错误代码 2004] [ERR_OVPN_NODE_UNREACHABLE] TCP 端口预检超时或连接被拒绝",
                        "probed_at": time.time(),
                    }
                latency = tcp_ms
                ping_done = threading.Event()
                ping_done.set()
                ping_box = [tcp_ms]
            else:
                ping_box = [0]
                ping_done = threading.Event()
                def _bg_ping() -> None:
                    try:
                        ping_box[0] = _measure_ping_compat(h, p, fallback_ping, proto_lower)
                    except Exception:
                        ping_box[0] = fallback_ping if fallback_ping > 0 else 0
                    finally:
                        ping_done.set()
                threading.Thread(target=_bg_ping, daemon=True).start()

            idx = None
            try:
                idx = get_free_test_index()
                ok, message, _ = run_openvpn_until_ready(
                    str(temp_path),
                    keep_alive=False,
                    route_nopull=True,
                    timeout=OPENVPN_PROBE_TIMEOUT_SECONDS,
                    dev=f"tun{idx}",
                    cancel_event=cancel_event,
                )
            finally:
                if idx is not None:
                    release_test_index(idx)

            if cancel_event is not None and cancel_event.is_set() and not ok:
                return {"id": node_id, "cancelled": True}

            if ok:
                if not ping_done.is_set():
                    ping_done.wait(timeout=0.5)
                latency = ping_box[0] if ping_done.is_set() else (fallback_ping if fallback_ping > 0 else 0)
            else:
                latency = ping_box[0] if ping_done.is_set() else 0
    finally:
        try:
            if temp_path.exists():
                temp_path.unlink()
        except Exception:
            pass

    result: dict[str, Any] = {
        "id": node_id,
        "ip": n_info.get("ip") or h,
        "remote_host": h,
        "remote_port": p,
        "latency_ms": latency,
        "probe_status": "available" if ok else "unavailable",
        "probe_message": message,
        "probed_at": time.time(),
    }
    return result

def _claim_probing_nodes(node_ids: list[str], owner: str) -> list[str]:
    claimed: list[str] = []
    with probing_nodes_lock:
        for nid in node_ids:
            if nid and nid not in probing_owners:
                probing_owners[nid] = owner
                probing_node_ids.add(nid)
                claimed.append(nid)
    return claimed

def _release_probing_nodes(node_ids: list[str] | set[str], owner: str) -> None:
    with probing_nodes_lock:
        for nid in node_ids:
            if probing_owners.get(nid) == owner:
                probing_owners.pop(nid, None)
                probing_node_ids.discard(nid)

def test_node_by_id(node_id: str, priority: bool = False) -> dict[str, Any]:
    owner = f"single-{uuid.uuid4().hex}"
    if not _claim_probing_nodes([node_id], owner):
        raise RuntimeError("该节点正在检测中，请勿重复点击")
    try:
        with lock:
            nodes = read_nodes()
            node = next((item for item in nodes if item.get("id") == node_id), None)
            if not node:
                raise ValueError(f"Node not found: {node_id}")
            node_copy = dict(node)

        res_data = _probe_single_node_core(node_copy, priority=priority)
        ok = res_data.get("probe_status") == "available"
        if ok:
            cache_hit = _apply_cached_ip_info(res_data)
            if not cache_hit:
                ip_enrichment_wakeup.set()

        with lock:
            nodes = read_nodes()
            node = next((item for item in nodes if item.get("id") == node_id), None)
            if node:
                is_live_active = bool(node.get("active")) or bool(
                    active_openvpn_node_id and node_id == active_openvpn_node_id and active_openvpn_running()
                )
                if not is_live_active:
                    node["latency_ms"] = res_data.get("latency_ms", 0)
                    node["probe_status"] = res_data.get("probe_status", "unavailable")
                    node["probe_message"] = res_data.get("probe_message", "")
                    node["probed_at"] = res_data.get("probed_at", time.time())
                if ok:
                    for field in IP_ENRICHMENT_FIELDS:
                        value = res_data.get(field)
                        if value not in (None, ""):
                            node[field] = value

                sorted_nodes = sort_all_nodes(nodes)
                write_json(NODES_FILE, sorted_nodes)
                res = next((item for item in sorted_nodes if item.get("id") == node_id), node)
                return res
            return {}
    finally:
        _release_probing_nodes([node_id], owner)

def start_async_batch_test(node_ids: list[str]) -> dict[str, Any]:
    global batch_test_thread
    cleaned_ids: list[str] = []
    seen: set[str] = set()
    for raw_id in node_ids:
        nid = str(raw_id or "").strip()
        if nid and nid not in seen:
            seen.add(nid)
            cleaned_ids.append(nid)
    if not cleaned_ids:
        raise ValueError("待检测节点列表不能为空")
    if len(cleaned_ids) > BATCH_TEST_ASYNC_LIMIT:
        raise ValueError(f"单次批量最多检测 {BATCH_TEST_ASYNC_LIMIT} 个节点")

    with batch_test_lock:
        if batch_test_thread is not None and batch_test_thread.is_alive():
            raise RuntimeError("已有批量检测任务正在运行，请先停止或等待完成")
        batch_test_cancel_event.clear()
        batch_test_status.update({
            "running": True,
            "done": 0,
            "total": len(cleaned_ids),
            "message": f"正在并发检测 0 / {len(cleaned_ids)}...",
        })

        def _on_progress(done: int, total: int, _res: dict[str, Any]) -> None:
            with batch_test_lock:
                batch_test_status["done"] = done
                batch_test_status["total"] = total
                batch_test_status["message"] = f"正在并发检测 {done} / {total}..."

        def _runner() -> None:
            global batch_test_thread
            try:
                results = test_multiple_nodes(
                    cleaned_ids,
                    priority=True,
                    cancel_event=batch_test_cancel_event,
                    progress_callback=_on_progress,
                )
                done_cnt = len(results)
                stopped = batch_test_cancel_event.is_set()
                msg = f"{'已停止' if stopped else '完成'}，已测 {done_cnt}/{len(cleaned_ids)}"
                with batch_test_lock:
                    batch_test_status.update({
                        "running": False,
                        "done": done_cnt,
                        "total": len(cleaned_ids),
                        "message": msg,
                    })
                if not stopped:
                    reconcile_auto_dispatch(reason="手动批量检测完成")
            except Exception as exc:
                with batch_test_lock:
                    batch_test_status.update({
                        "running": False,
                        "message": f"批量检测异常: {exc}",
                    })
            finally:
                with batch_test_lock:
                    if batch_test_thread is threading.current_thread():
                        batch_test_thread = None

        batch_test_thread = threading.Thread(target=_runner, name="vpngate-async-batch-test", daemon=True)
        batch_test_thread.start()
        return dict(batch_test_status)

def stop_async_batch_test() -> dict[str, Any]:
    batch_test_cancel_event.set()
    with batch_test_lock:
        if batch_test_status.get("running"):
            batch_test_status["message"] = "正在停止批量检测..."
        return dict(batch_test_status)

def is_systemic_probe_failure(message: Any) -> bool:
    normalized = str(message or "").lower()
    return any(
        token in normalized
        for token in (
            "err_ovpn_cmd_not_found",
            "err_ovpn_permission_denied",
            "err_ovpn_tun_not_available",
            "no such file or directory",
            "cannot open tun/tap dev",
            "cannot allocate tun",
        )
    )

def test_multiple_nodes(
    node_ids: list[str],
    target_available: int | None = None,
    priority: bool = False,
    cancel_event: threading.Event | None = None,
    progress_callback: Callable[[int, int, dict[str, Any]], None] | None = None,
) -> list[dict[str, Any]]:
    ordered_unique_ids: list[str] = []
    seen_req_ids: set[str] = set()
    for raw_id in node_ids:
        sid = str(raw_id or "").strip()
        if sid and sid not in seen_req_ids:
            seen_req_ids.add(sid)
            ordered_unique_ids.append(sid)
    if not ordered_unique_ids:
        return []

    owner = f"batch-{uuid.uuid4().hex}"
    claimed_ids = _claim_probing_nodes(ordered_unique_ids, owner)
    if not claimed_ids:
        return []
    still_owned: set[str] = set(claimed_ids)
    def _release_from_batch(ids_to_free: list[str] | set[str]) -> None:
        if not ids_to_free:
            return
        to_free = [nid for nid in ids_to_free if nid in still_owned]
        if to_free:
            _release_probing_nodes(to_free, owner)
            still_owned.difference_update(to_free)
    try:
        with lock:
            nodes = read_nodes()
            nodes_by_id = {str(n.get("id") or ""): n for n in nodes if n.get("id")}
            to_test = [
                dict(nodes_by_id[nid])
                for nid in claimed_ids
                if nid in nodes_by_id and not nodes_by_id[nid].get("active")
            ]
        if not to_test:
            return []

        previous_states: dict[str, tuple[str, str, float]] = {}
        for n in to_test:
            raw_status = str(n.get("probe_status") or "not_checked").lower()
            if raw_status == "testing":
                previous_states[str(n["id"])] = ("not_checked", "", 0.0)
            else:
                previous_states[str(n["id"])] = (
                    raw_status,
                    str(n.get("probe_message") or ""),
                    float(n.get("probed_at", 0) or 0),
                )

        def test_worker(n_info: dict[str, Any]) -> dict[str, Any]:
            return _probe_single_node_core(n_info, priority=priority, cancel_event=cancel_event)

        updated_nodes_map: dict[str, dict[str, Any]] = {}
        cancelled_ids: set[str] = set()
        available_count = 0
        systemic_failure = ""
        worker_cap = NODE_PROBE_WORKERS if target_available is not None else max(NODE_PROBE_WORKERS, probe_concurrency_limit())
        max_workers = min(worker_cap, max(1, len(to_test)))

        pending_queue = list(to_test)
        in_flight: dict[concurrent.futures.Future[dict[str, Any]], str] = {}
        total_targets = len(to_test)

        def _is_live_active(item: dict[str, Any]) -> bool:
            cid = str(item.get("id") or "")
            return bool(item.get("active")) or bool(
                active_openvpn_node_id and cid == active_openvpn_node_id and active_openvpn_running()
            )

        def _mark_testing_in_store(testing_ids: set[str]) -> None:
            if not testing_ids:
                return
            with lock:
                current_nodes = read_nodes()
                now = time.time()
                for current in current_nodes:
                    if current.get("id") in testing_ids and not _is_live_active(current):
                        current["probe_status"] = "testing"
                        current["probe_message"] = "正在检测节点连通性..."
                        current["probed_at"] = now
                write_json(NODES_FILE, sort_all_nodes(current_nodes))

        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
                initial_batch: list[dict[str, Any]] = []
                while pending_queue and len(initial_batch) < max_workers:
                    if cancel_event is not None and cancel_event.is_set():
                        break
                    initial_batch.append(pending_queue.pop(0))

                _mark_testing_in_store({str(n["id"]) for n in initial_batch})
                for node in initial_batch:
                    in_flight[executor.submit(test_worker, node)] = str(node["id"])

                stop_submitting = False
                systemic_logged = False
                while in_flight:
                    done_set, _ = concurrent.futures.wait(
                        list(in_flight.keys()),
                        timeout=0.5,
                        return_when=concurrent.futures.FIRST_COMPLETED,
                    )
                    if not done_set:
                        if cancel_event is not None and cancel_event.is_set():
                            stop_submitting = True
                        continue

                    batch_finished: dict[str, dict[str, Any]] = {}
                    for future in done_set:
                        nid = in_flight.pop(future)
                        try:
                            result = future.result()
                        except Exception as exc:
                            result = {
                                "id": nid,
                                "probe_status": "unavailable",
                                "probe_message": f"Test exception: {exc}",
                                "latency_ms": 0,
                                "probed_at": time.time(),
                            }
                        if result.get("cancelled"):
                            cancelled_ids.add(nid)
                            continue
                        batch_finished[nid] = result
                        updated_nodes_map[nid] = result
                        if result.get("probe_status") == "available":
                            available_count += 1
                        if is_systemic_probe_failure(result.get("probe_message")):
                            systemic_failure = str(result.get("probe_message") or "")

                    if (
                        systemic_failure
                        or (cancel_event is not None and cancel_event.is_set())
                        or (target_available is not None and available_count >= target_available)
                    ):
                        stop_submitting = True

                    next_batch: list[dict[str, Any]] = []
                    if not stop_submitting:
                        while pending_queue and (len(in_flight) + len(next_batch)) < max_workers:
                            if (
                                target_available is not None
                                and (available_count + len(in_flight) + len(next_batch)) >= max(target_available, max_workers)
                            ):
                                break
                            if (
                                target_available is not None
                                and available_count > 0
                                and (available_count + len(in_flight) + len(next_batch)) >= target_available
                            ):
                                break
                            next_batch.append(pending_queue.pop(0))

                    if stop_submitting and pending_queue:
                        unstarted_ids = [str(n["id"]) for n in pending_queue]
                        pending_queue.clear()
                        _release_from_batch(unstarted_ids)

                    next_testing_ids = {str(n["id"]) for n in next_batch}
                    if batch_finished or next_testing_ids or cancelled_ids:
                        with lock:
                            current_nodes = read_nodes()
                            now = time.time()
                            for current in current_nodes:
                                cid = str(current.get("id") or "")
                                if _is_live_active(current):
                                    continue
                                if cid in batch_finished:
                                    current.update(batch_finished[cid])
                                elif cid in cancelled_ids:
                                    prev_s, prev_m, prev_t = previous_states.get(cid, ("not_checked", "", 0.0))
                                    current["probe_status"] = prev_s
                                    current["probe_message"] = prev_m
                                    current["probed_at"] = prev_t
                                elif cid in next_testing_ids:
                                    current["probe_status"] = "testing"
                                    current["probe_message"] = "正在检测节点连通性..."
                                    current["probed_at"] = now
                            write_json(NODES_FILE, sort_all_nodes(current_nodes))

                    _release_from_batch(list(batch_finished.keys()) + list(cancelled_ids))
                    cancelled_ids.clear()

                    if progress_callback is not None:
                        for finished_res in batch_finished.values():
                            try:
                                progress_callback(len(updated_nodes_map), total_targets, finished_res)
                            except Exception:
                                pass

                    for node in next_batch:
                        in_flight[executor.submit(test_worker, node)] = str(node["id"])

                    if systemic_failure and not systemic_logged:
                        systemic_logged = True
                        message = f"检测到系统级 OpenVPN 故障，已停止剩余节点探测: {systemic_failure}"
                        print(f"[节点检测] {message}", flush=True)
                        log_to_json("ERROR", "VPN", message)
                        set_state(last_check_message=message)
        finally:
            successful_nodes = [res for res in updated_nodes_map.values() if res.get("probe_status") == "available"]
            if successful_nodes:
                missing_enrichment = False
                for res in successful_nodes:
                    if not _apply_cached_ip_info(res):
                        missing_enrichment = True
                if missing_enrichment:
                    ip_enrichment_wakeup.set()

            if still_owned:
                with lock:
                    current_nodes = read_nodes()
                    dirty = False
                    for n in current_nodes:
                        nid = str(n.get("id") or "")
                        if _is_live_active(n) or nid not in still_owned:
                            continue
                        if nid in updated_nodes_map:
                            n.update(updated_nodes_map[nid])
                            dirty = True
                        elif nid in previous_states and n.get("probe_status") == "testing":
                            prev_s, prev_m, prev_t = previous_states[nid]
                            n["probe_status"] = prev_s
                            n["probe_message"] = prev_m
                            n["probed_at"] = prev_t
                            dirty = True
                    if dirty:
                        write_json(NODES_FILE, sort_all_nodes(current_nodes))

        return list(updated_nodes_map.values())
    finally:
        _release_from_batch(still_owned)

def cancel_background_refill() -> None:
    background_refill_cancel_event.set()

def schedule_background_refill() -> bool:
    global background_refill_thread
    with background_refill_lock:
        if background_refill_thread is not None and background_refill_thread.is_alive():
            return False
        background_refill_cancel_event.clear()

        def refill_worker() -> None:
            global background_refill_thread
            try:
                for delay in (60, 120, 300):
                    if background_refill_cancel_event.wait(delay):
                        return
                    ui_cfg = load_ui_config()
                    if not ui_cfg.get("connection_enabled", True):
                        return
                    try:
                        maintain_valid_nodes(force=False)
                    except Exception as exc:
                        log_to_json("WARNING", "Main", f"后台节点补齐失败: {exc}")
                    if active_openvpn_running():
                        return
            finally:
                with background_refill_lock:
                    if background_refill_thread is threading.current_thread():
                        background_refill_thread = None

        background_refill_thread = threading.Thread(
            target=refill_worker,
            name="vpngate-node-refill",
            daemon=True,
        )
        background_refill_thread.start()
        return True

PURITY_SWITCH_LIVE_CHECK_LIMIT = 5


def uptime_bucket(node: dict[str, Any]) -> int:
    """Stability tier from VPNGate-reported uptime: 0 best, 3 unknown.

    Buckets (not raw milliseconds) so a few extra hours never outweigh a
    large latency gap, while a node alive for a week-plus still beats one
    that appeared an hour ago at equal purity.
    """
    uptime_ms = parse_int(node.get("uptime_ms"))
    if uptime_ms >= 7 * 24 * 3600 * 1000:
        return 0
    if uptime_ms >= 24 * 3600 * 1000:
        return 1
    if uptime_ms > 0:
        return 2
    return 3


def sort_candidates_purity_first(candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Order failover candidates: purity first, then uptime tier, then latency.

    Purity scores come from the 7-day purity cache (keyed by IP). Up to
    PURITY_SWITCH_LIVE_CHECK_LIMIT candidates without a fresh cached score
    (chosen by lowest latency) are checked live so a failover is not decided
    blind; results are written back to the cache. Candidates whose purity is
    still unknown sort after every scored candidate, ordered by uptime tier
    then latency. Within equal purity, longer-lived nodes win: a node that
    has stayed up for days is far less likely to drop and force an IP change
    mid-session than one that just appeared.
    """
    if not candidates:
        return candidates
    cache = load_purity_cache()
    now_ts = int(time.time())

    def cached_score(node: dict[str, Any]) -> int | None:
        entry = cache.get(str(node.get("ip") or ""))
        if purity_entry_fresh(entry, now_ts):
            score = entry.get("score")
            if isinstance(score, (int, float)):
                return int(score)
        return None

    missing = [n for n in candidates if cached_score(n) is None]
    missing.sort(key=lambda n: parse_int(n.get("latency_ms")) or 999999)
    checked = 0
    dirty = False
    for node in missing:
        if checked >= PURITY_SWITCH_LIVE_CHECK_LIMIT:
            break
        ip = str(node.get("ip") or "")
        if not ip:
            continue
        checked += 1
        try:
            result = check_ip_purity(ip)
        except PurityQuotaError:
            break
        except Exception:
            continue
        cache[ip] = result
        dirty = True
    if dirty:
        save_purity_cache(cache)

    for node in candidates:
        if not node.get("purity"):
            ip = str(node.get("ip") or "")
            if ip in cache:
                node["purity"] = cache[ip]
        node["composite_score"] = compute_node_composite_score(node)

    def sort_key(node: dict[str, Any]) -> tuple[int, int, int, int, int]:
        score = cached_score(node)
        latency = parse_int(node.get("latency_ms")) or 999999
        bucket = uptime_bucket(node)
        c_score = node.get("composite_score", 0)
        if score is None:
            return (1, -c_score, bucket, latency, 0)
        return (0, -score, bucket, latency, -parse_int(node.get("score")))

    return sorted(candidates, key=sort_key)


PURITY_AUTO_CHECK_LIMIT = 8


def auto_check_purity(nodes: list[dict[str, Any]]) -> int:
    """Background purity sweep, run at the end of each maintenance cycle.

    Live-checks available nodes that have no fresh cached purity score,
    lowest latency first, at most PURITY_AUTO_CHECK_LIMIT per cycle so
    the data sources' free quotas are spent gradually
    and never on nodes that failed their connectivity probe. Results go
    into the same 7-day cache the panel and the failover sorter read.
    Returns how many nodes were newly checked.
    """
    cache = load_purity_cache()
    now_ts = int(time.time())

    def has_fresh_score(node: dict[str, Any]) -> bool:
        entry = cache.get(str(node.get("ip") or ""))
        if purity_entry_fresh(entry, now_ts):
            return isinstance(entry.get("score"), (int, float))
        return False

    pending = [
        n for n in nodes
        if not n.get("active")
        and n.get("probe_status") == "available"
        and str(n.get("ip") or "")
        and not has_fresh_score(n)
    ]
    pending.sort(key=lambda n: parse_int(n.get("latency_ms")) or 999999)

    newly = 0
    dirty = False
    attempts = 0
    for node in pending:
        if attempts >= PURITY_AUTO_CHECK_LIMIT:
            break
        ip = str(node.get("ip") or "")
        attempts += 1
        try:
            with probe_budget.acquire():
                result = check_ip_purity(ip)
        except PurityQuotaError:
            print("[纯净度] 纯净度检测额度已用完，后台自动检测本轮停止", flush=True)
            log_to_json("WARNING", "Purity", "纯净度检测额度已用完，后台自动检测本轮停止")
            break
        except Exception:
            continue
        cache[ip] = result
        dirty = True
        newly += 1
    if dirty:
        save_purity_cache(cache)
    if newly:
        msg = f"后台纯净度自动检测：本轮新检测 {newly} 个可用节点"
        print(f"[纯净度] {msg}", flush=True)
        log_to_json("INFO", "Purity", msg)
    return newly


def get_filtered_candidates_pool(nodes: list[dict[str, Any]], ui_cfg: dict[str, Any]) -> list[dict[str, Any]]:
    return apply_routing_filters(nodes, ui_cfg, include_unknown_ip_type=True)


def get_top_available_candidate(candidates: list[dict[str, Any]]) -> dict[str, Any] | None:
    available = [c for c in candidates if c.get("probe_status") == "available"]
    if not available:
        return None
    purity_cache = load_purity_cache()
    for c in available:
        c["composite_score"] = compute_node_composite_score(c, purity_cache=purity_cache)

    def quality_key(n: dict[str, Any]) -> tuple[int, int, int]:
        score = n.get("composite_score", 0)
        latency = parse_int(n.get("latency_ms")) or parse_int(n.get("ping")) or 999999
        speed = parse_int(n.get("speed")) or 0
        return (-score, latency, -speed)

    sorted_available = sorted(available, key=quality_key)
    return sorted_available[0]


def reconcile_auto_dispatch(reason: str = "检测后自动调度") -> None:
    """自动调度核心逻辑：

    当系统处于自动调度模式（dispatch_mode == 'auto' 且非 fixed_ip）时，
    检测（自动定期检测或手动触发）完成后，自动比对筛选池中的节点，
    并自动将活动连接切换为可用节点排序的第一位。
    若处于手动调度模式，则不执行自动切换。
    """
    ui_cfg = load_ui_config()
    if not is_auto_dispatch(ui_cfg):
        return
    if not ui_cfg.get("connection_enabled", True):
        return

    with lock:
        all_nodes = read_nodes()
        filtered_pool = get_filtered_candidates_pool(all_nodes, ui_cfg)

    top_candidate = get_top_available_candidate(filtered_pool)
    if not top_candidate:
        return

    top_id = str(top_candidate.get("id") or "")
    if not top_id:
        return

    current_active_id = active_openvpn_node_id if active_openvpn_running() else ""
    if current_active_id == top_id:
        return

    msg = (
        f"[{reason}] 自动调度：当前筛选结果IP池排序第一位可用节点为【{top_id}】"
        f"（综合分 {top_candidate.get('composite_score')}，延迟 {top_candidate.get('latency_ms')} ms），"
        f"正在自动切换..."
    )
    print(f"[自动调度] {msg}", flush=True)
    log_to_json("INFO", "Dispatcher", msg)
    try:
        connect_node(top_id)
    except Exception as exc:
        err_msg = f"自动调度切换至第一位节点【{top_id}】失败: {exc}"
        print(f"[自动调度错误] {err_msg}", flush=True)
        log_to_json("WARNING", "Dispatcher", err_msg)


def auto_switch_node(attempt: int = 0) -> None:
    if attempt >= 3:
        print("[自动切换] 连续切换失败已达 3 次，停止切换以防止主线程死锁，将在后台重新加载节点...", flush=True)
        if schedule_background_refill():
            log_to_json("INFO", "Main", "连续自动切换失败，已启动唯一后台节点补齐任务")
        return
        
    ui_cfg = load_ui_config()
    connection_enabled = ui_cfg.get("connection_enabled", True)
    if not connection_enabled:
        print("[自动切换] 连接已禁用，不进行自动切换。", flush=True)
        return

    routing_mode = ui_cfg.get("routing_mode", "auto")
    target_country = ui_cfg.get("force_country", "")

    if routing_mode == "fixed_ip" or not is_auto_dispatch(ui_cfg):
        print("[自动切换] 当前处于手动调度/固定节点模式，不进行自动连接或切换。", flush=True)
        return

    # Find the next best available node
    with lock:
        nodes = read_nodes()
        candidates = [
            n for n in nodes 
            if n.get("probe_status") == "available" 
            and not n.get("active")
        ]
        candidates = apply_routing_filters(candidates, ui_cfg)

    candidates = sort_candidates_purity_first(candidates)
    if candidates:
        top_entry = load_purity_cache().get(str(candidates[0].get("ip") or ""))
        top_score = top_entry.get("score") if isinstance(top_entry, dict) else None
        print(f"[自动切换] 纯净度优先排序：候选 {len(candidates)} 个，首选 {candidates[0].get('id')}（纯净度 {top_score if top_score is not None else '未知'}，延迟 {candidates[0].get('latency_ms')} ms）", flush=True)

    if candidates:
        next_node = candidates[0]
        msg = f"当前连接已失效或代理连通性检测失败，正在自动切换至最佳备用节点: {next_node['id']}"
        print(f"[自动切换] {msg}", flush=True)
        log_to_json("INFO", "VPN", msg)
        try:
            connect_node(next_node["id"])
        except Exception as e:
            err_msg = f"切换到备用节点 {next_node['id']} 失败: {e}，将尝试下一个..."
            print(f"[自动切换] {err_msg}", flush=True)
            log_to_json("WARNING", "VPN", err_msg)
            auto_switch_node(attempt + 1)
    else:
        msg = "没有可用的备选节点，将自动断开并清理当前连接状态，同时在后台异步获取新节点..."
        if routing_mode == "fixed_region" and target_country:
            msg = f"没有可用的【{target_country}】备选节点，已断开连接，将在后台持续尝试获取新节点..."
        print(f"[自动切换] {msg}", flush=True)
        log_to_json("WARNING", "VPN", msg)
        stop_active_openvpn()
        with lock:
            nodes = read_nodes()
            for item in nodes:
                item["active"] = False
            write_json(NODES_FILE, nodes)
        set_state(active_openvpn_node_id="", last_check_message=msg)
        if schedule_background_refill():
            log_to_json("INFO", "Main", "已启动唯一后台节点补齐任务")

def recover_after_manual_connect_failure(previous_node_id: str) -> None:
    if active_openvpn_running():
        return

    if previous_node_id:
        try:
            log_to_json("WARNING", "VPN", f"手动切换失败，正在恢复原节点: {previous_node_id}")
            connect_node(previous_node_id)
            return
        except Exception as exc:
            log_to_json("ERROR", "VPN", f"恢复原节点 {previous_node_id} 失败: {exc}")

    ui_cfg = load_ui_config()
    if ui_cfg.get("connection_enabled", True) and ui_cfg.get("routing_mode") != "fixed_ip":
        auto_switch_node()

def connect_node(node_id: str) -> str:
    global active_openvpn_process, active_openvpn_node_id, pending_connect_node_id
    global last_active_ping_time, last_active_latency
    global consecutive_proxy_failures, last_proxy_failure_node_id
    node_id = str(node_id or "").strip()
    if not node_id:
        raise ValueError("Node id is required")

    token, cancel_event = begin_connection_attempt()
    with lock:
        pending_connect_node_id = node_id
    stopped_existing = False
    previous_node_id = ""
    try:
        set_state(
            is_connecting=True,
            pending_node_id=node_id,
            tunnel_ready=False,
            proxy_ready=False,
            proxy_ok=False,
            active_node_latency="正在连接",
            last_check_message=f"正在初始化连接配置: {node_id}",
        )
        log_to_json("INFO", "VPN", f"开始连接节点: {node_id}")

        with lock:
            nodes = read_nodes()
            found_node = next((item for item in nodes if item.get("id") == node_id), None)
            node = dict(found_node) if found_node else None
        if not node:
            raise ValueError(f"Node not found: {node_id}")

        with lock:
            if active_openvpn_running():
                previous_node_id = active_openvpn_node_id
        
        ui_cfg = load_ui_config()
        validate_node_allowed_by_routing(node, ui_cfg)
        ui_cfg["connection_enabled"] = True
        auth_file = DATA_DIR / "ui_auth.json"
        with lock:
            DATA_DIR.mkdir(exist_ok=True, parents=True)
            write_json(auth_file, ui_cfg)

        set_state(active_node_latency="写入配置", last_check_message="正在写入 OpenVPN 节点配置文件...")
        config_path = Path(node["config_file"])
        try:
            CONFIG_DIR.mkdir(exist_ok=True, parents=True)
            config_path.write_text(node.get("config_text") or "", encoding="utf-8")
        except Exception as e:
            raise RuntimeError(f"Failed to write configuration: {e}")

        probed_at = float(node.get("probed_at", 0) or 0)
        should_preflight = (
            SWITCH_PREFLIGHT_MAX_AGE_SECONDS > 0
            and bool(previous_node_id)
            and previous_node_id != node_id
            and time.time() - probed_at > SWITCH_PREFLIGHT_MAX_AGE_SECONDS
        )
        if should_preflight:
            set_state(active_node_latency="切换预检", last_check_message="正在保持当前连接并预检目标节点...")
            test_index = None
            try:
                with probe_budget.acquire(priority=True):
                    test_index = get_free_test_index()
                    preflight_ok, preflight_message, _ = run_openvpn_until_ready(
                        str(config_path),
                        keep_alive=False,
                        route_nopull=True,
                        timeout=12,
                        dev=f"tun{test_index}",
                        cancel_event=cancel_event,
                        track_pending=True,
                    )
            finally:
                if test_index is not None:
                    release_test_index(test_index)
            if not connection_attempt_is_current(token, cancel_event):
                raise ConnectionCancelled("连接操作已取消")
            if not preflight_ok:
                with lock:
                    current_nodes = read_nodes()
                    failed_node = next((item for item in current_nodes if item.get("id") == node_id), None)
                    if failed_node:
                        failed_node["probe_status"] = "unavailable"
                        failed_node["probe_message"] = preflight_message
                        failed_node["probed_at"] = time.time()
                        mark_blacklisted(failed_node, f"预检失败: {preflight_message}")
                        write_json(NODES_FILE, sort_all_nodes(current_nodes))

                fallback_hint = ""
                try:
                    candidates = [
                        n for n in current_nodes
                        if n.get("id") != node_id
                        and n.get("probe_status") == "available"
                        and not n.get("active")
                    ]
                    candidates = apply_routing_filters(candidates, ui_cfg)
                    if candidates:
                        best_cand = candidates[0]
                        fallback_hint = f"；建议尝试同组高分备选节点【{best_cand.get('id')}】"
                except Exception:
                    pass

                raise RuntimeError(f"目标节点预检未通过，已保留当前连接: {preflight_message}{fallback_hint}")

        if not connection_attempt_is_current(token, cancel_event):
            raise ConnectionCancelled("连接操作已取消")
        set_state(active_node_latency="清理连接", last_check_message="目标节点可用，正在关闭旧的 VPN 连接及网卡...")
        stop_active_openvpn()
        stopped_existing = True

        set_state(active_node_latency="启动核心", last_check_message="正在启动 OpenVPN Core 核心服务并建立连接...")
        ok, message, process = run_openvpn_until_ready(
            str(config_path),
            keep_alive=True,
            route_nopull=True,
            cancel_event=cancel_event,
            track_pending=True,
        )
        if not connection_attempt_is_current(token, cancel_event):
            stop_process(process)
            raise ConnectionCancelled("连接操作已取消")
        if not ok or process is None:
            try:
                if config_path.exists():
                    config_path.unlink()
            except Exception:
                pass
            with lock:
                current_nodes = read_nodes()
                for item in current_nodes:
                    item["active"] = False
                    if item.get("id") == node_id:
                        item["probe_status"] = "unavailable"
                        item["probe_message"] = message
                        item["probed_at"] = time.time()
                write_json(NODES_FILE, sort_all_nodes(current_nodes))
            log_to_json("ERROR", "VPN", f"连接节点 {node_id} 失败: {message}")
            print(f"[连接核心失败] 无法与 VPN 节点 {node_id} 建立隧道连接！详情: {message}", flush=True)
            raise RuntimeError(message)
            
        with lock:
            if not connection_attempt_is_current(token, cancel_event):
                stop_process(process)
                raise ConnectionCancelled("连接操作已取消")
            active_openvpn_process = process
            active_openvpn_node_id = node_id
        set_state(tunnel_ready=True, proxy_ready=False)
        
        set_state(active_node_latency="配置路由", last_check_message="正在配置策略路由规则与流量转发...")
        routing_ready = setup_policy_routing("tun0")
        if not connection_attempt_is_current(token, cancel_event):
            raise ConnectionCancelled("连接操作已取消")
        
        last_active_ping_time = time.time()
        last_active_latency = 0
        
        set_state(active_node_latency="测试延迟", last_check_message="正在直连测试代理出口延迟与可用性...")
        try:
            ip = node.get("ip") or node.get("remote_host")
            port = parse_int(node.get("remote_port"))
            fallback = parse_int(node.get("ping"))
            latency = vpn_utils.ping_latency_ms(ip, port, fallback)
            if latency > 0:
                last_active_latency = latency
        except Exception:
            pass
        
        set_state(last_check_message="正在测试本地代理出站联通性与出口 IP...")
        res = check_proxy_health()
        if not connection_attempt_is_current(token, cancel_event):
            raise ConnectionCancelled("连接操作已取消")
        if not res["ok"]:
            route_note = "；策略路由配置失败" if not routing_ready else ""
            raise RuntimeError(f"VPN 隧道已建立但代理出口不可用{route_note}: {res.get('error', '未知错误')}")

        latest_ui_cfg = load_ui_config()
        with lock:
            latest_nodes_snap = read_nodes()
            latest_node = next((item for item in latest_nodes_snap if item.get("id") == node_id), None) or node
        validate_node_allowed_by_routing(latest_node, latest_ui_cfg)
        latest_ui_cfg["connection_enabled"] = True
        if latest_ui_cfg.get("routing_mode") == "fixed_ip":
            latest_ui_cfg["fixed_node_id"] = node_id

        latency_str = f"{last_active_latency} ms" if last_active_latency > 0 else "检测超时"
        with lock:
            if not connection_attempt_is_current(token, cancel_event):
                raise ConnectionCancelled("连接操作已取消")
            current_nodes = read_nodes()
            for item in current_nodes:
                item["active"] = item.get("id") == node_id
                if item["active"]:
                    item["probe_status"] = "available"
                    item["probed_at"] = time.time()
                    _ph = f"[{LOCAL_PROXY_HOST}]" if ":" in LOCAL_PROXY_HOST else LOCAL_PROXY_HOST
                    item["probe_message"] = f"Active node. HTTP proxy: http://{_ph}:{LOCAL_PROXY_PORT}"
            write_json(NODES_FILE, sort_all_nodes(current_nodes))
            write_json(auth_file, latest_ui_cfg)
            consecutive_proxy_failures = 0
            last_proxy_failure_node_id = node_id
            set_state(
                active_openvpn_node_id=node_id,
                is_connecting=False,
                pending_node_id="",
                last_check_message=f"Connected {node_id}",
                active_node_latency=latency_str,
                proxy_ok=True,
                tunnel_ready=True,
                proxy_ready=True,
                proxy_ip=res["ip"],
                proxy_latency_ms=res["latency_ms"],
                proxy_error="",
            )
        log_to_json("INFO", "VPN", f"节点 {node_id} 连接成功，出口网卡 tun0 已启用")
        cancel_background_refill()
        return f"Connected {node_id}"
    except ConnectionCancelled:
        if stopped_existing:
            stop_active_openvpn()
        raise
    except Exception as exc:
        if stopped_existing or (active_openvpn_node_id == node_id and not active_openvpn_running()):
            with lock:
                current_nodes = read_nodes()
                failed_node = next((item for item in current_nodes if item.get("id") == node_id), None)
                if failed_node:
                    failed_node["probe_status"] = "unavailable"
                    failed_node["probe_message"] = str(exc)
                    failed_node["probed_at"] = time.time()
                    write_json(NODES_FILE, sort_all_nodes(current_nodes))
            clear_active_connection_state(f"连接失败: {exc}")
        else:
            set_state(is_connecting=False, pending_node_id="", last_check_message=f"连接失败: {exc}")
        raise
    finally:
        with lock:
            if pending_connect_node_id == node_id:
                pending_connect_node_id = ""
        finish_connection_attempt(token, cancel_event)
        set_state(pending_node_id="")

def maintain_valid_nodes(force: bool = False) -> str:
    global active_openvpn_process, active_openvpn_node_id, is_connecting
    ensure_dirs()
    if not maintenance_lock.acquire(blocking=False):
        msg = "节点维护任务正在运行，请稍后再试"
        set_state(last_check_message=msg)
        return msg
    with lock:
        if is_connecting:
            maintenance_lock.release()
            msg = "当前已有连接或节点测试任务正在运行，请稍后再试"
            set_state(last_check_message=msg)
            return msg
        is_connecting = True
    try:
        # A forced refresh must not tear down a healthy tunnel. It only forces
        # the node-pool maintenance path below.
        if not active_openvpn_running():
            ui_cfg = load_ui_config()
            routing_mode = ui_cfg.get("routing_mode", "auto")
            connection_enabled = ui_cfg.get("connection_enabled", True)
            if connection_enabled:
                if routing_mode == "fixed_ip":
                    with lock:
                        if not connection_attempt_lock.locked():
                            is_connecting = False
                    try:
                        reconnect_fixed_node_if_needed(ui_cfg)
                    finally:
                        with lock:
                            if not connection_attempt_lock.locked():
                                is_connecting = True
                else:
                    has_active_id = False
                    with lock:
                        if active_openvpn_node_id:
                            has_active_id = True
                            stop_active_openvpn()
                    if has_active_id:
                        print("[维护线程] 检测到当前 OpenVPN 进程已意外退出，准备自动切换节点", flush=True)
                        with lock:
                            if not connection_attempt_lock.locked():
                                is_connecting = False
                        try:
                            auto_switch_node()
                        finally:
                            with lock:
                                if not connection_attempt_lock.locked():
                                    is_connecting = True

        try:
            set_state(is_connecting=True, last_check_message="正在拉取最新的免费 VPN 节点列表...")
            candidates = fetch_candidates()
        except Exception as exc:
            vpn_utils.check_and_fix_dns()
            diag_msg = str(exc)
            if not any(token in diag_msg for token in ["[ERR_", "错误代码"]):
                err_code, raw_diag = vpn_utils.diagnose_api_failure(API_URL)
                diag_msg = f"[错误代码 {err_code}] 获取节点失败: {exc} | 诊断结果: {raw_diag}"
            set_state(last_fetch_at=time.time(), last_fetch_status="error", last_fetch_message=diag_msg)
            candidates = []

        if not candidates:
            return "没有拉取到新节点"

        ui_cfg_merge = load_ui_config()
        discovery_countries_merge = normalize_discovery_countries(ui_cfg_merge.get("discovery_countries"))
        fav_ids_merge = set(ui_cfg_merge.get("favorite_node_ids") or [])
        blacklist_merge = load_blacklist()
        with probing_nodes_lock:
            active_probing_snapshot = set(probing_node_ids)
        with lock:
            current_nodes = read_nodes()
            protected_ids = {pending_connect_node_id} if pending_connect_node_id else set()
            merged, merge_stats = merge_nodes_pool(
                current_nodes,
                candidates,
                active_node_id=active_openvpn_node_id,
                discovery_countries=discovery_countries_merge,
                favorite_ids=fav_ids_merge,
                blacklist=blacklist_merge,
                active_probing_ids=active_probing_snapshot,
                protected_node_ids=protected_ids,
            )
            _sync_pool_config_files(merged)
            write_json(NODES_FILE, merged)
            ip_enrichment_wakeup.set()
        if merge_stats["pruned_nodes"]:
            _blacklist_entries_for_nodes(merge_stats["pruned_nodes"])
        set_state(
            last_pool_added_count=merge_stats["added"],
            last_pool_pruned_count=merge_stats["pruned_unavailable"],
        )

        initial_tested_ids: set[str] = set()
        fast_results: list[dict[str, Any]] = []
        systemic_probe_failure = ""
        ui_cfg = load_ui_config()
        should_fast_connect = (
            ui_cfg.get("connection_enabled", True)
            and ui_cfg.get("routing_mode", "auto") != "fixed_ip"
            and not active_openvpn_running()
        )
        if should_fast_connect:
            with lock:
                current_nodes = read_nodes()
                fast_candidates = [
                    n for n in current_nodes
                    if not n.get("active") and n.get("probe_status") != "unavailable"
                ]
                fast_candidates = apply_routing_filters(fast_candidates, ui_cfg, include_unknown_ip_type=True)
                fast_candidates.sort(key=probe_priority_key)
                fast_test_ids = [
                    n["id"] for n in fast_candidates
                    if n.get("id")
                ][:INITIAL_CONNECT_TEST_LIMIT]

            if fast_test_ids:
                msg = f"首次快速连接模式：优先测试 {len(fast_test_ids)} 个高优先级节点，发现可用节点后立即连接"
                print(f"[快速首连] {msg}", flush=True)
                log_to_json("INFO", "Main", msg)
                set_state(is_connecting=True, last_check_message=msg)
                fast_results = test_multiple_nodes(fast_test_ids, target_available=TARGET_VALID_NODES)
                systemic_probe_failure = next(
                    (
                        str(result.get("probe_message") or "")
                        for result in fast_results
                        if is_systemic_probe_failure(result.get("probe_message"))
                    ),
                    "",
                )
                initial_tested_ids = {
                    str(result.get("id") or "")
                    for result in fast_results
                    if result.get("id")
                }

                with lock:
                    fast_nodes = read_nodes()
                    available_candidates = [
                        n for n in fast_nodes
                        if n.get("probe_status") == "available" and not n.get("active")
                    ]
                    available_candidates = apply_routing_filters(available_candidates, ui_cfg)

                if available_candidates:
                    with lock:
                        if not connection_attempt_lock.locked():
                            is_connecting = False
                    set_state(is_connecting=False, last_check_message="快速首连已找到可用节点，正在建立连接...")
                    auto_switch_node()
                    if active_openvpn_running():
                        valid_nodes_count = len([n for n in read_nodes() if n.get("probe_status") == "available"])
                        message = f"Fetched {len(candidates)} nodes. Fast-tested {len(fast_results)} nodes and connected."
                        set_state(
                            last_check_at=time.time(),
                            last_check_message=message,
                            active_openvpn_node_id=active_openvpn_node_id,
                            valid_nodes=valid_nodes_count,
                        )
                        return message
                    with lock:
                        if not connection_attempt_lock.locked():
                            is_connecting = True

        tested_results: list[dict[str, Any]] = []
        if systemic_probe_failure:
            msg = f"已跳过本轮剩余节点检测，系统级故障需要先处理: {systemic_probe_failure}"
            print(f"[周期检测] {msg}", flush=True)
            log_to_json("ERROR", "VPN", msg)
            set_state(last_check_message=msg)
        else:
            # Test remaining nodes strictly from the filtered result IP pool
            with lock:
                current_nodes = read_nodes()
                filtered_pool = get_filtered_candidates_pool(current_nodes, ui_cfg)
                now_ts = time.time()
                to_test = [
                    n for n in filtered_pool
                    if not n.get("active")
                    and n.get("id") not in initial_tested_ids
                    and (
                        n.get("probe_status") != "available"
                        or (now_ts - float(n.get("probed_at", 0) or 0) > 300)
                    )
                ]
                to_test.sort(key=probe_priority_key)
                to_test_ids = [n["id"] for n in to_test if n.get("id")]

            msg = f"开始对列表中所有候选节点进行周期连通性与延迟测试，待检测节点共 {len(to_test_ids)} 个"
            print(f"[周期检测] {msg}", flush=True)
            log_to_json("INFO", "Main", msg)

            set_state(is_connecting=True, last_check_message="正在并发检测所有节点可用性...")
            tested_results = test_multiple_nodes(to_test_ids, target_available=None)
        with lock:
            if not connection_attempt_lock.locked():
                is_connecting = False
            merged = read_nodes()
        if not connection_attempt_lock.locked():
            set_state(is_connecting=False)

        # Identify available, unavailable, and active nodes outside global lock
        available_nodes = [n["id"] for n in merged if n.get("probe_status") == "available"]
        unavailable_nodes = [n["id"] for n in merged if n.get("probe_status") == "unavailable"]
        active_node = next((n["id"] for n in merged if n.get("active")), "无")

        status_report = (
            f"周期节点检测完成。实时同步状态: 获取到候选节点共 {len(merged)} 个。 "
            f"其中【可用节点】{len(available_nodes)} 个: {available_nodes[:15]}...; "
            f"【不可用节点】{len(unavailable_nodes)} 个; "
            f"当前【正在正常运行的活动连接节点】为: {active_node}。"
        )
        print(f"[周期检测] {status_report}", flush=True)
        log_to_json("INFO", "Main", status_report)

        if active_node != "无" and not active_openvpn_running():
            warn_msg = f"[诊断警告] 活动节点 {active_node} 被标记为活动状态，但 OpenVPN 进程实际并未正常运行！"
            print(warn_msg, flush=True)
            log_to_json("WARNING", "Main", warn_msg)

        ui_cfg = load_ui_config()
        connection_enabled = ui_cfg.get("connection_enabled", True)
        if is_auto_dispatch(ui_cfg) and connection_enabled:
            reconcile_auto_dispatch(reason="自动定期检测完成")
        elif not active_openvpn_running() and connection_enabled and ui_cfg.get("routing_mode") != "fixed_ip":
            available_candidates = [n for n in merged if n.get("probe_status") == "available"]
            available_candidates = apply_routing_filters(available_candidates, ui_cfg)
            if available_candidates:
                auto_switch_node()

        # Background purity sweep: warm up scores for available nodes so
        # the panel shows them and purity-first failover never has to
        # wait on switch-time checks. Never let it break the cycle.
        try:
            auto_check_purity(merged)
        except Exception as exc:
            print(f"[纯净度] 后台自动检测异常，已跳过: {exc}", flush=True)

        valid_nodes_count = len([n for n in merged if n.get("probe_status") == "available"])
        total_tested = len(fast_results) + len(tested_results)
        message = f"Fetched {len(candidates)} nodes. Tested {total_tested} prioritized non-active nodes."
        set_state(
            last_check_at=time.time(),
            last_check_message=message,
            active_openvpn_node_id=active_openvpn_node_id,
            valid_nodes=valid_nodes_count,
        )
        return message
    except Exception as e:
        raise e
    finally:
        with lock:
            if not connection_attempt_lock.locked():
                is_connecting = False
        maintenance_lock.release()


def incremental_fetch_nodes() -> str:
    ensure_dirs()
    if not maintenance_lock.acquire(blocking=False):
        return "节点维护任务正在运行，跳过本次增量拉取"
    try:
        try:
            candidates = fetch_candidates()
        except Exception as exc:
            vpn_utils.check_and_fix_dns()
            diag_msg = str(exc)
            if not any(token in diag_msg for token in ["[ERR_", "错误代码"]):
                err_code, raw_diag = vpn_utils.diagnose_api_failure(API_URL)
                diag_msg = f"[错误代码 {err_code}] 增量拉取节点失败: {exc} | 诊断结果: {raw_diag}"
            set_state(last_fetch_at=time.time(), last_fetch_status="error", last_fetch_message=diag_msg)
            return "没有拉取到新节点"

        if not candidates:
            return "没有拉取到新节点"

        ui_cfg = load_ui_config()
        discovery_countries = normalize_discovery_countries(ui_cfg.get("discovery_countries"))
        fav_ids = set(ui_cfg.get("favorite_node_ids") or [])
        blacklist = load_blacklist()
        with probing_nodes_lock:
            active_probing_snapshot = set(probing_node_ids)
        with lock:
            current_nodes = read_nodes()
            protected_ids = {pending_connect_node_id} if pending_connect_node_id else set()
            merged, merge_stats = merge_nodes_pool(
                current_nodes,
                candidates,
                active_node_id=active_openvpn_node_id,
                discovery_countries=discovery_countries,
                favorite_ids=fav_ids,
                blacklist=blacklist,
                active_probing_ids=active_probing_snapshot,
                protected_node_ids=protected_ids,
            )
            _sync_pool_config_files(merged)
            write_json(NODES_FILE, merged)
            ip_enrichment_wakeup.set()
        if merge_stats["pruned_nodes"]:
            _blacklist_entries_for_nodes(merge_stats["pruned_nodes"])

        summary = (
            f"增量拉取完成：新增 {merge_stats['added']} 个，"
            f"更新 {merge_stats['updated']} 个，"
            f"保留存量 {merge_stats['kept']} 个，"
            f"剔除不可用 {merge_stats['pruned_unavailable']} 个（池总计 {len(merged)} 个）"
        )
        print(f"[增量拉取] {summary}", flush=True)
        log_to_json("INFO", "Main", summary)
        valid_nodes_count = len([n for n in merged if n.get("probe_status") == "available"])
        set_state(
            last_fetch_at=time.time(),
            last_pool_added_count=merge_stats["added"],
            last_pool_pruned_count=merge_stats["pruned_unavailable"],
            valid_nodes=valid_nodes_count,
        )
        return summary
    finally:
        maintenance_lock.release()

def check_nodes_pool(target_ids: list[str] | None = None) -> str:
    """自动检测定时任务 / 节点巡检器：纯测活消费者。

    仅对本地 IP 池中待测节点进行连通性与延迟探针测活，绝不拉取外部节点。
    测活完成后若开启自动调度，触发路由优选。
    """
    ensure_dirs()
    if not maintenance_lock.acquire(blocking=False):
        msg = "节点检测或维护任务正在运行，跳过本次检测"
        set_state(last_check_message=msg)
        return msg
    try:
        ui_cfg = load_ui_config()
        with lock:
            current_nodes = read_nodes()
            filtered_pool = get_filtered_candidates_pool(current_nodes, ui_cfg)
            now_ts = time.time()
            if target_ids is not None:
                target_set = set(target_ids)
                to_test = [n for n in filtered_pool if n.get("id") in target_set and not n.get("active")]
            else:
                to_test = [
                    n for n in filtered_pool
                    if not n.get("active")
                    and (
                        n.get("probe_status") != "available"
                        or (now_ts - float(n.get("probed_at", 0) or 0) > 300)
                    )
                ]
            to_test.sort(key=probe_priority_key)
            to_test_ids = [n["id"] for n in to_test if n.get("id")]

        if not to_test_ids:
            msg = "当前没有需要检测的候选节点"
            print(f"[自动检测任务] {msg}", flush=True)
            log_to_json("INFO", "Main", msg)
            set_state(last_check_at=time.time(), last_check_message=msg)
            return msg

        msg = f"开始执行自动检测定时任务，待检测节点共 {len(to_test_ids)} 个"
        print(f"[自动检测任务] {msg}", flush=True)
        log_to_json("INFO", "Main", msg)
        set_state(is_connecting=True, last_check_message=f"正在并发检测 {len(to_test_ids)} 个节点可用性...")

        tested_results = test_multiple_nodes(to_test_ids, target_available=None)

        with lock:
            if not connection_attempt_lock.locked():
                is_connecting = False
            merged = read_nodes()
        if not connection_attempt_lock.locked():
            set_state(is_connecting=False)

        available_nodes = [n["id"] for n in merged if n.get("probe_status") == "available"]
        unavailable_nodes = [n["id"] for n in merged if n.get("probe_status") == "unavailable"]
        active_node = next((n["id"] for n in merged if n.get("active")), "无")

        status_report = (
            f"自动检测定时任务完成。检测节点共 {len(tested_results)} 个。 "
            f"其中【可用节点】{len(available_nodes)} 个；"
            f"【不可用节点】{len(unavailable_nodes)} 个；"
            f"当前活动连接节点: {active_node}。"
        )
        print(f"[自动检测任务] {status_report}", flush=True)
        log_to_json("INFO", "Main", status_report)

        connection_enabled = ui_cfg.get("connection_enabled", True)
        if is_auto_dispatch(ui_cfg) and connection_enabled:
            reconcile_auto_dispatch(reason="自动检测定时任务完成")
        elif not active_openvpn_running() and connection_enabled and ui_cfg.get("routing_mode") != "fixed_ip":
            available_candidates = [n for n in merged if n.get("probe_status") == "available"]
            available_candidates = apply_routing_filters(available_candidates, ui_cfg)
            if available_candidates:
                auto_switch_node()

        try:
            auto_check_purity(merged)
        except Exception as exc:
            print(f"[纯净度] 自动检测异常: {exc}", flush=True)

        valid_nodes_count = len([n for n in merged if n.get("probe_status") == "available"])
        set_state(
            last_check_at=time.time(),
            last_check_message=status_report,
            valid_nodes=valid_nodes_count,
        )
        return status_report
    finally:
        with lock:
            if not connection_attempt_lock.locked():
                is_connecting = False
        maintenance_lock.release()

def collector_loop() -> None:
    global last_collector_heartbeat
    next_check_at = 0.0
    next_fetch_at = 0.0
    while True:
        now = time.time()
        last_collector_heartbeat = now
        ui_cfg = load_ui_config()
        auto_fetch_enabled, fetch_interval = effective_fetch_schedule(ui_cfg)
        auto_check_enabled, check_interval = effective_check_schedule(ui_cfg)

        check_due = auto_check_enabled and ((next_check_at == 0.0) or (now >= next_check_at))
        fetch_due = auto_fetch_enabled and (next_fetch_at > 0.0) and (now >= next_fetch_at)

        if check_due:
            success = False
            try:
                print("[守护线程] 开始执行自动检测定时任务...", flush=True)
                log_to_json("INFO", "Main", "开始执行自动检测定时任务...")
                res = check_nodes_pool()
                if "跳过本次检测" not in res:
                    success = True
                log_to_json("INFO", "Main", f"自动检测任务完成: {res}")
            except Exception as exc:
                err_msg = f"自动检测任务执行异常: {exc}"
                print(f"[错误] {err_msg}", flush=True)
                log_to_json("ERROR", "Main", err_msg)
                set_state(last_check_at=time.time(), last_check_message=f"check error: {exc}")
            finally:
                finished_at = time.time()
                if not success and not active_openvpn_running():
                    next_check_at = finished_at + 30.0
                    next_fetch_at = finished_at + 30.0
                else:
                    next_check_at = finished_at + check_interval
                    if next_fetch_at <= 0.0:
                        next_fetch_at = finished_at + fetch_interval
        elif fetch_due:
            success = False
            try:
                print("[守护线程] 开始执行 VPNGate 节点自动增量同步（生产者）...", flush=True)
                log_to_json("INFO", "Main", "开始执行 VPNGate 节点自动增量同步...")
                res = incremental_fetch_nodes()
                if "没有拉取到新节点" not in res and "跳过本次增量拉取" not in res:
                    success = True
                log_to_json("INFO", "Main", f"定期增量同步完成: {res}")
            except Exception as exc:
                err_msg = f"定期增量同步任务执行异常: {exc}"
                print(f"[增量拉取错误] {err_msg}", flush=True)
                log_to_json("ERROR", "Main", err_msg)
            finally:
                finished_at = time.time()
                if success:
                    next_fetch_at = finished_at + fetch_interval
                elif not active_openvpn_running():
                    next_fetch_at = finished_at + 30.0
                else:
                    next_fetch_at = finished_at + min(float(fetch_interval), 120.0)

        now_after = time.time()
        if auto_fetch_enabled:
            if next_fetch_at <= 0.0:
                next_fetch_at = now_after + fetch_interval
            elif next_fetch_at > now_after + fetch_interval:
                next_fetch_at = now_after + fetch_interval

        candidates_due = []
        if auto_check_enabled:
            candidates_due.append(next_check_at)
        if auto_fetch_enabled:
            candidates_due.append(next_fetch_at)
        next_due = min(candidates_due) if candidates_due else (now_after + 30.0)
        sleep_time = min(max(5.0, next_due - now_after), 30.0)
        time.sleep(sleep_time)

# ---------------------------------------------------------------------------
# Web UI Templates (Refactored: decoupled into ui/ directory with cached loading)
# ---------------------------------------------------------------------------
from vpn_core.web.assets import load_ui_template

LOGIN_HTML = load_ui_template("login.html")
INDEX_HTML = load_ui_template("index.html")
# ---------------------------------------------------------------------------

def check_proxy_health() -> dict[str, Any]:
    # 1. 检测代理服务端口是否在监听
    is_ipv6 = ":" in LOCAL_PROXY_HOST
    af = socket.AF_INET6 if is_ipv6 else socket.AF_INET
    s = None
    try:
        s = socket.socket(af, socket.SOCK_STREAM)
        s.settimeout(1.5)
        connect_host = LOCAL_PROXY_HOST
        if connect_host in ("::", "0.0.0.0", ""):
            connect_host = "::1" if is_ipv6 else "127.0.0.1"
        try:
            s.connect((connect_host, LOCAL_PROXY_PORT))
        except Exception as e:
            if connect_host == "::1":
                s.close()
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(1.5)
                s.connect(("127.0.0.1", LOCAL_PROXY_PORT))
            else:
                raise e
    except Exception as e:
        diag = vpn_utils.diagnose_local_obstructions(LOCAL_PROXY_PORT, host=LOCAL_PROXY_HOST)
        diag_msg = diag[1] if diag else f"端口 {LOCAL_PROXY_PORT} 连接失败，原因: {e}"
        return {
            "ok": False,
            "error": f"代理服务未运行 ({diag_msg})"
        }
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass

    # 2. 检测虚拟网卡 tun0 是否存在 (Linux 下)
    tun_path = Path("/sys/class/net/tun0")
    if sys.platform.startswith("linux") and not tun_path.exists():
        return {
            "ok": False,
            "error": "[错误代码 3004] [ERR_ROUTE_DEV_NOT_FOUND] VPN 虚拟网卡 (tun0) 未启用，请确保当前已成功连接 VPN 节点"
        }

    # 3. 使用 curl 通过本地 SOCKS5 代理接口测试 IP 与实际延迟
    def _curl_check_ip(url: str) -> dict[str, Any] | None:
        proxy_hosts = []
        if LOCAL_PROXY_HOST == "::":
            proxy_hosts = ["[::1]", "127.0.0.1"]
        elif LOCAL_PROXY_HOST == "0.0.0.0":
            proxy_hosts = ["127.0.0.1"]
        elif ":" in LOCAL_PROXY_HOST:
            proxy_hosts = [f"[{LOCAL_PROXY_HOST}]", "127.0.0.1"]
        else:
            proxy_hosts = [LOCAL_PROXY_HOST]

        for p_host in proxy_hosts:
            proxy_url = f"socks5h://{p_host}:{LOCAL_PROXY_PORT}"
            proxy_user, proxy_pass = proxy_server.get_proxy_credentials()
            cmd = [
                "curl", "-s",
                "-w", "\n%{time_total} %{http_code}",
                "-x", proxy_url,
                url,
                "--max-time", "5"
            ]
            if proxy_user is not None and proxy_pass is not None:
                cmd.extend(["--proxy-user", f"{proxy_user}:{proxy_pass}"])
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=6)
                if res.returncode == 0:
                    lines = res.stdout.strip().splitlines()
                    if len(lines) >= 2:
                        ip = lines[0].strip()
                        time_info = lines[1].strip().split()
                        if len(time_info) == 2:
                            total_time_str, http_code = time_info
                            if http_code == "200" and ip:
                                latency_ms = int(float(total_time_str) * 1000)
                                return {"ok": True, "ip": ip, "latency_ms": latency_ms}
            except Exception:
                pass
        return None

    try:
        result = _curl_check_ip("http://ip.sb")
        if result:
            return result
        result = _curl_check_ip("http://api.ipify.org")
        if result:
            return result
            
        # 此时外网测试失败，检测本地代理端口是否依然能连通。若仍能连通，直接抛出出口测试失败，不调用占用诊断
        port_still_listening = False
        test_sock = None
        try:
            test_sock = socket.socket(af, socket.SOCK_STREAM)
            test_sock.settimeout(1.0)
            connect_host = LOCAL_PROXY_HOST
            if connect_host in ("::", "0.0.0.0", ""):
                connect_host = "::1" if is_ipv6 else "127.0.0.1"
            try:
                test_sock.connect((connect_host, LOCAL_PROXY_PORT))
                port_still_listening = True
            except Exception:
                if connect_host == "::1":
                    test_sock.close()
                    test_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    test_sock.settimeout(1.0)
                    test_sock.connect(("127.0.0.1", LOCAL_PROXY_PORT))
                    port_still_listening = True
        except Exception:
            pass
        finally:
            if test_sock is not None:
                try:
                    test_sock.close()
                except Exception:
                    pass

        if not port_still_listening:
            diag = vpn_utils.diagnose_local_obstructions(LOCAL_PROXY_PORT, host=LOCAL_PROXY_HOST)
            if diag:
                return {"ok": False, "error": f"出口连接测试失败 | 本机诊断结果: {diag[1]}"}
            
        return {"ok": False, "error": "出口连接测试失败 (ip.sb 和 api.ipify.org 均无法连通，可能是节点已失效或 VPS 防火墙限制了 UDP/TCP 出站端口)"}
    except Exception as e:
        return {"ok": False, "error": f"出口连接测试异常: {e}"}

def reset_proxy_failure_counter(node_id: str = "") -> None:
    global consecutive_proxy_failures, last_proxy_failure_node_id
    with lock:
        consecutive_proxy_failures = 0
        last_proxy_failure_node_id = node_id

def record_proxy_failure(node_id: str) -> int:
    global consecutive_proxy_failures, last_proxy_failure_node_id
    with lock:
        if node_id != last_proxy_failure_node_id:
            consecutive_proxy_failures = 0
            last_proxy_failure_node_id = node_id
        consecutive_proxy_failures += 1
        return consecutive_proxy_failures

def background_proxy_checker() -> None:
    global last_checker_heartbeat, is_connecting
    time.sleep(30)
    while True:
        last_checker_heartbeat = time.time()
        try:
            if is_connecting:
                time.sleep(5)
                continue

            checked_node_id = active_openvpn_node_id
            res = check_proxy_health()
            if checked_node_id != active_openvpn_node_id:
                continue
            if res["ok"]:
                reset_proxy_failure_counter(checked_node_id)
                set_state(
                    proxy_ok=True,
                    proxy_ip=res["ip"],
                    proxy_latency_ms=res["latency_ms"],
                    proxy_error=""
                )
                log_to_json("INFO", "Proxy", f"代理可用，IP: {res['ip']}, 延迟: {res['latency_ms']} ms")
            else:
                error_msg = res.get("error", "未知错误")
                failure_count = record_proxy_failure(checked_node_id) if checked_node_id else 0
                process_exited = bool(checked_node_id) and not active_openvpn_running()
                should_recover = process_exited or failure_count >= PROXY_FAILURE_THRESHOLD
                if checked_node_id:
                    print(f"[警告] {LOCAL_PROXY_PORT} 端口本地代理当前不可用！原因: {error_msg}", flush=True)
                    log_to_json(
                        "WARNING",
                        "Proxy",
                        f"代理不可用 ({failure_count}/{PROXY_FAILURE_THRESHOLD}): {error_msg}",
                    )
                display_error = error_msg
                if checked_node_id and not process_exited and not should_recover:
                    display_error = f"{error_msg}（连续失败 {failure_count}/{PROXY_FAILURE_THRESHOLD}，暂不切换）"
                set_state(
                    proxy_ok=False,
                    proxy_ip="-",
                    proxy_latency_ms=0,
                    proxy_error=display_error,
                )

                # A dead OpenVPN process is recovered immediately. Transient
                # external probe failures must cross the configured threshold.
                if checked_node_id and should_recover:
                    reset_proxy_failure_counter(checked_node_id)
                    ui_cfg = load_ui_config()
                    routing_mode = ui_cfg.get("routing_mode", "auto")
                    if routing_mode != "fixed_ip":
                        with lock:
                            nodes = read_nodes()
                            active_node = next((n for n in nodes if n.get("id") == checked_node_id), None)
                            if active_node:
                                mark_blacklisted(active_node, f"代理连通性检测失败: {error_msg}")
                                active_node["probe_status"] = "unavailable"
                                write_json(NODES_FILE, nodes)
                        auto_switch_node()
                    else:
                        print(f"[代理守护线程] 固定 IP 模式下代理不可用，正在尝试重启连接同一节点: {checked_node_id}", flush=True)
                        try:
                            connect_node(checked_node_id)
                        except Exception as e:
                            print(f"[代理守护线程] 重启固定节点失败: {e}", flush=True)
        except Exception as e:
            print(f"[错误] 代理后台检测发生异常: {e}", flush=True)
            log_to_json("ERROR", "Proxy", f"检测守护线程发生异常: {e}")
        time.sleep(30)

def active_node_pinger() -> None:
    global last_pinger_heartbeat
    while True:
        last_pinger_heartbeat = time.time()
        try:
            if active_openvpn_running() and active_openvpn_node_id:
                nodes = read_nodes()
                node = next((n for n in nodes if n.get("id") == active_openvpn_node_id), None)
                if node:
                    ip = node.get("ip") or node.get("remote_host")
                    port = parse_int(node.get("remote_port"))
                    fallback = parse_int(node.get("ping"))
                    if ip:
                        latency = vpn_utils.ping_latency_ms(ip, port, fallback)
                        if latency > 0:
                            set_state(active_node_latency=f"{latency} ms")
                        else:
                            set_state(active_node_latency="检测超时")
                    else:
                        set_state(active_node_latency="检测超时")
                else:
                    set_state(active_node_latency="检测超时")
            elif is_connecting:
                set_state(active_node_latency="测试中...")
            else:
                set_state(active_node_latency="无活动连接")
        except Exception as e:
            print(f"[ERROR] active_node_pinger error: {e}", flush=True)
        time.sleep(10)


class Handler(BaseHTTPRequestHandler):
    def get_secret_path(self) -> str:
        ui_cfg = load_ui_config()
        return ui_cfg.get("secret_path", "EJsW2EeBo9lY")

    def is_authorized(self) -> bool:
        ui_cfg = load_ui_config()
        pwd = ui_cfg.get("password")
        if not pwd:
            print("[Auth] 管理后台密码为空，已拒绝访问。请检查 ui_auth.json。", flush=True)
            return False
        
        cookie_header = self.headers.get("Cookie", "")
        cookies = {}
        if cookie_header:
            for item in cookie_header.split(";"):
                item = item.strip()
                if "=" in item:
                    k, v = item.split("=", 1)
                    cookies[k.strip()] = v.strip()
        
        session_token = cookies.get("session")
        if not session_token:
            return False
            
        purge_expired_sessions()
        with lock:
            exp_time = active_sessions.get(session_token)
            if exp_time is not None and exp_time > time.time():
                return True
        return False

    def validate_path(self) -> str:
        secret_path = self.get_secret_path()
        request_path = urllib.parse.urlsplit(self.path).path
        if not secret_path:
            return request_path
        if request_path == f"/{secret_path}":
            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", f"/{secret_path}/")
            self.end_headers()
            return ""
        prefix = f"/{secret_path}/"
        if request_path.startswith(prefix):
            return "/" + request_path[len(prefix):]
        self.send_response(HTTPStatus.NOT_FOUND)
        self.end_headers()
        return ""

    def log_message(self, format: str, *args: Any) -> None:
        print(f"[{self.log_date_time_string()}] {format % args}", flush=True)

    def send_bytes(self, body: bytes, content_type: str, status: HTTPStatus = HTTPStatus.OK) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, data: Any, status: HTTPStatus = HTTPStatus.OK) -> None:
        self.send_bytes(json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", status)

    def read_request_body(self, max_bytes: int = 65536) -> bytes:
        length = parse_int(self.headers.get("Content-Length"))
        if length < 0:
            raise ValueError("Content-Length 无效")
        if length > max_bytes:
            raise ValueError(f"请求体过大，最大允许 {max_bytes} 字节")
        return self.rfile.read(length) if length > 0 else b""

    def read_json_body(self, max_bytes: int = 65536) -> dict[str, Any]:
        body = self.read_request_body(max_bytes)
        if not body:
            return {}
        data = json.loads(body.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("请求 JSON 必须是对象")
        return data

    def do_GET(self) -> None:
        effective_path = self.validate_path()
        if effective_path == "": return
        
        if not self.is_authorized():
            if effective_path in ("/", "/index.html"):
                self.send_bytes(LOGIN_HTML.encode("utf-8"), "text/html; charset=utf-8")
                return
            else:
                self.send_json({"error": "Unauthorized"}, HTTPStatus.UNAUTHORIZED)
                return
                
        if effective_path in ("/", "/index.html"):
            self.send_bytes(INDEX_HTML.encode("utf-8"), "text/html; charset=utf-8")
        elif effective_path == "/api/nodes":
            global last_active_ping_time, last_active_latency, active_openvpn_node_id
            nodes = read_nodes()
            connection_state = get_state()
            connection_ready = connection_ready_for_ui(connection_state)
            active_node = next((n for n in nodes if connection_ready and n.get("id") == active_openvpn_node_id), None)
            for n in nodes:
                n["active"] = bool(connection_ready and n.get("id") == active_openvpn_node_id)
            if active_node:
                ip = active_node.get("ip") or active_node.get("remote_host")
                if ip:
                    now = time.time()
                    if now - last_active_ping_time > 15.0:
                        last_active_ping_time = now
                        def bg_ping(ip_addr: str, port: int, fallback: int) -> None:
                            global last_active_latency
                            try:
                                latency = vpn_utils.ping_latency_ms(ip_addr, port, fallback)
                                if latency > 0:
                                    last_active_latency = latency
                            except Exception:
                                pass
                        threading.Thread(
                            target=bg_ping, 
                            args=(ip, parse_int(active_node.get("remote_port")), parse_int(active_node.get("ping"))),
                            daemon=True
                        ).start()
                    if last_active_latency > 0:
                        active_node["latency_ms"] = last_active_latency
            purity_cache = load_purity_cache()
            now_ts = int(time.time())
            stripped_nodes = []
            for n in nodes:
                stripped = n.copy()
                if "config_text" in stripped:
                    del stripped["config_text"]
                node_ip = str(n.get("ip") or n.get("remote_host") or "")
                cached = purity_cache.get(node_ip) if node_ip else None
                if purity_entry_fresh(cached, now_ts):
                    stripped["purity"] = cached
                stripped_nodes.append(stripped)
            self.send_json({"nodes": stripped_nodes, "state": get_state()})
        elif effective_path == "/api/scamalytics_config":
            settings = scamalytics_settings()
            self.send_json({
                "ok": True,
                "configured": bool(settings["user"] and settings["key"]),
                "user": settings["user"],
                "key_masked": mask_secret(settings["key"]),
                "host": settings["host"],
                "source": settings["source"],
                "today_used": scamalytics_quota_used_today(),
                "daily_limit": SCAMALYTICS_DAILY_LIMIT,
            })
        elif effective_path == "/api/check_update":
            try:
                self.send_json(check_latest_release())
            except Exception as exc:
                self.send_json(
                    {"ok": False, "error": f"无法检查 GitHub 正式版更新: {exc}"},
                    HTTPStatus.BAD_GATEWAY,
                )
        elif effective_path.startswith("/configs/"):
            filename = urllib.parse.unquote(effective_path.removeprefix("/configs/"))
            with lock:
                nodes = read_nodes()
                node = next((n for n in nodes if Path(n.get("config_file", "")).name == filename), None)
            if node and node.get("config_text"):
                self.send_bytes(node["config_text"].encode("utf-8"), "application/x-openvpn-profile")
            else:
                self.send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)
        elif effective_path == "/api/gateway_status":
            web_ui_status = {
                "name": "Web 管理服务",
                "status": "running",
                "details": f"监听地址: {load_ui_config().get('host', UI_HOST)}:{load_ui_config().get('port', UI_PORT)}",
                "error": ""
            }
            proxy_ok = False
            proxy_err = ""
            is_ipv6 = ":" in LOCAL_PROXY_HOST
            af = socket.AF_INET6 if is_ipv6 else socket.AF_INET
            s = None
            try:
                s = socket.socket(af, socket.SOCK_STREAM)
                s.settimeout(0.5)
                connect_host = LOCAL_PROXY_HOST
                if connect_host in ("::", "0.0.0.0", ""):
                    connect_host = "::1" if is_ipv6 else "127.0.0.1"
                try:
                    s.connect((connect_host, LOCAL_PROXY_PORT))
                    proxy_ok = True
                except Exception:
                    if connect_host == "::1":
                        s.close()
                        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        s.settimeout(0.5)
                        s.connect(("127.0.0.1", LOCAL_PROXY_PORT))
                        proxy_ok = True
                    else:
                        raise
            except Exception as e:
                diag = vpn_utils.diagnose_local_obstructions(LOCAL_PROXY_PORT, host=LOCAL_PROXY_HOST)
                proxy_err = diag[1] if diag else f"本地代理网关无法连通: {e}"
            finally:
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass
            proxy_gateway_status = {
                "name": "本地代理网关",
                "status": "running" if proxy_ok else "stopped",
                "details": f"监听地址: {LOCAL_PROXY_HOST}:{LOCAL_PROXY_PORT}",
                "error": proxy_err
            }
            ovpn_ok = active_openvpn_running()
            ovpn_err = ""
            ovpn_details = "未连接"
            if ovpn_ok:
                ovpn_details = f"已连接节点: {active_openvpn_node_id}"
                if sys.platform.startswith("linux"):
                    if not Path("/sys/class/net/tun0").exists():
                        ovpn_err = "[警告] 虚拟网卡 (tun0) 未启用，可能存在策略路由配置问题。"
            else:
                if active_openvpn_node_id:
                    ovpn_err = "连接已中断或 OpenVPN 核心程序异常退出。"
                    ovpn_details = f"尝试连接节点 {active_openvpn_node_id} 失败"
            openvpn_status = {
                "name": "OpenVPN 核心连接",
                "status": "running" if ovpn_ok else "stopped",
                "details": ovpn_details,
                "error": ovpn_err
            }
            now = time.time()
            server_uptime = now - server_start_time
            collector_ok = (last_collector_heartbeat > 0.0 and now - last_collector_heartbeat < (CHECK_INTERVAL_SECONDS * 1.5)) or (server_uptime < 15.0)
            collector_status = {
                "name": "节点同步守护线程",
                "status": "running" if collector_ok else "stopped",
                "details": f"上次心跳: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(last_collector_heartbeat)) if last_collector_heartbeat > 0 else '等待启动'}",
                "error": "" if collector_ok else "线程可能已异常终止，导致无法在后台拉取和测速新节点。"
            }
            checker_ok = (last_checker_heartbeat > 0.0 and now - last_checker_heartbeat < 90.0) or (server_uptime < 35.0)
            checker_status = {
                "name": "出口检测守护线程",
                "status": "running" if checker_ok else "stopped",
                "details": f"上次心跳: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(last_checker_heartbeat)) if last_checker_heartbeat > 0 else '等待启动'}",
                "error": "" if checker_ok else "线程可能已挂起或终止，导致无法实时获取代理出口状态。"
            }
            pinger_ok = (last_pinger_heartbeat > 0.0 and now - last_pinger_heartbeat < 30.0) or (server_uptime < 15.0)
            pinger_status = {
                "name": "延迟测速守护线程",
                "status": "running" if pinger_ok else "stopped",
                "details": f"上次心跳: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(last_pinger_heartbeat)) if last_pinger_heartbeat > 0 else '等待启动'}",
                "error": "" if pinger_ok else "线程可能已中止，无法实时刷新活动节点的 Ping 延迟。"
            }
            self.send_json({
                "ok": True,
                "services": [
                    web_ui_status,
                    proxy_gateway_status,
                    openvpn_status,
                    collector_status,
                    checker_status,
                    pinger_status
                ]
            })
        elif effective_path == "/api/logs":
            logs_dir = DATA_DIR / "logs"
            date_str = time.strftime("%Y-%m-%d", time.localtime())
            log_file = logs_dir / f"{date_str}.json"
            entries: list[dict[str, Any]] = []
            if log_file.exists():
                try:
                    with lock:
                        entries = read_recent_log_entries(log_file)
                except Exception as e:
                    print(f"[API Logs] Error reading log file: {e}", flush=True)
            self.send_json({"logs": entries})
        else:
            self.send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        global is_connecting
        effective_path = self.validate_path()
        if effective_path == "": return
        
        if effective_path == "/api/login":
            try:
                payload = self.read_json_body()
                input_pwd = str(payload.get("password") or "")
                input_uname = str(payload.get("username") or "")
                
                ui_cfg = load_ui_config()
                expected_pwd = ui_cfg.get("password", "")
                expected_uname = ui_cfg.get("username", "admin")
                
                password_matches = bool(expected_pwd) and secrets.compare_digest(input_pwd, str(expected_pwd))
                username_matches = secrets.compare_digest(input_uname, str(expected_uname))
                if password_matches and username_matches:
                    token = uuid.uuid4().hex
                    purge_expired_sessions()
                    with lock:
                        active_sessions[token] = time.time() + 30 * 24 * 3600
                    body = json.dumps({"ok": True}).encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    secret_path = self.get_secret_path()
                    cookie_path = f"/{secret_path}/" if secret_path else "/"
                    self.send_header("Set-Cookie", f"session={token}; Path={cookie_path}; HttpOnly; SameSite=Lax; Max-Age=2592000")
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_json({"ok": False, "error": "用户名或密码不正确，请重新输入"}, HTTPStatus.FORBIDDEN)
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if effective_path == "/api/logout":
            try:
                cookie_header = self.headers.get("Cookie", "")
                cookies = {}
                if cookie_header:
                    for item in cookie_header.split(";"):
                        item = item.strip()
                        if "=" in item:
                            k, v = item.split("=", 1)
                            cookies[k.strip()] = v.strip()
                session_token = cookies.get("session")
                if session_token:
                    with lock:
                        active_sessions.pop(session_token, None)
                secret_path = self.get_secret_path()
                cookie_path = f"/{secret_path}/" if secret_path else "/"
                body = json.dumps({"ok": True}).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Set-Cookie", f"session=; Path={cookie_path}; HttpOnly; SameSite=Lax; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT")
                self.end_headers()
                self.wfile.write(body)
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if not self.is_authorized():
            self.send_json({"error": "Unauthorized"}, HTTPStatus.UNAUTHORIZED)
            return

        if effective_path == "/api/update_credentials":
            try:
                payload = self.read_json_body()
                new_username = str(payload.get("username") or "").strip()
                new_password = str(payload.get("password") or "")
                new_port = payload.get("port")
                new_suffix = str(payload.get("secret_path") or "").strip()
                
                ui_cfg = load_ui_config()
                if not new_username or (not new_password and not ui_cfg.get("password")):
                    self.send_json({"ok": False, "error": "用户名不能为空；首次设置时密码不能为空"}, HTTPStatus.BAD_REQUEST)
                    return
                
                try:
                    new_port_int = int(new_port)
                    if not (1 <= new_port_int <= 65535):
                        raise ValueError()
                except (TypeError, ValueError):
                    self.send_json({"ok": False, "error": "网页管理端口范围必须是 1 至 65535"}, HTTPStatus.BAD_REQUEST)
                    return

                if not new_suffix or not re.match(r"^[A-Za-z0-9]+$", new_suffix):
                    self.send_json({"ok": False, "error": "安全后缀仅能由英文字母和数字组成"}, HTTPStatus.BAD_REQUEST)
                    return

                expected_username = ui_cfg.get("username", "")
                expected_password = ui_cfg.get("password", "")
                expected_port = ui_cfg.get("port", 8787)
                expected_suffix = ui_cfg.get("secret_path", "EJsW2EeBo9lY")

                if ports_conflict(new_port_int, ui_cfg.get("proxy_port", 7928)):
                    self.send_json({"ok": False, "error": "网页管理端口不能与代理出站端口相同"}, HTTPStatus.BAD_REQUEST)
                    return

                ui_cfg["username"] = new_username
                if new_password:
                    ui_cfg["password"] = new_password
                ui_cfg["port"] = new_port_int
                ui_cfg["secret_path"] = new_suffix
                
                auth_file = DATA_DIR / "ui_auth.json"
                reauth_required = new_username != expected_username or (new_password and new_password != expected_password)
                with lock:
                    DATA_DIR.mkdir(exist_ok=True, parents=True)
                    write_json(auth_file, ui_cfg)
                    if reauth_required:
                        active_sessions.clear()
                
                restart_needed = (new_port_int != expected_port or new_suffix != expected_suffix)
                if restart_needed:
                    self.send_json({"ok": True, "restart_needed": True, "reauth_required": reauth_required, "message": "配置更新成功，网页管理端口或路径已变更，将在 2 秒内重启..."})
                    
                    schedule_delayed_restart(2.0, "管理后台安全配置更新")
                else:
                    self.send_json({"ok": True, "restart_needed": False, "reauth_required": reauth_required, "message": "账号密码配置更新成功，已即时生效！"})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        elif effective_path == "/api/update_settings":
            try:
                payload = self.read_json_body()
                
                new_proxy_port = payload.get("proxy_port")
                routing_mode = str(payload.get("routing_mode") or "auto").strip()
                force_country = normalize_routing_country(payload.get("force_country"), read_nodes())
                routing_ip_type = str(payload.get("routing_ip_type") or "all").strip()
                probe_concurrency_raw = payload.get("probe_concurrency")
                probe_concurrency_value: int | None = None
                if probe_concurrency_raw is not None:
                    try:
                        probe_concurrency_value = int(probe_concurrency_raw)
                        if not (1 <= probe_concurrency_value <= 10):
                            raise ValueError()
                    except (TypeError, ValueError):
                        self.send_json({"ok": False, "error": "节点探测并发数必须是 1 至 10 之间的整数"}, HTTPStatus.BAD_REQUEST)
                        return
                auto_check_raw = payload.get("auto_check_enabled")
                auto_check_value: bool | None = None
                if auto_check_raw is not None:
                    auto_check_value = bool(auto_check_raw)
                check_interval_raw = payload.get("check_interval_minutes")
                check_interval_value: int | None = None
                if check_interval_raw is not None:
                    try:
                        check_interval_value = int(check_interval_raw)
                        if not (1 <= check_interval_value <= 120):
                            raise ValueError()
                    except (TypeError, ValueError):
                        self.send_json({"ok": False, "error": "自动检测周期必须是 1 至 120 分钟之间的整数"}, HTTPStatus.BAD_REQUEST)
                        return
                auto_fetch_raw = payload.get("auto_fetch_enabled")
                auto_fetch_value: bool | None = None
                if auto_fetch_raw is not None:
                    auto_fetch_value = bool(auto_fetch_raw)
                fetch_interval_raw = payload.get("fetch_interval_minutes")
                fetch_interval_value: int | None = None
                if fetch_interval_raw is not None:
                    try:
                        fetch_interval_value = int(fetch_interval_raw)
                        if not (1 <= fetch_interval_value <= 120):
                            raise ValueError()
                    except (TypeError, ValueError):
                        self.send_json({"ok": False, "error": "增量同步周期必须是 1 至 120 分钟之间的整数"}, HTTPStatus.BAD_REQUEST)
                        return
                new_proxy_user = str(payload.get("proxy_user") or "").strip()
                new_proxy_pass = str(payload.get("proxy_pass") or "")
                new_proxy_mode = normalize_proxy_mode(payload.get("proxy_mode"))
                if new_proxy_user and (not (3 <= len(new_proxy_user) <= 32) or not re.fullmatch(r"[A-Za-z0-9_-]+", new_proxy_user)):
                    self.send_json({"ok": False, "error": "代理账号需 3-32 位字母/数字/_/-"}, HTTPStatus.BAD_REQUEST)
                    return
                if new_proxy_pass and (not (8 <= len(new_proxy_pass) <= 64) or any(c.isspace() for c in new_proxy_pass)):
                    self.send_json({"ok": False, "error": "代理密码需 8-64 位且不能含空格"}, HTTPStatus.BAD_REQUEST)
                    return
                
                try:
                    new_proxy_port_int = int(new_proxy_port)
                    if not (1024 <= new_proxy_port_int <= 65535):
                        raise ValueError()
                except (TypeError, ValueError):
                    self.send_json({"ok": False, "error": "代理出站端口范围必须是 1024 至 65535"}, HTTPStatus.BAD_REQUEST)
                    return
                
                if routing_mode not in ("auto", "fixed_ip", "fixed_region", "favorites"):
                    self.send_json({"ok": False, "error": "无效的路由配置模式"}, HTTPStatus.BAD_REQUEST)
                    return
                if routing_mode == "fixed_region" and not force_country:
                    self.send_json({"ok": False, "error": "启用固定地区前，请先选择一个要锁定的国家"}, HTTPStatus.BAD_REQUEST)
                    return
                if routing_ip_type not in ("all", "residential", "hosting"):
                    self.send_json({"ok": False, "error": "无效的IP出站类型过滤"}, HTTPStatus.BAD_REQUEST)
                    return
                
                ui_cfg = load_ui_config()
                expected_proxy_port = ui_cfg.get("proxy_port", 7928)
                fixed_node_id = current_fixed_node_id(ui_cfg) if routing_mode == "fixed_ip" else ""
                
                if ports_conflict(ui_cfg.get("port", 8787), new_proxy_port_int):
                    self.send_json({"ok": False, "error": "代理出站端口不能与网页管理端口相同"}, HTTPStatus.BAD_REQUEST)
                    return
                if routing_mode == "fixed_ip" and not fixed_node_id:
                    self.send_json({"ok": False, "error": "启用固定 IP 前，请先连接一个要锁定的节点"}, HTTPStatus.BAD_REQUEST)
                    return
                
                dispatch_mode = normalize_dispatch_mode(payload.get("dispatch_mode"), routing_mode)
                ui_cfg["proxy_port"] = new_proxy_port_int
                ui_cfg["routing_mode"] = routing_mode
                ui_cfg["dispatch_mode"] = dispatch_mode
                ui_cfg["force_country"] = force_country
                ui_cfg["routing_ip_type"] = routing_ip_type
                if probe_concurrency_value is not None:
                    ui_cfg["probe_concurrency"] = probe_concurrency_value
                if auto_check_value is not None:
                    ui_cfg["auto_check_enabled"] = auto_check_value
                if check_interval_value is not None:
                    ui_cfg["check_interval_minutes"] = check_interval_value
                if auto_fetch_value is not None:
                    ui_cfg["auto_fetch_enabled"] = auto_fetch_value
                if fetch_interval_value is not None:
                    ui_cfg["fetch_interval_minutes"] = fetch_interval_value
                old_proxy_user = str(ui_cfg.get("proxy_user") or "")
                old_proxy_pass = str(ui_cfg.get("proxy_pass") or "")
                old_proxy_mode = normalize_proxy_mode(ui_cfg.get("proxy_mode"))
                if new_proxy_user:
                    ui_cfg["proxy_user"] = new_proxy_user
                if new_proxy_pass:
                    ui_cfg["proxy_pass"] = new_proxy_pass
                ui_cfg["proxy_mode"] = new_proxy_mode
                proxy_auth_changed = (
                    (bool(new_proxy_user) and new_proxy_user != old_proxy_user)
                    or (bool(new_proxy_pass) and new_proxy_pass != old_proxy_pass)
                    or new_proxy_mode != old_proxy_mode
                )
                if routing_mode == "favorites":
                    ui_cfg["fav_fail_fallback"] = False
                if routing_mode == "fixed_ip":
                    ui_cfg["fixed_node_id"] = fixed_node_id
                
                auth_file = DATA_DIR / "ui_auth.json"
                with lock:
                    DATA_DIR.mkdir(exist_ok=True, parents=True)
                    write_json(auth_file, ui_cfg)

                if proxy_auth_changed:
                    write_proxy_env_file(
                        str(ui_cfg.get("proxy_user") or ""),
                        str(ui_cfg.get("proxy_pass") or ""),
                        new_proxy_mode,
                    )
                    os.environ["LOCAL_PROXY_USER"] = str(ui_cfg.get("proxy_user") or "")
                    os.environ["LOCAL_PROXY_PASS"] = str(ui_cfg.get("proxy_pass") or "")
                    os.environ["LOCAL_PROXY_MODE"] = new_proxy_mode
                    os.environ["LOCAL_PROXY_HOST"] = "0.0.0.0"

                policy_message = enforce_active_node_allowed_by_routing(ui_cfg, "路由设置已更新")

                restart_needed = (new_proxy_port_int != expected_proxy_port) or proxy_auth_changed
                if restart_needed:
                    self.send_json({"ok": True, "restart_needed": True, "message": "配置更新成功，代理设置变更，将在 2 秒内重启..."})
                    
                    schedule_delayed_restart(2.0, "代理出站端口变更")
                else:
                    if is_auto_dispatch(ui_cfg):
                        threading.Thread(target=reconcile_auto_dispatch, args=("网络设置更新",), daemon=True).start()
                    message = policy_message or "配置更新成功，已即时生效！"
                    self.send_json({"ok": True, "restart_needed": False, "message": message})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        elif effective_path == "/api/update_routing":
            try:
                payload = self.read_json_body()
                routing_mode = str(payload.get("routing_mode") or "auto").strip()
                force_country = normalize_routing_country(payload.get("force_country"), read_nodes())
                routing_ip_type = str(payload.get("routing_ip_type") or "all").strip()
                fav_fail_fallback = False
                
                if routing_mode not in ("auto", "fixed_ip", "fixed_region", "favorites"):
                    self.send_json({"ok": False, "error": "无效的路由配置模式"}, HTTPStatus.BAD_REQUEST)
                    return
                if routing_mode == "fixed_region" and not force_country:
                    self.send_json({"ok": False, "error": "启用固定地区前，请先选择一个要锁定的国家"}, HTTPStatus.BAD_REQUEST)
                    return
                if routing_ip_type not in ("all", "residential", "hosting"):
                    self.send_json({"ok": False, "error": "无效的IP出站类型过滤"}, HTTPStatus.BAD_REQUEST)
                    return
                
                ui_cfg = load_ui_config()
                fixed_node_id = current_fixed_node_id(ui_cfg) if routing_mode == "fixed_ip" else ""
                if routing_mode == "fixed_ip" and not fixed_node_id:
                    self.send_json({"ok": False, "error": "启用固定 IP 前，请先连接一个要锁定的节点"}, HTTPStatus.BAD_REQUEST)
                    return

                dispatch_mode = normalize_dispatch_mode(payload.get("dispatch_mode"), routing_mode)
                ui_cfg["routing_mode"] = routing_mode
                ui_cfg["dispatch_mode"] = dispatch_mode
                ui_cfg["force_country"] = force_country
                ui_cfg["routing_ip_type"] = routing_ip_type
                ui_cfg["fav_fail_fallback"] = fav_fail_fallback
                if routing_mode == "fixed_ip":
                    ui_cfg["fixed_node_id"] = fixed_node_id
                ui_cfg.pop("enable_force_country", None)
                
                auth_file = DATA_DIR / "ui_auth.json"
                with lock:
                    DATA_DIR.mkdir(exist_ok=True, parents=True)
                    write_json(auth_file, ui_cfg)

                policy_message = enforce_active_node_allowed_by_routing(ui_cfg, "出站路由配置已更新")
                if is_auto_dispatch(ui_cfg):
                    threading.Thread(target=reconcile_auto_dispatch, args=("出站路由配置更新",), daemon=True).start()
                
                self.send_json({"ok": True, "message": policy_message or "出站路由配置更新成功，已即时生效！"})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        elif effective_path == "/api/toggle_favorite":
            try:
                payload = self.read_json_body()
                node_id = str(payload.get("id") or "").strip()
                if not node_id:
                    self.send_json({"ok": False, "error": "节点 ID 不能为空"}, HTTPStatus.BAD_REQUEST)
                    return
                
                ui_cfg = load_ui_config()
                fav_ids = ui_cfg.get("favorite_node_ids", [])
                if not isinstance(fav_ids, list):
                    fav_ids = []
                
                if node_id in fav_ids:
                    fav_ids.remove(node_id)
                else:
                    fav_ids.append(node_id)
                
                ui_cfg["favorite_node_ids"] = fav_ids
                auth_file = DATA_DIR / "ui_auth.json"
                with lock:
                    DATA_DIR.mkdir(exist_ok=True, parents=True)
                    write_json(auth_file, ui_cfg)

                policy_message = None
                if ui_cfg.get("routing_mode") == "favorites":
                    policy_message = enforce_active_node_allowed_by_routing(ui_cfg, "收藏列表已更新")
                
                self.send_json({"ok": True, "favorite_node_ids": fav_ids, "message": policy_message or ""})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if effective_path == "/api/check":
            try:
                self.send_json({"ok": True, "message": maintain_valid_nodes(force=True)})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/refresh_nodes":
            try:
                payload = self.read_json_body()
                if "discovery_countries" in payload:
                    discovery_countries = persist_discovery_countries(
                        payload.get("discovery_countries")
                    )
                else:
                    discovery_countries = normalize_discovery_countries(
                        load_ui_config().get("discovery_countries")
                    )
                if maintenance_lock.locked():
                    self.send_json({
                        "ok": True,
                        "message": "节点同步或检测任务正在运行，国家范围已保存",
                        "running": True,
                        "discovery_countries": discovery_countries,
                    })
                else:
                    threading.Thread(target=incremental_fetch_nodes, daemon=True).start()
                    self.send_json({
                        "ok": True,
                        "message": "已在后台启动节点增量同步（作为生产者入池，不触发测活）",
                        "running": True,
                        "discovery_countries": discovery_countries,
                    })
            except ValueError as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/scamalytics_config":
            try:
                payload = self.read_json_body()
                if payload.get("clear"):
                    with lock:
                        try:
                            SCAMALYTICS_CONFIG_FILE.unlink()
                        except OSError:
                            pass
                    self.send_json({"ok": True, "message": "已清除面板保存的 Scamalytics 配置，将回退到环境变量或兜底数据源。"})
                    return
                new_user = str(payload.get("user") or "").strip()
                new_key = str(payload.get("key") or "").strip()
                new_host = str(payload.get("host") or "").strip()
                if not new_key:
                    new_key = scamalytics_settings()["key"]
                if not (1 <= len(new_user) <= 64) or any(c.isspace() for c in new_user):
                    self.send_json({"ok": False, "error": "API 用户名需 1-64 位且不能含空格"}, HTTPStatus.BAD_REQUEST)
                    return
                if not (8 <= len(new_key) <= 128) or any(c.isspace() for c in new_key):
                    self.send_json({"ok": False, "error": "API Key 需 8-128 位且不能含空格（留空表示不修改）"}, HTTPStatus.BAD_REQUEST)
                    return
                if not new_host:
                    new_host = "api.scamalytics.com"
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9]", new_host):
                    self.send_json({"ok": False, "error": "API 主机格式不正确，应为欢迎邮件示例里的接口主机，如 api13.scamalytics.com"}, HTTPStatus.BAD_REQUEST)
                    return
                with lock:
                    DATA_DIR.mkdir(exist_ok=True, parents=True)
                    write_json(SCAMALYTICS_CONFIG_FILE, {"user": new_user, "key": new_key, "host": new_host})
                self.send_json({"ok": True, "message": "Scamalytics 配置已保存，立即生效，无需重启。"})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        elif effective_path == "/api/proxy_auth":
            try:
                payload = self.read_json_body()
                new_user = str(payload.get("user") or "").strip()
                new_pass = str(payload.get("password") or "")
                if not (3 <= len(new_user) <= 32) or not re.fullmatch(r"[A-Za-z0-9_-]+", new_user):
                    self.send_json({"ok": False, "error": "代理账号需 3-32 位字母/数字/_/-"}, HTTPStatus.BAD_REQUEST)
                    return
                if not (8 <= len(new_pass) <= 64) or any(c.isspace() for c in new_pass):
                    self.send_json({"ok": False, "error": "代理密码需 8-64 位且不能含空格"}, HTTPStatus.BAD_REQUEST)
                    return
                ui_cfg = load_ui_config()
                ui_cfg["proxy_user"] = new_user
                ui_cfg["proxy_pass"] = new_pass
                auth_file = DATA_DIR / "ui_auth.json"
                with lock:
                    DATA_DIR.mkdir(exist_ok=True, parents=True)
                    write_json(auth_file, ui_cfg)
                write_proxy_env_file(new_user, new_pass, normalize_proxy_mode(ui_cfg.get("proxy_mode")))
                os.environ["LOCAL_PROXY_USER"] = new_user
                os.environ["LOCAL_PROXY_PASS"] = new_pass
                os.environ["LOCAL_PROXY_HOST"] = "0.0.0.0"
                self.send_json({"ok": True, "restart_needed": True, "message": "代理账号已保存，服务将在 2 秒内重启，重启后需重新登录面板，再用新账号连接代理。"})
                schedule_delayed_restart(2.0, "代理账号已更新")
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        elif effective_path == "/api/test_nodes":
            try:
                payload = self.read_json_body(max_bytes=262144)
                node_ids = payload.get("ids", [])
                if not isinstance(node_ids, list):
                    self.send_json({"ok": False, "error": "节点 ID 列表无效"}, HTTPStatus.BAD_REQUEST)
                    return
                node_ids = [str(node_id or "").strip() for node_id in node_ids]
                node_ids = [node_id for node_id in node_ids if node_id]
                if len(node_ids) > MANUAL_TEST_NODE_LIMIT:
                    # 超过单次同步上限时，自动转由统一异步调度流水线平滑处理，杜绝冲突与超时
                    status_info = start_async_batch_test(node_ids)
                    self.send_json({"ok": True, "delegated_async": True, **status_info})
                    return
                tested_nodes = test_multiple_nodes(node_ids, priority=True)
                threading.Thread(target=reconcile_auto_dispatch, args=("手动批量检测完成",), daemon=True).start()
                self.send_json({"ok": True, "nodes": tested_nodes})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/test_nodes_async":
            try:
                payload = self.read_json_body(max_bytes=262144)
                node_ids = payload.get("ids", [])
                if not isinstance(node_ids, list):
                    self.send_json({"ok": False, "error": "节点 ID 列表无效"}, HTTPStatus.BAD_REQUEST)
                    return
                status_info = start_async_batch_test(node_ids)
                self.send_json({"ok": True, **status_info})
            except ValueError as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
            except RuntimeError as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.CONFLICT)
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/stop_test_nodes":
            try:
                self.read_request_body()
                status_info = stop_async_batch_test()
                self.send_json({"ok": True, **status_info})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/check_purity":
            try:
                payload = self.read_json_body(max_bytes=262144)
                node_ids = payload.get("ids", [])
                if not isinstance(node_ids, list):
                    self.send_json({"ok": False, "error": "节点 ID 列表无效"}, HTTPStatus.BAD_REQUEST)
                    return
                node_ids = [str(node_id or "").strip() for node_id in node_ids]
                node_ids = [node_id for node_id in node_ids if node_id]
                if len(node_ids) > PURITY_BATCH_LIMIT:
                    self.send_json({"ok": False, "error": f"单次最多检测 {PURITY_BATCH_LIMIT} 个节点"}, HTTPStatus.BAD_REQUEST)
                    return
                nodes_by_id = {str(n.get("id")): n for n in read_nodes() if n.get("id")}
                cache = load_purity_cache()
                now_ts = int(time.time())
                results: dict[str, dict] = {}
                quota_exceeded = False
                cache_dirty = False
                for node_id in node_ids:
                    node = nodes_by_id.get(node_id)
                    ip = str((node or {}).get("ip") or (node or {}).get("remote_host") or "")
                    if not node or not ip:
                        results[node_id] = {"error": "无IP"}
                        continue
                    cached = cache.get(ip)
                    if purity_entry_fresh(cached, now_ts):
                        entry = dict(cached)
                        entry["cached"] = True
                        results[node_id] = entry
                        continue
                    if quota_exceeded:
                        results[node_id] = {"error": "quota"}
                        continue
                    try:
                        with probe_budget.acquire():
                            entry = check_ip_purity(ip)
                    except PurityQuotaError:
                        quota_exceeded = True
                        results[node_id] = {"error": "quota"}
                        continue
                    except Exception as exc:
                        results[node_id] = {"error": str(exc)[:120]}
                        continue
                    cache[ip] = entry
                    cache_dirty = True
                    entry = dict(entry)
                    entry["cached"] = False
                    results[node_id] = entry
                if cache_dirty:
                    save_purity_cache(cache)
                self.send_json({"ok": True, "results": results, "quota_exceeded": quota_exceeded})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/disconnect":
            try:
                cancel_background_refill()
                cancel_pending_connection_attempt()
                ui_cfg = load_ui_config()
                ui_cfg["connection_enabled"] = False
                auth_file = DATA_DIR / "ui_auth.json"
                with lock:
                    DATA_DIR.mkdir(exist_ok=True, parents=True)
                    write_json(auth_file, ui_cfg)
                
                clear_active_connection_state("手动断开连接")
                global last_active_ping_time, last_active_latency
                last_active_ping_time = 0.0
                last_active_latency = 0
                global consecutive_proxy_failures, last_proxy_failure_node_id
                consecutive_proxy_failures = 0
                last_proxy_failure_node_id = ""
                self.send_json({"ok": True})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/connect":
            previous_node_id = active_openvpn_node_id if active_openvpn_running() else ""
            try:
                payload = self.read_json_body()
                self.send_json({"ok": True, "message": connect_node(str(payload.get("id") or ""))})
            except ConnectionCancelled as exc:
                self.send_json({"ok": False, "cancelled": True, "error": str(exc)}, HTTPStatus.CONFLICT)
            except RuntimeError as exc:
                if str(exc).startswith("当前已有"):
                    self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.CONFLICT)
                    return
                threading.Thread(
                    target=recover_after_manual_connect_failure,
                    args=(previous_node_id,),
                    daemon=True,
                ).start()
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            except Exception as exc:
                threading.Thread(
                    target=recover_after_manual_connect_failure,
                    args=(previous_node_id,),
                    daemon=True,
                ).start()
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/test_node":
            try:
                payload = self.read_json_body()
                node_id = str(payload.get("id") or "").strip()
                if not node_id:
                    self.send_json({"ok": False, "error": "节点 ID 不能为空"}, HTTPStatus.BAD_REQUEST)
                    return
                updated_node = test_node_by_id(node_id, priority=True)
                if updated_node.get("probe_status") == "available":
                    threading.Thread(target=reconcile_auto_dispatch, args=(f"单节点检测完成({node_id})",), daemon=True).start()
                self.send_json({"ok": True, "node": updated_node})
            except RuntimeError as exc:
                status = HTTPStatus.CONFLICT if "正在检测中" in str(exc) else HTTPStatus.INTERNAL_SERVER_ERROR
                self.send_json({"ok": False, "error": str(exc)}, status)
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/test_proxy":
            try:
                self.read_request_body()
                result = check_proxy_health()
                if result["ok"]:
                    set_state(
                        proxy_ok=True,
                        tunnel_ready=active_openvpn_running(),
                        proxy_ready=active_openvpn_running(),
                        proxy_ip=result["ip"],
                        proxy_latency_ms=result["latency_ms"],
                        proxy_error=""
                    )
                else:
                    set_state(
                        proxy_ok=False,
                        proxy_ready=False,
                        proxy_ip="-",
                        proxy_latency_ms=0,
                        proxy_error=result.get("error", "未知错误")
                    )
                self.send_json(result)
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        else:
            self.send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)

class Tee:
    def __init__(self, file_path: str):
        Path(file_path).parent.mkdir(exist_ok=True, parents=True)
        self.file = open(file_path, "a", encoding="utf-8")
        self.stdout = sys.stdout

    def write(self, data: str) -> None:
        self.stdout.write(data)
        self.file.write(data)
        self.file.flush()

    def flush(self) -> None:
        self.stdout.flush()
        self.file.flush()

    def isatty(self) -> bool:
        return self.stdout.isatty()

    def __getattr__(self, attr: str) -> Any:
        return getattr(self.stdout, attr)

def main() -> None:
    ensure_dirs()
    kill_existing_openvpn_processes()
    
    log_file = DATA_DIR / "vpngate.log"
    tee = Tee(str(log_file))
    sys.stdout = tee
    sys.stderr = tee

    write_json(
        STATE_FILE,
        {
            "api_url": API_URL,
            "mirror_url": MIRROR_HTTPS_URL,
            "target_valid_nodes": TARGET_VALID_NODES,
            "fetch_interval_seconds": FETCH_INTERVAL_SECONDS,
            "check_interval_seconds": CHECK_INTERVAL_SECONDS,
            "local_proxy": f"http://{'[' + LOCAL_PROXY_HOST + ']' if ':' in LOCAL_PROXY_HOST else LOCAL_PROXY_HOST}:{LOCAL_PROXY_PORT}",
            "active_openvpn_node_id": "",
            "last_fetch_status": "starting",
            "last_fetch_source": "",
            "last_check_message": "服务已启动，正在初始化网络并获取候选 VPN 节点...",
            "is_connecting": True,
            "tunnel_ready": False,
            "proxy_ready": False,
            "proxy_ok": False,
            "pending_node_id": "",
            "active_node_latency": "正在准备",
            "blacklisted_nodes": 0,
        },
    )
    threading.Thread(target=proxy_server.start_proxy_server, args=(LOCAL_PROXY_HOST, LOCAL_PROXY_PORT), daemon=True).start()
    
    # Wait for the gateway to officially start
    print("[网关] 正在启动代理网关...", flush=True)
    gateway_ready = False
    is_ipv6 = ":" in LOCAL_PROXY_HOST
    af = socket.AF_INET6 if is_ipv6 else socket.AF_INET
    for _ in range(30):
        s = None
        try:
            s = socket.socket(af, socket.SOCK_STREAM)
            s.settimeout(0.5)
            connect_host = LOCAL_PROXY_HOST
            if connect_host in ("::", "0.0.0.0", ""):
                connect_host = "::1" if is_ipv6 else "127.0.0.1"
            try:
                s.connect((connect_host, LOCAL_PROXY_PORT))
                gateway_ready = True
                break
            except Exception:
                if connect_host == "::1":
                    try:
                        s.close()
                        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        s.settimeout(0.5)
                        s.connect(("127.0.0.1", LOCAL_PROXY_PORT))
                        gateway_ready = True
                        break
                    except Exception:
                        pass
                raise
        except Exception:
            time.sleep(0.5)
        finally:
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
            
    if gateway_ready:
        print("[网关] 代理网关已成功启动监听，启动同步与检测脚本...", flush=True)
    else:
        print("[警告] 代理网关启动超时，继续执行脚本...", flush=True)

    threading.Thread(target=collector_loop, daemon=True).start()
    threading.Thread(target=ip_enrichment_loop, daemon=True).start()
    threading.Thread(target=background_proxy_checker, daemon=True).start()
    threading.Thread(target=active_node_pinger, daemon=True).start()
    
    ui_cfg = load_ui_config()
    ui_host = ui_cfg.get("host", UI_HOST)
    ui_port = bounded_int(ui_cfg.get("port"), UI_PORT, 1, 65535)
    
    print(f"UI: http://{ui_host}:{ui_port}/", flush=True)
    print(f"Proxy: http://{LOCAL_PROXY_HOST}:{LOCAL_PROXY_PORT}", flush=True)
    DualStackHTTPServer((ui_host, ui_port), Handler).serve_forever()

if __name__ == "__main__":
    main()
