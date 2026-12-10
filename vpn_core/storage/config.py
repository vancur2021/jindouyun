"""Unified User Configuration Persistence Manager."""
from __future__ import annotations

import secrets
import stat
from pathlib import Path
from typing import Any

from vpn_core.storage.base import atomic_write_json, safe_read_json, io_lock

__all__ = [
    "UserConfigManager",
    "generate_random_username",
    "generate_random_password",
    "bounded_int",
    "normalize_discovery_countries",
]


def generate_random_username() -> str:
    return "admin_" + "".join(secrets.choice("abcdefghjkmnpqrstuvwxyz23456789") for _ in range(6))


def generate_random_password() -> str:
    alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*"
    return "".join(secrets.choice(alphabet) for _ in range(12))


def bounded_int(val: Any, default: int, min_val: int, max_val: int) -> int:
    try:
        parsed = int(val)
        if min_val <= parsed <= max_val:
            return parsed
    except (TypeError, ValueError):
        pass
    return default


def normalize_discovery_countries(val: Any) -> list[str]:
    if not isinstance(val, list):
        return []
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in val:
        code = str(item or "").strip().upper()
        if code and code not in seen:
            seen.add(code)
            cleaned.append(code)
    return cleaned


class UserConfigManager:
    """Unified manager for user configurations (UI config & Scamalytics config) with atomic disk persistence."""

    def __init__(
        self,
        data_dir: Path | str,
        ui_host: str = "0.0.0.0",
        ui_port: int = 8787,
        local_proxy_port: int = 7928,
        auth_filename: str = "ui_auth.json",
        scamalytics_filename: str = "scamalytics_config.json",
        scamalytics_file: Path | str | None = None,
        auth_file: Path | str | None = None,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.ui_host = ui_host
        self.ui_port = ui_port
        self.local_proxy_port = local_proxy_port
        self.auth_file = Path(auth_file) if auth_file is not None else (self.data_dir / auth_filename)
        self.scamalytics_file = Path(scamalytics_file) if scamalytics_file is not None else (self.data_dir / scamalytics_filename)

    def _ensure_file_permissions(self, path: Path) -> None:
        if path.exists():
            try:
                path.chmod(0o600)
            except OSError:
                pass

    def load_ui_config(self, default_check_mins: int = 20, default_fetch_mins: int = 60) -> dict[str, Any]:
        with io_lock:
            config = {
                "username": "",
                "secret_path": "EJsW2EeBo9lY",
                "password": "",
                "host": self.ui_host,
                "port": self.ui_port,
                "proxy_port": self.local_proxy_port,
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
                "check_interval_minutes": default_check_mins,
                "auto_fetch_enabled": True,
                "fetch_interval_minutes": default_fetch_mins,
                "proxy_user": "",
                "proxy_pass": "",
                "proxy_mode": "both",
                "dispatch_mode": "auto",
            }
            updated = False
            self._ensure_file_permissions(self.auth_file)
            saved_data = safe_read_json(self.auth_file, {})
            if isinstance(saved_data, dict) and saved_data:
                for key, val in saved_data.items():
                    config[key] = val

            if not config.get("username"):
                config["username"] = generate_random_username()
                updated = True

            if not config.get("password"):
                config["password"] = generate_random_password()
                updated = True

            normalized_port = bounded_int(config.get("port"), self.ui_port, 1, 65535)
            if normalized_port != config.get("port"):
                config["port"] = normalized_port
                updated = True

            normalized_proxy_port = bounded_int(config.get("proxy_port"), self.local_proxy_port, 1024, 65535)
            if normalized_proxy_port == normalized_port:
                fallback_proxy_port = self.local_proxy_port if self.local_proxy_port != normalized_port else 7928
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

            normalized_check_mins = bounded_int(config.get("check_interval_minutes"), default_check_mins, 1, 120)
            if normalized_check_mins != config.get("check_interval_minutes"):
                config["check_interval_minutes"] = normalized_check_mins
                updated = True

            normalized_auto_fetch = bool(config.get("auto_fetch_enabled", True))
            if normalized_auto_fetch is not config.get("auto_fetch_enabled"):
                config["auto_fetch_enabled"] = normalized_auto_fetch
                updated = True

            normalized_fetch_mins = bounded_int(config.get("fetch_interval_minutes"), default_fetch_mins, 1, 120)
            if normalized_fetch_mins != config.get("fetch_interval_minutes"):
                config["fetch_interval_minutes"] = normalized_fetch_mins
                updated = True

            if not self.auth_file.exists() or updated:
                try:
                    self.auth_file.parent.mkdir(parents=True, exist_ok=True)
                    atomic_write_json(self.auth_file, config)
                    self._ensure_file_permissions(self.auth_file)
                except Exception:
                    pass

            return config

    def save_ui_config(self, config: dict[str, Any]) -> None:
        with io_lock:
            self.auth_file.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_json(self.auth_file, config)
            self._ensure_file_permissions(self.auth_file)

    def load_scamalytics_config(self) -> dict[str, Any]:
        with io_lock:
            self._ensure_file_permissions(self.scamalytics_file)
            saved = safe_read_json(self.scamalytics_file, {})
            if isinstance(saved, dict):
                return saved
            return {}

    def save_scamalytics_config(self, config: dict[str, Any]) -> None:
        with io_lock:
            self.scamalytics_file.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_json(self.scamalytics_file, config)
            self._ensure_file_permissions(self.scamalytics_file)

    def clear_scamalytics_config(self) -> None:
        with io_lock:
            try:
                self.scamalytics_file.unlink(missing_ok=True)
            except OSError:
                pass
