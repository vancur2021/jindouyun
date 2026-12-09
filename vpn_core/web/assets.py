"""Asset management for UI HTML templates."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[2]
UI_DIR = ROOT_DIR / "ui"


def load_ui_template(filename: str, fallback: str = "") -> str:
    """从 ui 目录读取模板内容，若不存在则回退至 fallback。"""
    target = UI_DIR / filename
    if target.exists():
        try:
            return target.read_text(encoding="utf-8")
        except Exception as e:
            print(f"[UI Asset Error] Failed to read {target}: {e}", flush=True)
    return fallback
