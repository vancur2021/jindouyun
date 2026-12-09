"""Atomic file persistence primitives."""
from __future__ import annotations

import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Any

io_lock = threading.RLock()


def atomic_write_json(file_path: Path | str, data: Any) -> None:
    """原子化写入 JSON 文件：先写入同目录下的临时文件，然后通过 os.replace 进行原子替换。"""
    path = Path(file_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_file = path.with_suffix(f".tmp.{os.getpid()}.{threading.get_ident()}")
    with io_lock:
        try:
            with temp_file.open("w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temp_file, path)
        finally:
            if temp_file.exists():
                try:
                    temp_file.unlink()
                except OSError:
                    pass


def safe_read_json(file_path: Path | str, default: Any = None) -> Any:
    """安全读取 JSON 文件，捕获各种损坏与异常并返回默认值。"""
    path = Path(file_path)
    if not path.exists():
        return default
    with io_lock:
        try:
            with path.open("r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return default
