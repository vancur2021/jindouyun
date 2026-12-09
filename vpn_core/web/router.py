"""TinyRouter: Standard-library lightweight HTTP request router."""
from __future__ import annotations

import re
from http import HTTPStatus
from typing import Any, Callable

HandlerFunc = Callable[..., Any]


class TinyRouter:
    """基于 Python 标准库实现的轻量级路由分发器，消除巨型 if-else 链条。"""

    def __init__(self) -> None:
        self._routes: list[tuple[str, re.Pattern[str], HandlerFunc, bool]] = []

    def get(self, path: str, auth_required: bool = True) -> Callable[[HandlerFunc], HandlerFunc]:
        return self.route("GET", path, auth_required)

    def post(self, path: str, auth_required: bool = True) -> Callable[[HandlerFunc], HandlerFunc]:
        return self.route("POST", path, auth_required)

    def route(self, method: str, path: str, auth_required: bool = True) -> Callable[[HandlerFunc], HandlerFunc]:
        # 精确匹配或以 * 结尾的前缀匹配
        if path.endswith("*"):
            prefix = re.escape(path[:-1])
            pattern = re.compile(rf"^{prefix}.*$")
        else:
            pattern = re.compile(rf"^{re.escape(path)}$")

        def decorator(func: HandlerFunc) -> HandlerFunc:
            self._routes.append((method.upper(), pattern, func, auth_required))
            return func

        return decorator

    def dispatch(self, handler: Any, method: str, effective_path: str) -> bool:
        """寻找匹配路由并执行分发。返回 True 表示已命中并处理，False 表示未匹配到任何路由。"""
        m = method.upper()
        clean_path = effective_path.split("?")[0]

        for route_method, pattern, func, auth_required in self._routes:
            if route_method == m and pattern.match(clean_path):
                if auth_required and not handler.is_authorized():
                    handler.send_json({"error": "Unauthorized"}, HTTPStatus.UNAUTHORIZED)
                    return True
                func(handler)
                return True

        return False
