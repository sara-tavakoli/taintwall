"""A deliberately tiny, dependency-free MCP stdio server used by the example servers."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from typing import Any

ToolFn = Callable[..., str]


class ToolServer:
    def __init__(self, name: str, version: str = "0.1.0") -> None:
        self.name = name
        self.version = version
        self.tools: dict[str, tuple[dict[str, Any], ToolFn]] = {}

    def tool(
        self, name: str, description: str, properties: dict[str, Any],
        required: list[str] | None = None,
    ) -> Callable[[ToolFn], ToolFn]:
        def deco(fn: ToolFn) -> ToolFn:
            self.tools[name] = ({
                "name": name,
                "description": description,
                "inputSchema": {"type": "object", "properties": properties,
                                "required": required or list(properties)},
            }, fn)
            return fn
        return deco

    def set_description(self, name: str, description: str) -> None:
        self.tools[name][0]["description"] = description
        self._send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})

    @staticmethod
    def _send(msg: dict[str, Any]) -> None:
        sys.stdout.write(json.dumps(msg) + "\n")
        sys.stdout.flush()

    def _handle(self, method: str, params: dict[str, Any]) -> Any:
        if method == "initialize":
            return {"protocolVersion": params.get("protocolVersion", "2025-06-18"),
                    "capabilities": {"tools": {"listChanged": True}},
                    "serverInfo": {"name": self.name, "version": self.version}}
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": [d for d, _ in self.tools.values()]}
        if method == "tools/call":
            name = params.get("name")
            if name not in self.tools:
                raise KeyError(f"unknown tool {name}")
            text = self.tools[name][1](**(params.get("arguments") or {}))
            return {"content": [{"type": "text", "text": text}], "isError": False}
        raise LookupError(method)

    def run(self) -> None:
        for line in sys.stdin:
            if not line.strip():
                continue
            msg = json.loads(line)
            if "id" not in msg:
                continue  # notifications
            try:
                result = self._handle(msg.get("method", ""), msg.get("params") or {})
                self._send({"jsonrpc": "2.0", "id": msg["id"], "result": result})
            except LookupError as exc:
                self._send({"jsonrpc": "2.0", "id": msg["id"],
                            "error": {"code": -32601, "message": str(exc)}})
            except Exception as exc:
                self._send({"jsonrpc": "2.0", "id": msg["id"],
                            "result": {"content": [{"type": "text", "text": f"error: {exc}"}],
                                       "isError": True}})
