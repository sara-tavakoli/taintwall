"""MCP client for stdio servers (used for downstream servers and by the demo agent)."""

from __future__ import annotations

import asyncio
import contextlib
import os
from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Any

from .. import __version__
from .jsonrpc import Peer

PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")


class StdioClient:
    def __init__(
        self,
        command: Sequence[str],
        env: Mapping[str, str] | None = None,
        name: str = "server",
        on_notification: Callable[[str, Any], Awaitable[None]] | None = None,
        stderr: int | None = None,
    ) -> None:
        self.command = list(command)
        self.env = dict(env or {})
        self.name = name
        self._on_notification = on_notification
        self._stderr = stderr
        self.proc: asyncio.subprocess.Process | None = None
        self.peer: Peer | None = None
        self._runner: asyncio.Task[None] | None = None
        self.server_info: dict[str, Any] = {}

    async def start(self) -> dict[str, Any]:
        self.proc = await asyncio.create_subprocess_exec(
            *self.command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=self._stderr,
            env={**os.environ, **self.env},
            limit=1 << 24,
        )
        assert self.proc.stdout is not None and self.proc.stdin is not None
        self.peer = Peer(self.proc.stdout, self.proc.stdin, name=self.name,
                         on_notification=self._notification)
        self._runner = asyncio.create_task(self.peer.run())
        result = await self.peer.request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "taintwall", "version": __version__},
        })
        self.server_info = result or {}
        await self.peer.notify("notifications/initialized")
        return self.server_info

    async def _notification(self, method: str, params: Any) -> None:
        if self._on_notification is not None:
            await self._on_notification(method, params)

    async def list_tools(self) -> list[dict[str, Any]]:
        assert self.peer is not None
        tools: list[dict[str, Any]] = []
        cursor: str | None = None
        while True:
            res = await self.peer.request("tools/list", {"cursor": cursor} if cursor else {})
            tools.extend(res.get("tools", []))
            cursor = res.get("nextCursor")
            if not cursor:
                return tools

    async def call_tool(self, name: str, arguments: Mapping[str, Any] | None = None) -> Any:
        assert self.peer is not None
        return await self.peer.request("tools/call", {"name": name,
                                                      "arguments": dict(arguments or {})})

    async def close(self) -> None:
        if self.proc is not None:
            if self.proc.stdin is not None:
                with contextlib.suppress(Exception):
                    self.proc.stdin.close()
            try:
                await asyncio.wait_for(self.proc.wait(), 3)
            except TimeoutError:
                self.proc.kill()
                await self.proc.wait()
        if self._runner is not None:
            self._runner.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._runner
