"""Minimal asyncio JSON-RPC 2.0 peer for the MCP stdio transport
(newline-delimited JSON messages)."""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import json
import sys
from collections.abc import Awaitable, Callable
from typing import Any

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

Json = dict[str, Any]
RequestHandler = Callable[[str, Any], Awaitable[Any]]
NotificationHandler = Callable[[str, Any], Awaitable[None]]


class RpcError(Exception):
    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data

    def to_json(self) -> Json:
        err: Json = {"code": self.code, "message": self.message}
        if self.data is not None:
            err["data"] = self.data
        return err


def encode(msg: Json) -> bytes:
    return json.dumps(msg, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"


async def _default_request(method: str, params: Any) -> Any:
    raise RpcError(METHOD_NOT_FOUND, f"method not found: {method}")


async def _default_notification(method: str, params: Any) -> None:
    return None


class Peer:
    """One end of a JSON-RPC connection over a pair of byte streams."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        on_request: RequestHandler = _default_request,
        on_notification: NotificationHandler = _default_notification,
        name: str = "peer",
    ) -> None:
        self.reader = reader
        self.writer = writer
        self.on_request = on_request
        self.on_notification = on_notification
        self.name = name
        self._ids = itertools.count(1)
        self._pending: dict[int | str, asyncio.Future[Any]] = {}
        self._tasks: set[asyncio.Task[None]] = set()
        self._lock = asyncio.Lock()
        self.closed = asyncio.Event()

    async def send(self, msg: Json) -> None:
        async with self._lock:
            self.writer.write(encode(msg))
            await self.writer.drain()

    async def request(self, method: str, params: Any = None, timeout: float = 60.0) -> Any:
        rid = next(self._ids)
        fut: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        self._pending[rid] = fut
        msg: Json = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        await self.send(msg)
        try:
            return await asyncio.wait_for(fut, timeout)
        finally:
            self._pending.pop(rid, None)

    async def notify(self, method: str, params: Any = None) -> None:
        msg: Json = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        await self.send(msg)

    async def _handle_request(self, msg: Json) -> None:
        rid = msg.get("id")
        try:
            result = await self.on_request(str(msg.get("method")), msg.get("params"))
            await self.send({"jsonrpc": "2.0", "id": rid, "result": result})
        except RpcError as exc:
            await self.send({"jsonrpc": "2.0", "id": rid, "error": exc.to_json()})
        except Exception as exc:  # surface unexpected failures as JSON-RPC errors
            await self.send({"jsonrpc": "2.0", "id": rid,
                             "error": {"code": INTERNAL_ERROR, "message": repr(exc)}})

    async def _handle_notification(self, msg: Json) -> None:
        with contextlib.suppress(Exception):
            await self.on_notification(str(msg["method"]), msg.get("params"))

    async def _dispatch(self, msg: Json) -> None:
        if "method" in msg and "id" in msg:
            task = asyncio.create_task(self._handle_request(msg))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
        elif "method" in msg:
            # handlers may issue requests on this peer, so never run them inline
            task = asyncio.create_task(self._handle_notification(msg))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
        elif "id" in msg:
            fut = self._pending.get(msg["id"])
            if fut is not None and not fut.done():
                if "error" in msg:
                    err = msg["error"] or {}
                    fut.set_exception(RpcError(int(err.get("code", INTERNAL_ERROR)),
                                               str(err.get("message", "error")), err.get("data")))
                else:
                    fut.set_result(msg.get("result"))

    async def run(self) -> None:
        """Read and dispatch messages until EOF."""
        try:
            while True:
                line = await self.reader.readline()
                if not line:
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    await self.send({"jsonrpc": "2.0", "id": None,
                                     "error": {"code": PARSE_ERROR, "message": "parse error"}})
                    continue
                if isinstance(msg, list):  # batches (older protocol revisions)
                    for m in msg:
                        if isinstance(m, dict):
                            await self._dispatch(m)
                elif isinstance(msg, dict):
                    await self._dispatch(msg)
        finally:
            for fut in self._pending.values():
                if not fut.done():
                    fut.set_exception(ConnectionError(f"{self.name}: connection closed"))
            self.closed.set()


async def stdio_streams() -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Wrap this process's stdin/stdout as asyncio streams."""
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader(limit=1 << 24)
    await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin)
    transport, protocol = await loop.connect_write_pipe(
        asyncio.streams.FlowControlMixin, sys.stdout
    )
    writer = asyncio.StreamWriter(transport, protocol, reader, loop)
    return reader, writer
