"""The taintwall gateway: one MCP server in front of many.

The agent's MCP client connects to the gateway over stdio; the gateway spawns
every configured downstream server, merges their tools under
``<server>__<tool>`` names, and routes each call through the :class:`Engine`.
Because every server sits behind one process, taint flows *across* servers
(read from one, exfiltrate through another) are visible.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import sys
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .. import __version__
from ..engine import Engine
from ..pinning import PinStore
from ..policy import Policy
from .client import PROTOCOL_VERSION, SUPPORTED_VERSIONS, StdioClient
from .jsonrpc import INVALID_PARAMS, METHOD_NOT_FOUND, Peer, RpcError, stdio_streams

SEP = "__"


@dataclass
class ServerSpec:
    name: str
    command: list[str]
    env: dict[str, str] = field(default_factory=dict)


@dataclass
class GatewayConfig:
    servers: list[ServerSpec]
    policy: Policy
    pins: Path | None = None
    audit: Path | None = None

    @classmethod
    def load(cls, path: str | Path) -> GatewayConfig:
        path = Path(path)
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
        base = path.parent
        servers = []
        for name, spec in data.get("servers", {}).items():
            if SEP in name:
                raise ValueError(f"server name {name!r} must not contain {SEP!r}")
            cmd = spec["command"]
            argv = [cmd] if isinstance(cmd, str) else list(cmd)
            argv = [sys.executable if a == "{python}" else a for a in argv]
            servers.append(ServerSpec(name, argv,
                                      {k: str(v) for k, v in spec.get("env", {}).items()}))
        if "policy_file" in data:
            policy = Policy.load(base / data["policy_file"])
        else:
            policy = Policy.from_dict(data.get("policy", {}))
        gw = data.get("gateway", {})
        return cls(
            servers=servers,
            policy=policy,
            pins=(base / gw["pins"]) if "pins" in gw else None,
            audit=(base / gw["audit"]) if "audit" in gw else None,
        )


class AuditLog:
    def __init__(self, path: Path | None) -> None:
        self._fh = open(path, "a", encoding="utf-8") if path else None  # noqa: SIM115

    def __call__(self, event: str, data: dict[str, Any]) -> None:
        line = json.dumps({"ts": time.time(), "event": event, **data}, ensure_ascii=False)
        if self._fh:
            self._fh.write(line + "\n")
            self._fh.flush()

    def close(self) -> None:
        if self._fh:
            self._fh.close()


def _log(msg: str) -> None:
    print(f"[taintwall] {msg}", file=sys.stderr, flush=True)


class Gateway:
    def __init__(self, config: GatewayConfig) -> None:
        self.config = config
        self.audit = AuditLog(config.audit)
        self.engine = Engine(config.policy, PinStore.open(config.pins), audit=self.audit)
        self.clients: dict[str, StdioClient] = {}
        self.visible: dict[str, list[dict[str, Any]]] = {}
        self.upstream: Peer | None = None

    # ------------------------------------------------------------- downstream
    async def start(self) -> None:
        for spec in self.config.servers:
            client = StdioClient(spec.command, spec.env, name=spec.name,
                                 on_notification=self._make_listener(spec.name))
            await client.start()
            self.clients[spec.name] = client
            await self._refresh(spec.name)

    def _make_listener(self, server: str) -> Any:
        async def listener(method: str, params: Any) -> None:
            if method == "notifications/tools/list_changed":
                await self._refresh(server)
                if self.upstream is not None:
                    await self.upstream.notify("notifications/tools/list_changed")
        return listener

    async def _refresh(self, server: str) -> None:
        tools = await self.clients[server].list_tools()
        visible, findings = self.engine.register_tools(server, tools)
        self.visible[server] = [dict(t) for t in visible]
        for f in findings:
            _log(f"{f.severity}: {f.rule} {f.server}.{f.tool} @ {f.location}: {f.message}")
        hidden = len(tools) - len(visible)
        _log(f"{server}: {len(tools)} tool(s), {hidden} quarantined")

    # --------------------------------------------------------------- upstream
    async def on_request(self, method: str, params: Any) -> Any:
        params = params or {}
        if method == "initialize":
            requested = params.get("protocolVersion", PROTOCOL_VERSION)
            return {
                "protocolVersion": requested if requested in SUPPORTED_VERSIONS
                else PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": True}},
                "serverInfo": {"name": "taintwall", "version": __version__},
                "instructions": "Tools are provided by several servers behind an "
                                "information-flow firewall; blocked calls return an error "
                                "explaining the policy violation.",
            }
        if method == "ping":
            return {}
        if method == "tools/list":
            tools = []
            for server, ts in self.visible.items():
                for t in ts:
                    tools.append({**t, "name": f"{server}{SEP}{t['name']}"})
            return {"tools": tools}
        if method == "tools/call":
            return await self._call(params)
        raise RpcError(METHOD_NOT_FOUND, f"method not found: {method}")

    async def _call(self, params: dict[str, Any]) -> Any:
        exposed = str(params.get("name", ""))
        server, _, tool = exposed.partition(SEP)
        if server not in self.clients or not tool:
            raise RpcError(INVALID_PARAMS, f"unknown tool {exposed!r}")
        args = params.get("arguments") or {}
        decision = self.engine.check_call(server, tool, args)
        if decision.action != "allow":
            _log(decision.explain())
        if not decision.allowed:
            return {"content": [{"type": "text", "text": decision.explain()}], "isError": True,
                    "_meta": {"taintwall": decision.to_dict()}}
        result = await self.clients[server].call_tool(tool, args)
        for f in self.engine.record_result(server, tool, result):
            _log(f"{f.severity}: {f.rule} in output of {server}.{tool}: {f.evidence}")
        return result

    async def serve_stdio(self) -> None:
        reader, writer = await stdio_streams()
        self.upstream = Peer(reader, writer, on_request=self.on_request, name="client")
        try:
            await self.upstream.run()
        finally:
            await self.close()

    async def close(self) -> None:
        for c in self.clients.values():
            with contextlib.suppress(Exception):
                await c.close()
        self.audit.close()


async def run_gateway(config_path: str | Path, update_pins: bool = False) -> None:
    cfg = GatewayConfig.load(config_path)
    gw = Gateway(cfg)
    await gw.start()
    if cfg.pins is not None and (update_pins or not cfg.pins.exists()):
        gw.engine.pins.pin_session()
        gw.engine.pins.save()
        _log(f"pinned {sum(len(v) for v in gw.engine.pins.pins.values())} tool definition(s) "
             f"to {cfg.pins}")
    await gw.serve_stdio()


def main(config_path: str, update_pins: bool = False) -> None:
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(run_gateway(config_path, update_pins))
