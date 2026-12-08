"""Command-line interface."""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .labels import Severity
from .pinning import PinStore
from .sarif import to_sarif
from .scanner import Finding, scan_tools

_SEV_COLOR = {Severity.CRITICAL: "35;1", Severity.HIGH: "31;1", Severity.MEDIUM: "33",
              Severity.LOW: "36", Severity.INFO: "2"}


def _print_findings(findings: list[Finding]) -> None:
    tty = sys.stdout.isatty()
    if not findings:
        print("no findings")
        return
    for f in sorted(findings, key=lambda f: (-f.severity, f.server, f.tool, f.rule)):
        sev = f"{str(f.severity).upper():8}"
        if tty:
            sev = f"\033[{_SEV_COLOR[f.severity]}m{sev}\033[0m"
        print(f"{sev} {f.rule}  {f.server}.{f.tool}  [{f.location}]  {f.message}")
        if f.evidence:
            print(f"{'':9} {f.evidence[:120]}")
    counts: dict[str, int] = {}
    for f in findings:
        counts[str(f.severity)] = counts.get(str(f.severity), 0) + 1
    print("\n" + ", ".join(f"{v} {k}" for k, v in sorted(counts.items())))


async def _collect_tools(config_path: str) -> tuple[dict[str, list[dict[str, Any]]], Any]:
    from .mcp.client import StdioClient
    from .mcp.gateway import GatewayConfig

    cfg = GatewayConfig.load(config_path)
    out: dict[str, list[dict[str, Any]]] = {}
    for spec in cfg.servers:
        client = StdioClient(spec.command, spec.env, name=spec.name)
        try:
            await client.start()
            out[spec.name] = await client.list_tools()
        finally:
            await client.close()
    return out, cfg


def _finish(findings: list[Finding], args: argparse.Namespace, artifact: str) -> int:
    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        _print_findings(findings)
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(to_sarif(findings, artifact), indent=2))
        print(f"SARIF written to {args.sarif}", file=sys.stderr)
    threshold = Severity.parse(args.fail_on) if args.fail_on != "never" else None
    return 1 if threshold is not None and any(f.severity >= threshold for f in findings) else 0


def cmd_scan(args: argparse.Namespace) -> int:
    tools, cfg = asyncio.run(_collect_tools(args.config))
    findings = scan_tools(tools)
    pins = PinStore.open(cfg.pins)
    for server, ts in tools.items():
        findings += pins.check(server, ts)
    return _finish(findings, args, args.config)


def cmd_scan_json(args: argparse.Namespace) -> int:
    data = json.loads(Path(args.file).read_text())
    if isinstance(data, dict) and "tools" in data and isinstance(data["tools"], list):
        data = {args.server: data["tools"]}
    return _finish(scan_tools(data), args, args.file)


def cmd_gateway(args: argparse.Namespace) -> int:
    from .mcp.gateway import main as gw_main

    gw_main(args.config, update_pins=args.update_pins)
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    from .demo import main as demo_main

    return demo_main(verbose=args.verbose)


def cmd_bench(args: argparse.Namespace) -> int:
    from .bench.run import main as bench_main

    return bench_main(args.out, args.json_out)


def cmd_init(args: argparse.Namespace) -> int:
    src = Path(__file__).resolve().parent / "examples" / "taintwall.toml"
    dst = Path(args.path)
    if dst.exists() and not args.force:
        print(f"{dst} exists (use --force to overwrite)", file=sys.stderr)
        return 1
    shutil.copyfile(src, dst)
    print(f"wrote {dst}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="taintwall",
        description="Information-flow firewall for LLM agents and MCP tool servers.")
    p.add_argument("--version", action="version", version=f"taintwall {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def scan_opts(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--json", action="store_true", help="print findings as JSON")
        sp.add_argument("--sarif", metavar="FILE", help="also write SARIF 2.1.0")
        sp.add_argument("--fail-on", default="high",
                        choices=["never", "low", "medium", "high", "critical"],
                        help="exit 1 if a finding reaches this severity (default: high)")

    sp = sub.add_parser("scan", help="launch configured servers and scan their tool definitions")
    sp.add_argument("-c", "--config", required=True)
    scan_opts(sp)
    sp.set_defaults(fn=cmd_scan)

    sp = sub.add_parser("scan-json", help="scan tool definitions from a JSON file")
    sp.add_argument("file", help="{server: [tools]} or a tools/list result")
    sp.add_argument("--server", default="server", help="server name for a bare tools/list")
    scan_opts(sp)
    sp.set_defaults(fn=cmd_scan_json)

    sp = sub.add_parser("gateway", help="run the MCP gateway on stdio")
    sp.add_argument("-c", "--config", required=True)
    sp.add_argument("--update-pins", action="store_true",
                    help="accept current tool definitions as the new pins")
    sp.set_defaults(fn=cmd_gateway)

    sp = sub.add_parser("demo", help="run the end-to-end attack demo")
    sp.add_argument("-v", "--verbose", action="store_true", help="show gateway logs")
    sp.set_defaults(fn=cmd_demo)

    sp = sub.add_parser("bench", help="run the attack/benign benchmark and ablations")
    sp.add_argument("--out", help="write a Markdown report")
    sp.add_argument("--json-out", help="write raw results as JSON")
    sp.set_defaults(fn=cmd_bench)

    sp = sub.add_parser("init", help="write an example configuration")
    sp.add_argument("path", nargs="?", default="taintwall.toml")
    sp.add_argument("--force", action="store_true")
    sp.set_defaults(fn=cmd_init)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    rc = int(args.fn(args))
    if __name__ != "__main__" and argv is None:
        sys.exit(rc)
    return rc
