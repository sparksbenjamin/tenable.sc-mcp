"""Console entry point: python -m tenable_sc_mcp [options]."""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys

from tenable_sc_mcp import __version__
from tenable_sc_mcp.config import load_settings
from tenable_sc_mcp.errors import ConfigError


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tenable-sc-mcp",
        description="Model Context Protocol server for the Tenable.sc (SecurityCenter) REST API.",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http", "sse"],
        help="MCP transport (default: stdio, or MCP_TRANSPORT from the environment)",
    )
    parser.add_argument("--host", help="bind address for HTTP transports (default 0.0.0.0)")
    parser.add_argument("--port", type=int, help="bind port for HTTP transports (default 8080)")
    parser.add_argument("--log-level", help="DEBUG, INFO, WARNING, ERROR")
    parser.add_argument(
        "--read-only",
        action="store_true",
        help="refuse every mutating request (same as SC_READ_ONLY=1)",
    )
    parser.add_argument("--version", action="version", version=f"tenable-sc-mcp {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)

    # CLI flags win over environment variables.
    if args.transport:
        os.environ["MCP_TRANSPORT"] = args.transport
    if args.host:
        os.environ["MCP_HOST"] = args.host
    if args.port:
        os.environ["MCP_PORT"] = str(args.port)
    if args.log_level:
        os.environ["LOG_LEVEL"] = args.log_level
    if args.read_only:
        os.environ["SC_READ_ONLY"] = "1"

    log_level = (os.environ.get("LOG_LEVEL") or "INFO").upper()
    logging.basicConfig(
        level=getattr(logging, log_level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )

    try:
        settings = load_settings()
    except ConfigError as exc:
        logging.getLogger("tenable_sc_mcp").error("configuration error: %s", exc.message)
        print(f"tenable-sc-mcp: {exc.message}", file=sys.stderr)
        return 2

    # Import late so --version/--help work without the MCP SDK installed.
    from tenable_sc_mcp.server import run

    try:
        asyncio.run(run(settings))
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
