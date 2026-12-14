"""Compatibility entry point: ``python main.py`` still starts the server.

The implementation lives in the :mod:`tenable_sc_mcp` package; this shim keeps
older Docker CMDs, systemd units and run notes that call ``main.py`` working.
Prefer ``python -m tenable_sc_mcp`` (or the ``tenable-sc-mcp`` console script).
"""

from __future__ import annotations

from tenable_sc_mcp.__main__ import main

if __name__ == "__main__":
    raise SystemExit(main())
