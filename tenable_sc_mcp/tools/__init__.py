"""Tool registration.

Every module exposes register(mcp, ctx). The advertised tool count is kept
deliberately small and stable (~30): models select from a short list reliably,
while tsc_call/tsc_catalog expose the remaining ~370 catalogued operations.
"""

from __future__ import annotations

import logging

from tenable_sc_mcp.tools import analysis, discovery, identity, operations, resources

logger = logging.getLogger(__name__)

MODULES = (discovery, resources, analysis, operations, identity)


def register_all(mcp, ctx) -> None:
    for module in MODULES:
        module.register(mcp, ctx)
    logger.info("registered tools from %d modules", len(MODULES))
