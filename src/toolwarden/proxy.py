"""MCP reverse proxy (JSON-RPC 2.0 over HTTP & SSE).

Receives MCP traffic on ``/mcp/{server_name}``, runs each request through the policy engine,
the canonicalizer and the injection detector, applies the resulting action handler, forwards
allowed requests to the upstream server and streams the response back to the client.
"""

from __future__ import annotations

from collections.abc import AsyncIterator

from fastapi import APIRouter, Request, Response

router = APIRouter(prefix="/mcp", tags=["mcp"])


class McpProxy:
    """Forwards inspected MCP traffic to upstream servers."""

    def __init__(self, upstreams: dict[str, str]) -> None:
        self.upstreams = upstreams

    async def handle_request(self, server_name: str, request: Request) -> Response:
        """Inspect and forward one JSON-RPC request addressed to ``server_name``."""
        raise NotImplementedError

    def stream_events(self, server_name: str, request: Request) -> AsyncIterator[bytes]:
        """Relay the upstream SSE stream for ``server_name``, inspecting each event."""
        raise NotImplementedError
