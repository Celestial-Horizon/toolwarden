"""Asynchronous PostgreSQL audit logging.

Audit events are queued in memory and written in batches by a background task (asyncpg), so
logging never sits on the request hot path.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel


class AuditEvent(BaseModel):
    """One audited MCP request and the decision taken on it."""

    timestamp: datetime
    server: str
    method: str
    tool: str | None = None
    decision: str
    blocked: bool
    reason: str | None = None
    latency_ms: float | None = None


class AuditLogger:
    """Non-blocking audit writer backed by PostgreSQL."""

    def __init__(self, database_url: str, batch_size: int = 100) -> None:
        self.database_url = database_url
        self.batch_size = batch_size

    async def start(self) -> None:
        """Open the connection pool and start the background writer."""
        raise NotImplementedError

    async def log(self, event: AuditEvent) -> None:
        """Enqueue ``event`` for writing without blocking the caller."""
        raise NotImplementedError

    async def stop(self) -> None:
        """Flush pending events and close the connection pool."""
        raise NotImplementedError
