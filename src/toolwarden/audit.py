"""Asynchronous PostgreSQL audit logging.

:meth:`AuditLogger.log` never touches the database: it puts the event on a bounded in-memory
queue and returns. A single background task drains the queue and writes batches to
``mcp_audit_logs`` with raw SQL through an ``asyncpg`` connection pool, so audit logging adds
no latency to the proxied request.

If the database is unreachable the writer keeps retrying with backoff and reports itself as
unhealthy; the proxy uses that to fail closed when ``FAILURE_MODE=fail_closed``. If the queue
overflows, events are dropped and counted rather than blocking requests.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import math
import re
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

logger = logging.getLogger(__name__)

Direction = Literal["request", "response"]
Decision = Literal["ALLOW", "BLOCK", "REQUIRE_APPROVAL", "ALERT"]
AuditSeverity = Literal["info", "low", "medium", "high", "critical"]

REDACTED = "[REDACTED]"
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(pass(word|wd)?|secret|token|api[_-]?key|authorization|credential|private[_-]?key"
    r"|cookie|session[_-]?key)"
)
_MAX_STRING_CHARS = 4096
_MAX_COLLECTION_ITEMS = 200
_MAX_DEPTH = 12

INSERT_SQL = """
INSERT INTO mcp_audit_logs (
    trace_id, session_id, agent_id, mcp_server, rpc_method, tool_name, direction,
    payload_sanitized, decision, matched_rule_id, ml_risk_score, severity,
    latency_total_ms, latency_ml_ms
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10, $11, $12, $13, $14)
"""


def sanitize_payload(value: Any, *, _depth: int = 0) -> Any:
    """Return a copy of a JSON-like payload that is safe to store.

    Values under keys that look like credentials are redacted, long strings are truncated,
    very large collections are cut, and anything that is not JSON-serializable becomes a
    string. NUL characters are removed because PostgreSQL ``jsonb`` rejects them.
    """
    if _depth > _MAX_DEPTH:
        return "[TRUNCATED: too deeply nested]"
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= _MAX_COLLECTION_ITEMS:
                out["[TRUNCATED]"] = f"{len(value) - index} more keys"
                break
            name = str(key).replace("\x00", "")
            if _SENSITIVE_KEY_RE.search(name):
                out[name] = REDACTED
            else:
                out[name] = sanitize_payload(item, _depth=_depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        items = [
            sanitize_payload(item, _depth=_depth + 1) for item in value[:_MAX_COLLECTION_ITEMS]
        ]
        if len(value) > _MAX_COLLECTION_ITEMS:
            items.append(f"[TRUNCATED: {len(value) - _MAX_COLLECTION_ITEMS} more items]")
        return items
    if isinstance(value, str):
        text = value.replace("\x00", "")
        if len(text) > _MAX_STRING_CHARS:
            return f"{text[:_MAX_STRING_CHARS]}[TRUNCATED: {len(text) - _MAX_STRING_CHARS} chars]"
        return text
    if isinstance(value, float) and not math.isfinite(value):  # NaN/Infinity are not JSON
        return None
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return sanitize_payload(str(value), _depth=_depth)


def _is_data_error(exc: Exception) -> bool:
    """True when the database rejected the data itself, as opposed to being unreachable."""
    if isinstance(exc, (ValueError, TypeError)):
        return True
    try:
        import asyncpg
    except ImportError:  # pragma: no cover - asyncpg is a hard dependency
        return False
    return isinstance(
        exc,
        (
            asyncpg.exceptions.DataError,
            asyncpg.exceptions.IntegrityConstraintViolationError,
        ),
    )


@dataclass(frozen=True, slots=True)
class AuditEvent:
    """One audited JSON-RPC message and the decision taken on it."""

    session_id: str
    mcp_server: str
    rpc_method: str
    direction: Direction
    decision: Decision
    payload: Any
    agent_id: str = "unknown"
    tool_name: str | None = None
    matched_rule_id: str | None = None
    ml_risk_score: float | None = None
    severity: AuditSeverity = "info"
    latency_total_ms: int = 0
    latency_ml_ms: int = 0
    trace_id: uuid.UUID = field(default_factory=uuid.uuid4)

    def as_row(self) -> tuple[Any, ...]:
        """Positional arguments for :data:`INSERT_SQL`."""
        payload = json.dumps(sanitize_payload(self.payload), ensure_ascii=False, allow_nan=False)
        return (
            self.trace_id,
            self.session_id,
            self.agent_id,
            self.mcp_server,
            self.rpc_method,
            self.tool_name,
            self.direction,
            payload,
            self.decision,
            self.matched_rule_id,
            self.ml_risk_score,
            self.severity,
            self.latency_total_ms,
            self.latency_ml_ms,
        )


class AuditPool(Protocol):
    """The part of ``asyncpg.Pool`` the writer uses."""

    async def executemany(self, command: str, args: Sequence[Sequence[Any]]) -> Any: ...

    async def close(self) -> None: ...


PoolFactory = Callable[[], Awaitable[AuditPool]]


class AuditSink(Protocol):
    """What the proxy needs from an audit logger."""

    @property
    def healthy(self) -> bool: ...

    def log(self, event: AuditEvent) -> None: ...


class NullAuditLogger:
    """Audit sink used when no ``DATABASE_URL`` is configured: events are discarded."""

    healthy = True

    def log(self, event: AuditEvent) -> None:
        return None

    async def start(self) -> None:
        return None

    async def stop(self) -> None:
        return None


class AuditLogger:
    """Non-blocking audit writer backed by PostgreSQL."""

    def __init__(
        self,
        database_url: str | None = None,
        *,
        queue_size: int = 10_000,
        batch_size: int = 100,
        pool_factory: PoolFactory | None = None,
        retry_initial_sec: float = 0.5,
        retry_max_sec: float = 30.0,
        shutdown_flush_sec: float = 5.0,
    ) -> None:
        if pool_factory is None and not database_url:
            raise ValueError("AuditLogger needs a database_url or a pool_factory")
        self._database_url = database_url
        self._pool_factory: PoolFactory = pool_factory or self._create_asyncpg_pool
        self._queue: asyncio.Queue[AuditEvent] = asyncio.Queue(maxsize=queue_size)
        self._batch_size = batch_size
        self._retry_initial_sec = retry_initial_sec
        self._retry_max_sec = retry_max_sec
        self._shutdown_flush_sec = shutdown_flush_sec
        self._pool: AuditPool | None = None
        self._task: asyncio.Task[None] | None = None
        self._healthy = False
        self._stopping = False
        self.written = 0
        self.dropped = 0

    async def _create_asyncpg_pool(self) -> AuditPool:
        import asyncpg

        pool: AuditPool = await asyncpg.create_pool(
            self._database_url, min_size=1, max_size=4, command_timeout=10
        )
        return pool

    @property
    def healthy(self) -> bool:
        """False while the database is unreachable or the queue is full."""
        return self._healthy and not self._queue.full()

    @property
    def pending(self) -> int:
        return self._queue.qsize()

    async def start(self) -> None:
        """Connect and start the background writer.

        Raises whatever the pool factory raises if the first connection fails; the caller
        decides whether that is fatal. The background writer is started either way and keeps
        retrying, so a later recovery of the database is picked up without a restart.
        """
        if self._task is not None:
            return
        self._stopping = False
        error: Exception | None = None
        try:
            self._pool = await self._pool_factory()
            self._healthy = True
        except Exception as exc:  # noqa: BLE001 - re-raised below, after the writer starts
            error = exc
        self._task = asyncio.create_task(self._run(), name="toolwarden-audit-writer")
        if error is not None:
            raise error

    def log(self, event: AuditEvent) -> None:
        """Enqueue ``event``. Never blocks and never raises."""
        try:
            self._queue.put_nowait(event)
        except asyncio.QueueFull:
            self.dropped += 1
            if self.dropped == 1 or self.dropped % 1000 == 0:
                logger.error("Audit queue is full: %d event(s) dropped so far", self.dropped)

    async def stop(self) -> None:
        """Flush pending events (bounded by ``shutdown_flush_sec``) and close the pool."""
        self._stopping = True
        task, self._task = self._task, None
        if task is not None:
            if self._healthy:
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(self._queue.join(), timeout=self._shutdown_flush_sec)
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        if self._queue.qsize():
            logger.error("Audit logger stopped with %d unwritten event(s)", self._queue.qsize())
        pool, self._pool = self._pool, None
        self._healthy = False
        if pool is not None:
            with contextlib.suppress(Exception):
                await pool.close()

    def _next_batch(self, first: AuditEvent) -> list[AuditEvent]:
        batch = [first]
        while len(batch) < self._batch_size:
            try:
                batch.append(self._queue.get_nowait())
            except asyncio.QueueEmpty:
                break
        return batch

    async def _write(self, batch: list[AuditEvent]) -> None:
        if self._pool is None:
            self._pool = await self._pool_factory()
        await self._pool.executemany(INSERT_SQL, [event.as_row() for event in batch])

    async def _write_individually(self, batch: list[AuditEvent]) -> None:
        for event in batch:
            try:
                await self._write([event])
                self.written += 1
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - one bad row must not stop the writer
                self.dropped += 1
                logger.error(
                    "Dropping audit event the database rejected (trace_id=%s): %s",
                    event.trace_id,
                    exc,
                )

    async def _run(self) -> None:
        while True:
            batch = self._next_batch(await self._queue.get())
            delay = self._retry_initial_sec
            while True:
                try:
                    await self._write(batch)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001 - the writer must outlive any DB error
                    if _is_data_error(exc):
                        # The database is fine but rejected a row. Retrying the batch would
                        # block the writer forever, so write row by row and drop the bad ones.
                        await self._write_individually(batch)
                        break
                    if self._healthy:
                        logger.error("Audit write failed, retrying: %s", exc)
                    self._healthy = False
                    await asyncio.sleep(delay)
                    delay = min(delay * 2, self._retry_max_sec)
                else:
                    if not self._healthy:
                        logger.info("Audit database connection (re)established")
                    self._healthy = True
                    self.written += len(batch)
                    break
            for _ in batch:
                self._queue.task_done()
