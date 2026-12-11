"""Read-only access to the audit log for the admin UI.

The UI has its own small connection pool, separate from the audit writer's, so a slow dashboard
query can never hold up audit writes or the proxy path. All SQL is raw and every value is a
bound parameter.
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

DECISIONS = ("ALLOW", "BLOCK", "REQUIRE_APPROVAL", "ALERT")
MAX_PAGE_SIZE = 200

_COLUMNS = (
    "id, created_at, trace_id, session_id, agent_id, mcp_server, rpc_method, tool_name, "
    "direction, decision, matched_rule_id, ml_risk_score, severity, latency_total_ms"
)

_TOTALS_SQL = """
SELECT
    count(*) FILTER (WHERE direction = 'request') AS calls,
    count(*) FILTER (WHERE decision = 'BLOCK') AS blocked,
    percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_total_ms)
        FILTER (WHERE direction = 'request') AS p50_ms,
    percentile_cont(0.99) WITHIN GROUP (ORDER BY latency_total_ms)
        FILTER (WHERE direction = 'request') AS p99_ms
FROM mcp_audit_logs
WHERE created_at >= now() - interval '24 hours'
"""

_HOURS_SQL = """
SELECT
    hours.hour AS hour,
    -- Every bar is as tall as the hour's calls: blocked on top, the rest below. A response
    -- withheld by inspection is a block of a call whose request row says ALLOW.
    greatest(
        count(logs.id) FILTER (WHERE logs.direction = 'request')
            - count(logs.id) FILTER (WHERE logs.decision = 'BLOCK'),
        0
    ) AS allowed,
    count(logs.id) FILTER (WHERE logs.decision = 'BLOCK') AS blocked
FROM generate_series(
    date_trunc('hour', now()) - interval '23 hours', date_trunc('hour', now()), interval '1 hour'
) AS hours(hour)
LEFT JOIN mcp_audit_logs AS logs
    ON logs.created_at >= hours.hour AND logs.created_at < hours.hour + interval '1 hour'
GROUP BY hours.hour
ORDER BY hours.hour
"""

_SERVERS_SQL = "SELECT DISTINCT mcp_server FROM mcp_audit_logs ORDER BY mcp_server LIMIT 500"
_EVENT_SQL = f"SELECT {_COLUMNS}, payload_sanitized FROM mcp_audit_logs WHERE id = $1"


class StoreUnavailable(Exception):
    """The audit database could not be reached or queried."""


@dataclass(frozen=True, slots=True)
class HourBucket:
    start: datetime
    allowed: int
    blocked: int


@dataclass(frozen=True, slots=True)
class Overview:
    calls: int
    blocked: int
    p50_ms: float | None
    p99_ms: float | None
    hours: list[HourBucket]


@dataclass(frozen=True, slots=True)
class AuditRow:
    id: int
    created_at: datetime
    trace_id: str
    session_id: str
    agent_id: str
    mcp_server: str
    rpc_method: str
    tool_name: str | None
    direction: str
    decision: str
    matched_rule_id: str | None
    ml_risk_score: float | None
    severity: str
    latency_total_ms: int
    payload: Any = None


class AuditStore(Protocol):
    async def overview(self) -> Overview: ...

    async def list_events(
        self, *, server: str | None, decision: str | None, before_id: int | None, limit: int
    ) -> list[AuditRow]: ...

    async def get_event(self, event_id: int) -> AuditRow | None: ...

    async def servers(self) -> list[str]: ...

    async def close(self) -> None: ...


class ReadPool(Protocol):
    async def fetch(self, query: str, *args: Any) -> Sequence[Any]: ...

    async def fetchrow(self, query: str, *args: Any) -> Any: ...

    async def close(self) -> None: ...


PoolFactory = Callable[[], Awaitable[ReadPool]]


def build_list_query(
    *, server: str | None, decision: str | None, before_id: int | None, limit: int
) -> tuple[str, list[Any]]:
    """The audit list query, newest first. Values are only ever bound parameters."""
    conditions: list[str] = []
    params: list[Any] = []
    if server:
        params.append(server)
        conditions.append(f"mcp_server = ${len(params)}")
    if decision in DECISIONS:
        params.append(decision)
        conditions.append(f"decision = ${len(params)}")
    if before_id is not None and before_id > 0:
        params.append(before_id)
        conditions.append(f"id < ${len(params)}")
    params.append(max(1, min(limit, MAX_PAGE_SIZE)))
    where = f" WHERE {' AND '.join(conditions)}" if conditions else ""
    sql = f"SELECT {_COLUMNS} FROM mcp_audit_logs{where} ORDER BY id DESC LIMIT ${len(params)}"
    return sql, params


def _row(record: Any, *, with_payload: bool = False) -> AuditRow:
    payload: Any = None
    if with_payload:
        payload = record["payload_sanitized"]
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except ValueError:
                pass
    return AuditRow(
        id=record["id"],
        created_at=record["created_at"],
        trace_id=str(record["trace_id"]),
        session_id=record["session_id"],
        agent_id=record["agent_id"],
        mcp_server=record["mcp_server"],
        rpc_method=record["rpc_method"],
        tool_name=record["tool_name"],
        direction=record["direction"],
        decision=record["decision"],
        matched_rule_id=record["matched_rule_id"],
        ml_risk_score=record["ml_risk_score"],
        severity=record["severity"],
        latency_total_ms=record["latency_total_ms"],
        payload=payload,
    )


class PostgresAuditStore:
    """Queries ``mcp_audit_logs`` through a small, lazily created asyncpg pool."""

    def __init__(self, database_url: str, *, pool_factory: PoolFactory | None = None) -> None:
        self._database_url = database_url
        self._pool_factory: PoolFactory = pool_factory or self._create_pool
        self._pool: ReadPool | None = None

    async def _create_pool(self) -> ReadPool:
        import asyncpg

        pool: ReadPool = await asyncpg.create_pool(
            self._database_url, min_size=0, max_size=2, command_timeout=5, timeout=5
        )
        return pool

    async def _get_pool(self) -> ReadPool:
        if self._pool is None:
            self._pool = await self._pool_factory()
        return self._pool

    async def _fetch(self, sql: str, *args: Any) -> Sequence[Any]:
        try:
            return await (await self._get_pool()).fetch(sql, *args)
        except Exception as exc:
            raise StoreUnavailable(type(exc).__name__) from exc

    async def _fetchrow(self, sql: str, *args: Any) -> Any:
        try:
            return await (await self._get_pool()).fetchrow(sql, *args)
        except Exception as exc:
            raise StoreUnavailable(type(exc).__name__) from exc

    async def overview(self) -> Overview:
        totals = await self._fetchrow(_TOTALS_SQL)
        hours = await self._fetch(_HOURS_SQL)
        return Overview(
            calls=int(totals["calls"] or 0),
            blocked=int(totals["blocked"] or 0),
            p50_ms=None if totals["p50_ms"] is None else float(totals["p50_ms"]),
            p99_ms=None if totals["p99_ms"] is None else float(totals["p99_ms"]),
            hours=[
                HourBucket(start=h["hour"], allowed=int(h["allowed"]), blocked=int(h["blocked"]))
                for h in hours
            ],
        )

    async def list_events(
        self, *, server: str | None, decision: str | None, before_id: int | None, limit: int
    ) -> list[AuditRow]:
        sql, params = build_list_query(
            server=server, decision=decision, before_id=before_id, limit=limit
        )
        return [_row(record) for record in await self._fetch(sql, *params)]

    async def get_event(self, event_id: int) -> AuditRow | None:
        record = await self._fetchrow(_EVENT_SQL, event_id)
        return None if record is None else _row(record, with_payload=True)

    async def servers(self) -> list[str]:
        return [record["mcp_server"] for record in await self._fetch(_SERVERS_SQL)]

    async def close(self) -> None:
        pool, self._pool = self._pool, None
        if pool is not None:
            await pool.close()
