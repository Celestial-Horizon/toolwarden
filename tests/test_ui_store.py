"""Tests for the admin UI's read-only audit store."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from toolwarden.ui.store import (
    PostgresAuditStore,
    StoreUnavailable,
    build_list_query,
)

NOW = datetime(2026, 12, 12, 10, 30, tzinfo=UTC)


def test_list_query_without_filters() -> None:
    sql, params = build_list_query(server=None, decision=None, before_id=None, limit=50)
    assert "WHERE" not in sql
    assert "ORDER BY id DESC" in sql
    assert "payload_sanitized" not in sql  # the list never loads payloads
    assert params == [50]
    assert "LIMIT $1" in sql


def test_list_query_binds_every_filter() -> None:
    sql, params = build_list_query(server="web", decision="BLOCK", before_id=900, limit=25)
    assert "mcp_server = $1" in sql and "decision = $2" in sql and "id < $3" in sql
    assert "LIMIT $4" in sql
    assert params == ["web", "BLOCK", 900, 25]


def test_list_query_never_interpolates_values() -> None:
    hostile = "x'; DROP TABLE mcp_audit_logs; --"
    sql, params = build_list_query(server=hostile, decision=None, before_id=None, limit=10)
    assert hostile not in sql and "DROP" not in sql
    assert params == [hostile, 10]


def test_list_query_ignores_unknown_decision() -> None:
    sql, params = build_list_query(server=None, decision="DROP TABLE", before_id=None, limit=10)
    assert "decision" not in sql.split("FROM")[1]
    assert params == [10]


@pytest.mark.parametrize(("asked", "used"), [(0, 1), (-5, 1), (10_000, 200), (75, 75)])
def test_list_query_clamps_limit(asked: int, used: int) -> None:
    _, params = build_list_query(server=None, decision=None, before_id=None, limit=asked)
    assert params == [used]


def test_list_query_ignores_non_positive_before_id() -> None:
    sql, params = build_list_query(server=None, decision=None, before_id=-3, limit=10)
    assert "id <" not in sql and params == [10]


def audit_record(**overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "id": 7,
        "created_at": NOW,
        "trace_id": uuid.UUID("3f0c2a52-9d0e-4a53-8a5e-0d6f5c1b2a77"),
        "session_id": "sess-1",
        "agent_id": "claude-code",
        "mcp_server": "web",
        "rpc_method": "tools/call",
        "tool_name": "fetch",
        "direction": "request",
        "decision": "BLOCK",
        "matched_rule_id": "block-ssrf",
        "ml_risk_score": None,
        "severity": "high",
        "latency_total_ms": 3,
    }
    return {**record, **overrides}


class FakePool:
    def __init__(self) -> None:
        self.queries: list[tuple[str, tuple[Any, ...]]] = []
        self.rows: list[dict[str, Any]] = []
        self.row: dict[str, Any] | None = None
        self.fail: Exception | None = None
        self.closed = False

    async def fetch(self, sql: str, *args: Any) -> list[dict[str, Any]]:
        self.queries.append((sql, args))
        if self.fail:
            raise self.fail
        return self.rows

    async def fetchrow(self, sql: str, *args: Any) -> dict[str, Any] | None:
        self.queries.append((sql, args))
        if self.fail:
            raise self.fail
        return self.row

    async def close(self) -> None:
        self.closed = True


def make_store(pool: FakePool) -> PostgresAuditStore:
    async def factory() -> FakePool:
        return pool

    return PostgresAuditStore("postgresql://unused", pool_factory=factory)


async def test_list_events_maps_rows() -> None:
    pool = FakePool()
    pool.rows = [audit_record(), audit_record(id=6, decision="ALLOW", matched_rule_id=None)]
    rows = await make_store(pool).list_events(server="web", decision=None, before_id=None, limit=50)

    assert [row.id for row in rows] == [7, 6]
    assert rows[0].tool_name == "fetch" and rows[0].decision == "BLOCK"
    assert rows[0].trace_id == "3f0c2a52-9d0e-4a53-8a5e-0d6f5c1b2a77"
    assert rows[0].payload is None
    assert pool.queries[0][1] == ("web", 50)


async def test_get_event_decodes_the_payload() -> None:
    pool = FakePool()
    pool.row = audit_record(payload_sanitized='{"params": {"name": "fetch"}}')
    row = await make_store(pool).get_event(7)
    assert row is not None and row.payload == {"params": {"name": "fetch"}}
    assert pool.queries[0][1] == (7,)


async def test_get_event_missing() -> None:
    assert await make_store(FakePool()).get_event(1) is None


async def test_overview_zero_fills_24_hours() -> None:
    pool = FakePool()
    pool.row = {"calls": 12, "blocked": 3, "p50_ms": 1.0, "p99_ms": 9.5}
    start = NOW.replace(minute=0) - timedelta(hours=23)
    pool.rows = [
        {"hour": start + timedelta(hours=i), "allowed": i, "blocked": 0} for i in range(24)
    ]
    overview = await make_store(pool).overview()

    assert (overview.calls, overview.blocked) == (12, 3)
    assert (overview.p50_ms, overview.p99_ms) == (1.0, 9.5)
    assert len(overview.hours) == 24
    assert overview.hours[5].allowed == 5 and overview.hours[0].start == start


async def test_overview_with_no_rows_has_no_percentiles() -> None:
    pool = FakePool()
    pool.row = {"calls": 0, "blocked": 0, "p50_ms": None, "p99_ms": None}
    overview = await make_store(pool).overview()
    assert overview.calls == 0 and overview.p50_ms is None and overview.hours == []


async def test_servers_lists_distinct_names() -> None:
    pool = FakePool()
    pool.rows = [{"mcp_server": "db"}, {"mcp_server": "web"}]
    assert await make_store(pool).servers() == ["db", "web"]


async def test_driver_errors_become_store_unavailable() -> None:
    pool = FakePool()
    pool.fail = OSError("connection refused")
    store = make_store(pool)
    for call in (
        store.overview(),
        store.servers(),
        store.get_event(1),
        store.list_events(server=None, decision=None, before_id=None, limit=5),
    ):
        with pytest.raises(StoreUnavailable):
            await call


async def test_failing_pool_factory_becomes_store_unavailable() -> None:
    async def factory() -> FakePool:
        raise OSError("no route to host")

    store = PostgresAuditStore("postgresql://unused", pool_factory=factory)  # type: ignore[arg-type]
    with pytest.raises(StoreUnavailable):
        await store.servers()


async def test_close_closes_the_pool() -> None:
    pool = FakePool()
    store = make_store(pool)
    await store.servers()
    await store.close()
    assert pool.closed
