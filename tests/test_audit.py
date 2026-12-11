"""Tests for the non-blocking audit writer (database replaced by an in-memory pool)."""

import asyncio
import json
import uuid
from collections.abc import Sequence
from typing import Any

import pytest

from toolwarden.audit import (
    INSERT_SQL,
    REDACTED,
    AuditEvent,
    AuditLogger,
    NullAuditLogger,
    sanitize_payload,
)


class FakePool:
    def __init__(self) -> None:
        self.rows: list[Sequence[Any]] = []
        self.batches: list[int] = []
        self.fail_with: Exception | None = None
        self.gate: asyncio.Event | None = None
        self.closed = False

    async def executemany(self, command: str, args: Sequence[Sequence[Any]]) -> None:
        assert command == INSERT_SQL
        if self.gate is not None:
            await self.gate.wait()
        if self.fail_with is not None:
            raise self.fail_with
        for row in args:
            if row[3] == "poison":
                raise ValueError("row rejected")
        self.rows.extend(args)
        self.batches.append(len(args))

    async def close(self) -> None:
        self.closed = True


def event(server: str = "github-mcp", **kwargs: Any) -> AuditEvent:
    defaults: dict[str, Any] = {
        "session_id": "sess-1",
        "mcp_server": server,
        "rpc_method": "tools/call",
        "direction": "request",
        "decision": "ALLOW",
        "payload": {"method": "tools/call"},
    }
    return AuditEvent(**{**defaults, **kwargs})


def make_logger(pool: FakePool, **kwargs: Any) -> AuditLogger:
    async def factory() -> FakePool:
        return pool

    return AuditLogger(pool_factory=factory, retry_initial_sec=0.01, retry_max_sec=0.02, **kwargs)


async def wait_until(predicate: Any, timeout: float = 2.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while not predicate():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("condition not reached in time")
        await asyncio.sleep(0.005)


# ---------------------------------------------------------------- sanitizing


def test_sanitize_redacts_credentials_at_any_depth() -> None:
    payload = {
        "params": {
            "name": "login",
            "arguments": {
                "username": "alice",
                "password": "hunter2",
                "headers": {"Authorization": "Bearer abc", "X-Api-Key": "k"},
                "items": [{"access_token": "t", "id": 1}],
            },
        }
    }

    clean = sanitize_payload(payload)

    arguments = clean["params"]["arguments"]
    assert arguments["username"] == "alice"
    assert arguments["password"] == REDACTED
    assert arguments["headers"] == {"Authorization": REDACTED, "X-Api-Key": REDACTED}
    assert arguments["items"] == [{"access_token": REDACTED, "id": 1}]
    assert "hunter2" not in json.dumps(clean)
    assert payload["params"]["arguments"]["password"] == "hunter2"  # input is not mutated


def test_sanitize_truncates_and_stays_json_serializable() -> None:
    clean = sanitize_payload(
        {
            "big": "x" * 10_000,
            "nul": "a\x00b",
            "nan": float("nan"),
            "obj": uuid.UUID(int=1),
            "many": list(range(500)),
        }
    )

    assert len(clean["big"]) < 5000 and "TRUNCATED" in clean["big"]
    assert clean["nul"] == "ab"
    assert clean["nan"] is None
    assert clean["obj"] == "00000000-0000-0000-0000-000000000001"
    assert len(clean["many"]) == 201
    json.dumps(clean, allow_nan=False)


def test_sanitize_handles_deep_nesting() -> None:
    nested: Any = "leaf"
    for _ in range(100):
        nested = {"k": nested}

    json.dumps(sanitize_payload(nested))


def test_event_row_matches_insert_columns() -> None:
    trace = uuid.uuid4()
    row = event(
        trace_id=trace,
        tool_name="query",
        decision="BLOCK",
        matched_rule_id="block-destructive-sql",
        severity="critical",
        latency_total_ms=3,
        payload={"params": {"arguments": {"sql": "DROP TABLE t", "token": "abc"}}},
    ).as_row()

    assert len(row) == INSERT_SQL.count("$")
    assert row[0] == trace
    assert row[1:7] == ("sess-1", "unknown", "github-mcp", "tools/call", "query", "request")
    assert json.loads(row[7]) == {
        "params": {"arguments": {"sql": "DROP TABLE t", "token": REDACTED}}
    }
    assert row[8:] == ("BLOCK", "block-destructive-sql", None, "critical", 3, 0)


# -------------------------------------------------------------------- writer


async def test_events_are_written_in_the_background() -> None:
    pool = FakePool()
    audit = make_logger(pool)
    await audit.start()
    assert audit.healthy

    for index in range(5):
        audit.log(event(session_id=f"s{index}"))
    await wait_until(lambda: len(pool.rows) == 5)

    assert [row[1] for row in pool.rows] == ["s0", "s1", "s2", "s3", "s4"]
    assert audit.written == 5 and audit.dropped == 0
    await audit.stop()
    assert pool.closed


async def test_log_does_not_wait_for_the_database() -> None:
    pool = FakePool()
    pool.gate = asyncio.Event()  # the database hangs
    audit = make_logger(pool)
    await audit.start()

    started = asyncio.get_running_loop().time()
    for _ in range(100):
        audit.log(event())
    elapsed = asyncio.get_running_loop().time() - started

    assert elapsed < 0.05
    assert pool.rows == []
    pool.gate.set()
    await wait_until(lambda: len(pool.rows) == 100)
    await audit.stop()


async def test_events_are_batched() -> None:
    pool = FakePool()
    pool.gate = asyncio.Event()
    audit = make_logger(pool, batch_size=10)
    await audit.start()

    for _ in range(25):
        audit.log(event())
    await asyncio.sleep(0.02)
    pool.gate.set()
    await wait_until(lambda: len(pool.rows) == 25)

    assert max(pool.batches) == 10
    assert len(pool.batches) < 25
    await audit.stop()


async def test_full_queue_drops_events_instead_of_blocking() -> None:
    pool = FakePool()
    pool.gate = asyncio.Event()
    audit = make_logger(pool, queue_size=3, batch_size=1)
    await audit.start()

    for _ in range(10):
        audit.log(event())

    assert audit.dropped > 0
    assert audit.healthy is False  # a full queue reports as unhealthy
    pool.gate.set()
    await wait_until(lambda: audit.pending == 0)
    await wait_until(lambda: audit.healthy)
    assert len(pool.rows) + audit.dropped == 10
    await audit.stop()


async def test_database_outage_is_retried_and_recovers() -> None:
    pool = FakePool()
    audit = make_logger(pool)
    await audit.start()

    pool.fail_with = ConnectionError("db down")
    audit.log(event(session_id="during-outage"))
    await wait_until(lambda: not audit.healthy)
    assert pool.rows == []

    pool.fail_with = None
    await wait_until(lambda: audit.healthy)
    assert [row[1] for row in pool.rows] == ["during-outage"]  # nothing lost
    await audit.stop()


async def test_rejected_row_is_dropped_without_stalling_the_writer() -> None:
    pool = FakePool()
    pool.gate = asyncio.Event()
    audit = make_logger(pool)
    await audit.start()

    audit.log(event(session_id="a"))
    audit.log(event(server="poison"))
    audit.log(event(session_id="c"))
    pool.gate.set()
    await wait_until(lambda: audit.pending == 0 and audit.written == 2)

    assert sorted(row[1] for row in pool.rows) == ["a", "c"]
    assert audit.dropped == 1
    assert audit.healthy
    await audit.stop()


async def test_start_failure_is_raised_and_writer_keeps_retrying() -> None:
    pool = FakePool()
    attempts = 0

    async def factory() -> FakePool:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise ConnectionError("db not up yet")
        return pool

    audit = AuditLogger(pool_factory=factory, retry_initial_sec=0.01)
    with pytest.raises(ConnectionError):
        await audit.start()
    assert audit.healthy is False

    audit.log(event())
    await wait_until(lambda: len(pool.rows) == 1)

    assert audit.healthy
    await audit.stop()


async def test_stop_flushes_pending_events() -> None:
    pool = FakePool()
    audit = make_logger(pool)
    await audit.start()

    for _ in range(50):
        audit.log(event())
    await audit.stop()

    assert len(pool.rows) == 50


async def test_stop_gives_up_on_an_unreachable_database() -> None:
    pool = FakePool()
    audit = make_logger(pool, shutdown_flush_sec=0.05)
    await audit.start()
    pool.fail_with = ConnectionError("db down")
    audit.log(event())
    await wait_until(lambda: not audit.healthy)

    await asyncio.wait_for(audit.stop(), timeout=1.0)

    assert pool.closed


def test_requires_a_database_url_or_pool_factory() -> None:
    with pytest.raises(ValueError):
        AuditLogger(None)


async def test_null_logger_discards_events() -> None:
    audit = NullAuditLogger()
    await audit.start()
    audit.log(event())
    assert audit.healthy is True
    await audit.stop()
