"""Tests for Slack security alerts: the message, and the background dispatcher."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import pytest

from toolwarden.alerts import NullAlerter, SecurityAlert, SlackAlerter, build_slack_payload

WEBHOOK = "https://hooks.slack.example/services/T000/B000/SECRETTOKEN"
TRACE = "3f0c2a52-9d0e-4a53-8a5e-0d6f5c1b2a77"

Handler = Callable[[httpx.Request], Awaitable[httpx.Response]]


def make_alert(**overrides: Any) -> SecurityAlert:
    values: dict[str, Any] = {
        "rule_id": "block-destructive-sql",
        "severity": "critical",
        "server": "postgres-prod",
        "tool": "query",
        "trace_id": TRACE,
        "decision": "BLOCK",
        "reason": "Destructive SQL is not allowed",
        "agent_id": "claude-code",
        "arguments": {"sql": "DROP TABLE users"},
    }
    return SecurityAlert(**{**values, **overrides})


class Webhook:
    """A fake Slack webhook endpoint."""

    def __init__(self, handler: Handler | None = None) -> None:
        self.requests: list[httpx.Request] = []
        self._handler = handler

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self._handler is not None:
            return await self._handler(request)
        return httpx.Response(200, text="ok")

    def alerter(self, **kwargs: Any) -> SlackAlerter:
        client = httpx.AsyncClient(transport=httpx.MockTransport(self))
        return SlackAlerter(WEBHOOK, client=client, **kwargs)


# ------------------------------------------------------------------ payload


def test_payload_names_rule_severity_server_tool_and_trace_id() -> None:
    payload = build_slack_payload(make_alert())
    dumped = json.dumps(payload)
    for value in ("block-destructive-sql", "critical", "postgres-prod", "query", TRACE):
        assert value in dumped
    assert "block-destructive-sql" in payload["text"]
    assert "postgres-prod" in payload["text"]
    assert isinstance(payload["blocks"], list) and payload["blocks"]


def test_payload_redacts_secrets_in_arguments() -> None:
    alert = make_alert(arguments={"sql": "SELECT 1", "api_key": "sk-live-123"})
    dumped = json.dumps(build_slack_payload(alert))
    assert "sk-live-123" not in dumped
    assert "[REDACTED]" in dumped


def test_payload_escapes_slack_markup() -> None:
    alert = make_alert(tool="<!channel>", reason="a & b <@U1>", arguments={"q": "<!here>"})
    dumped = json.dumps(build_slack_payload(alert))
    assert "&lt;!channel&gt;" in dumped
    assert "&amp;" in dumped
    assert "<!channel>" not in dumped
    assert "<@U1>" not in dumped
    assert "<!here>" not in dumped


def test_payload_truncates_large_arguments() -> None:
    alert = make_alert(arguments={"blob": "x" * 1_000_000})
    assert len(json.dumps(build_slack_payload(alert))) < 4000


def test_payload_arguments_cannot_close_the_code_block() -> None:
    alert = make_alert(arguments={"q": "``` <!channel>"})
    dumped = json.dumps(build_slack_payload(alert))
    assert dumped.count("```") == 2


def test_payload_without_tool_or_arguments() -> None:
    payload = build_slack_payload(make_alert(tool=None, arguments=None))
    assert "block-destructive-sql" in json.dumps(payload)


# --------------------------------------------------------------- dispatcher


async def test_notify_posts_json_to_the_webhook() -> None:
    webhook = Webhook()
    alerter = webhook.alerter()
    alert = make_alert()

    alerter.notify(alert)
    await alerter.aclose()

    (request,) = webhook.requests
    assert request.method == "POST"
    assert str(request.url) == WEBHOOK
    assert json.loads(request.content) == build_slack_payload(alert)
    assert alerter.sent == 1 and alerter.failed == 0


async def test_notify_returns_before_the_webhook_answers() -> None:
    release = asyncio.Event()

    async def slow(_: httpx.Request) -> httpx.Response:
        await release.wait()
        return httpx.Response(200)

    alerter = Webhook(slow).alerter()
    alerter.notify(make_alert())  # must not block: the webhook has not answered
    assert alerter.sent == 0

    release.set()
    await alerter.aclose()
    assert alerter.sent == 1


async def test_webhook_error_status_is_logged_not_raised(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def broken(_: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="boom")

    alerter = Webhook(broken).alerter()
    with caplog.at_level(logging.ERROR, logger="toolwarden.alerts"):
        alerter.notify(make_alert())
        await alerter.aclose()

    assert alerter.failed == 1 and alerter.sent == 0
    assert any(record.levelno == logging.ERROR for record in caplog.records)
    assert "block-destructive-sql" in caplog.text
    assert "SECRETTOKEN" not in caplog.text


async def test_webhook_connection_error_is_logged_not_raised(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot connect to {request.url}", request=request)

    alerter = Webhook(down).alerter()
    with caplog.at_level(logging.ERROR, logger="toolwarden.alerts"):
        alerter.notify(make_alert())
        await alerter.aclose()

    assert alerter.failed == 1
    assert any(record.levelno == logging.ERROR for record in caplog.records)
    assert "SECRETTOKEN" not in caplog.text


async def test_repeated_alert_for_same_rule_server_tool_is_throttled() -> None:
    webhook = Webhook()
    alerter = webhook.alerter()

    for _ in range(3):
        alerter.notify(make_alert())
    alerter.notify(make_alert(tool="other_tool"))
    await alerter.aclose()

    assert len(webhook.requests) == 2
    assert alerter.dropped == 2


async def test_alert_is_sent_again_after_the_cooldown() -> None:
    webhook = Webhook()
    alerter = webhook.alerter(cooldown_sec=0.05)

    alerter.notify(make_alert())
    await asyncio.sleep(0.1)
    alerter.notify(make_alert())
    await alerter.aclose()

    assert len(webhook.requests) == 2


async def test_pending_alerts_are_capped() -> None:
    release = asyncio.Event()

    async def slow(_: httpx.Request) -> httpx.Response:
        await release.wait()
        return httpx.Response(200)

    alerter = Webhook(slow).alerter(max_pending=2)
    for index in range(5):
        alerter.notify(make_alert(tool=f"tool-{index}"))
    assert alerter.dropped == 3

    release.set()
    await alerter.aclose()
    assert alerter.sent == 2


async def test_aclose_does_not_hang_on_a_stuck_webhook() -> None:
    async def stuck(_: httpx.Request) -> httpx.Response:
        await asyncio.Event().wait()
        return httpx.Response(200)

    alerter = Webhook(stuck).alerter()
    alerter.notify(make_alert())
    await asyncio.wait_for(alerter.aclose(), timeout=5)
    assert alerter.sent == 0


async def test_null_alerter_does_nothing() -> None:
    alerter = NullAlerter()
    alerter.notify(make_alert())
    await alerter.aclose()
