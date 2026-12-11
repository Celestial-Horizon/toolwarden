"""Security alerts to a Slack incoming webhook.

When a policy rule with ``notify_slack: true`` fires, the proxy hands a :class:`SecurityAlert`
to an :class:`AlertSink`. :class:`SlackAlerter` posts it in a background task, so a slow or
broken webhook can never delay or fail the request that triggered it.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from dataclasses import dataclass
from typing import Any, Protocol

import httpx
from cachetools import TTLCache

from toolwarden.audit import sanitize_payload

logger = logging.getLogger(__name__)

_MAX_ARGUMENT_CHARS = 600
_MAX_REASON_CHARS = 500
_MAX_NAME_CHARS = 100
_MAX_HEADER_CHARS = 150  # Slack's limit for a header block
_SHUTDOWN_FLUSH_SEC = 2.0
_PARTIAL_ENTITY_RE = re.compile(r"&[a-z]{0,3}$")


@dataclass(frozen=True, slots=True)
class SecurityAlert:
    """What happened, in the terms an on-call reviewer needs."""

    rule_id: str
    severity: str
    server: str
    tool: str | None
    trace_id: str
    decision: str
    reason: str
    agent_id: str = "unknown"
    arguments: dict[str, Any] | None = None


class AlertSink(Protocol):
    """Receives alerts. ``notify`` must return immediately and never raise."""

    def notify(self, alert: SecurityAlert) -> None: ...

    async def aclose(self) -> None: ...


class NullAlerter:
    """Used when no webhook is configured: alerts are discarded."""

    def notify(self, alert: SecurityAlert) -> None:
        return None

    async def aclose(self) -> None:
        return None


def _escape(text: str, limit: int) -> str:
    """Escape Slack control characters so untrusted text cannot mention users or channels."""
    # JSON permits lone surrogates, which cannot be encoded as UTF-8 for the HTTP body.
    text = text.encode("utf-8", "replace").decode("utf-8")
    escaped = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    if len(escaped) > limit:
        escaped = _PARTIAL_ENTITY_RE.sub("", escaped[:limit]) + "…"
    return escaped


def _render_arguments(arguments: dict[str, Any]) -> str:
    rendered = json.dumps(sanitize_payload(arguments), ensure_ascii=False, default=str)
    # Backticks would let the text close the code block it is shown in.
    return _escape(rendered.replace("`", "'"), _MAX_ARGUMENT_CHARS)


def build_slack_payload(alert: SecurityAlert) -> dict[str, Any]:
    """Build the Slack message (Block Kit, with a plain-text fallback) for ``alert``."""
    rule = _escape(alert.rule_id, _MAX_NAME_CHARS)
    server = _escape(alert.server, _MAX_NAME_CHARS)
    tool = _escape(alert.tool, _MAX_NAME_CHARS) if alert.tool else "—"
    severity = _escape(alert.severity, _MAX_NAME_CHARS)
    decision = _escape(alert.decision, _MAX_NAME_CHARS)
    header = f"ToolWarden: {decision} by rule {rule}"[:_MAX_HEADER_CHARS]

    blocks: list[dict[str, Any]] = [
        {"type": "header", "text": {"type": "plain_text", "text": header}},
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Severity:*\n{severity}"},
                {"type": "mrkdwn", "text": f"*Server:*\n{server}"},
                {"type": "mrkdwn", "text": f"*Tool:*\n{tool}"},
                {"type": "mrkdwn", "text": f"*Agent:*\n{_escape(alert.agent_id, _MAX_NAME_CHARS)}"},
            ],
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"*Reason:* {_escape(alert.reason, _MAX_REASON_CHARS)}",
            },
        },
    ]
    if alert.arguments:
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Arguments:*\n```{_render_arguments(alert.arguments)}```",
                },
            }
        )
    blocks.append(
        {
            "type": "context",
            "elements": [
                {"type": "mrkdwn", "text": f"Trace ID: {_escape(alert.trace_id, _MAX_NAME_CHARS)}"}
            ],
        }
    )
    return {
        "text": f"ToolWarden: {decision} by rule {rule} on {server} (severity {severity})",
        "blocks": blocks,
    }


class SlackAlerter:
    """Posts alerts to a Slack incoming webhook in the background.

    Repeats of the same (rule, server) within ``cooldown_sec`` are dropped, so an agent
    retrying a blocked call in a loop cannot flood the channel. The key holds only names the
    operator defined: the tool name is chosen by the caller and could be rotated to get past
    the limit. A failed post clears the key, so the next occurrence is tried again. At most
    ``max_pending`` posts are in flight; alerts beyond that are dropped, not queued.
    """

    def __init__(
        self,
        webhook_url: str,
        *,
        client: httpx.AsyncClient | None = None,
        timeout_sec: float = 5.0,
        cooldown_sec: float = 60.0,
        max_pending: int = 100,
    ) -> None:
        self._webhook_url = webhook_url
        self._owns_client = client is None
        self._client = client if client is not None else httpx.AsyncClient()
        self._timeout_sec = timeout_sec
        self._max_pending = max_pending
        self._recent: TTLCache[tuple[str, str], bool] = TTLCache(
            maxsize=1024, ttl=cooldown_sec
        )
        self._tasks: set[asyncio.Task[None]] = set()
        self.sent = 0
        self.failed = 0
        self.dropped = 0

    def notify(self, alert: SecurityAlert) -> None:
        key = (alert.rule_id, alert.server)
        if key in self._recent or len(self._tasks) >= self._max_pending:
            self.dropped += 1
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            self.dropped += 1
            return
        self._recent[key] = True
        task = loop.create_task(self._send(alert))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _send(self, alert: SecurityAlert) -> None:
        # Every outcome ends in ``sent`` or ``failed``. Never log the exception text or the
        # URL: the webhook URL is a credential and httpx puts it in its messages.
        try:
            response = await self._client.post(
                self._webhook_url, json=build_slack_payload(alert), timeout=self._timeout_sec
            )
            outcome = None if response.is_success else f"HTTP {response.status_code}"
        except Exception as exc:  # noqa: BLE001 - any error: an alert must not vanish silently
            outcome = type(exc).__name__
        if outcome is None:
            self.sent += 1
            return
        self.failed += 1
        self._recent.pop((alert.rule_id, alert.server), None)
        logger.error("Slack alert for rule %r failed: %s", alert.rule_id, outcome)

    async def aclose(self) -> None:
        """Give in-flight alerts a moment to finish, then cancel the rest."""
        if self._tasks:
            _, pending = await asyncio.wait(set(self._tasks), timeout=_SHUTDOWN_FLUSH_SEC)
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
        if self._owns_client:
            await self._client.aclose()
