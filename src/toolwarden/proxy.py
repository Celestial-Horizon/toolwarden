"""MCP reverse proxy: JSON-RPC 2.0 router over Streamable HTTP.

Clients talk to ``/mcp/{server_name}`` instead of the upstream MCP server. For every POSTed
JSON-RPC message the proxy:

* evaluates ``tools/call`` and ``resources/read`` against the policy engine and applies the
  resulting action handler;
* forwards everything else (``initialize``, ``ping``, ``tools/list``, notifications, client
  responses, ...) transparently.

Graceful rejection: a blocked call is answered with **HTTP 200** and a JSON-RPC result carrying
``isError: true``, so the agent can read the reason and recover. The proxy itself never answers
a valid JSON-RPC request with HTTP 4xx/5xx; non-2xx statuses seen by clients are either the
upstream's own (passed through) or replies to bodies that are not JSON-RPC at all.

The body forwarded upstream is always re-serialized from the parsed message that was
inspected, never the client's raw bytes, so a parser differential (duplicate keys, exotic
encodings) cannot make the upstream see something the policy engine did not.

Upstream ``text/event-stream`` responses are relayed chunk by chunk without buffering.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import time
import uuid
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, replace
from functools import partial
from typing import Any

import httpx
from cachetools import TTLCache
from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

from toolwarden.alerts import AlertSink, NullAlerter, SecurityAlert
from toolwarden.audit import AuditEvent, AuditSeverity, AuditSink
from toolwarden.config import FailureMode, Settings
from toolwarden.plugins import ActionHandlerRegistry
from toolwarden.policy_engine import PolicyEngine, ServerConfig
from toolwarden.stream_guard import (
    BLOCK_CODE,
    RULE_GUARDRAIL,
    RULE_GUARDRAIL_UNAVAILABLE,
    GuardrailBlocked,
    NullScorer,
    ResponseScorer,
    SseGuard,
    blocked_event,
    scan_text,
)

logger = logging.getLogger(__name__)

INSPECTED_METHODS = frozenset({"tools/call", "resources/read"})

# JSON-RPC 2.0 error codes
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
INTERNAL_ERROR = -32603
SERVER_ERROR = -32000  # implementation-defined server error

RULE_MALFORMED = "malformed-request"
RULE_AUDIT_UNAVAILABLE = "audit-unavailable"
RULE_UNKNOWN_SERVER = "unknown-server"
RULE_BATCH_REJECTED = "batch-rejected"
RULE_INTERNAL_ERROR = "internal-error"

TRACE_HEADER = "x-toolwarden-trace-id"
SESSION_HEADER = "mcp-session-id"
AGENT_HEADER = "x-agent-id"
UNKNOWN_AGENT = "unknown"
CLIENT_INFO_META = "io.modelcontextprotocol/clientInfo"

_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
_DROP_REQUEST_HEADERS = _HOP_BY_HOP | {
    "host",
    "content-length",
    "accept-encoding",
    "x-admin-api-key",
    TRACE_HEADER,
}
_DROP_RESPONSE_HEADERS = _HOP_BY_HOP | {"content-length"}
_STREAM_OVERLAP_CHARS = 400
_GUARD_FEED_BYTES = 4096
_MAX_AUDITED_RESPONSE_BYTES = 1024 * 1024

JsonObject = dict[str, Any]


def jsonrpc_error(request_id: Any, code: int, message: str) -> JsonObject:
    """A JSON-RPC 2.0 error response."""
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def tool_error_result(request_id: Any, text: str, *, resource_uri: str | None = None) -> JsonObject:
    """A JSON-RPC 2.0 *result* flagged ``isError: true`` (the MCP tool-error shape).

    For ``resources/read`` pass ``resource_uri``: the same text is then also returned as a
    ``contents`` entry, because clients validate that method's result against
    ``ReadResourceResult`` and would otherwise fail on the reply instead of showing it.
    """
    result: JsonObject = {
        "isError": True,
        "content": [{"type": "text", "text": text}],
        # Required by MCP protocol revision 2026-07-28; ignored by older clients.
        "resultType": "complete",
    }
    if resource_uri is not None:
        result["contents"] = [{"uri": resource_uri, "mimeType": "text/plain", "text": text}]
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def violation_text(rule_id: str, reason: str) -> str:
    return f"SECURITY_POLICY_VIOLATION: Action blocked by rule '{rule_id}'. Reason: {reason}"


def blocked_result(
    request_id: Any, rule_id: str, reason: str, *, resource_uri: str | None = None
) -> JsonObject:
    """The graceful-rejection payload for a blocked call."""
    return tool_error_result(request_id, violation_text(rule_id, reason), resource_uri=resource_uri)


def _local_result(message: JsonObject, text: str) -> JsonObject:
    """An ``isError`` result shaped for the method of ``message``."""
    resource_uri: str | None = None
    if message.get("method") == "resources/read":
        params = message.get("params")
        uri = params.get("uri") if isinstance(params, dict) else None
        resource_uri = uri if isinstance(uri, str) else "toolwarden://blocked"
    return tool_error_result(message.get("id"), text, resource_uri=resource_uri)


def is_request(message: JsonObject) -> bool:
    """A request expects a response; a notification (no ``id`` member) does not."""
    return isinstance(message.get("method"), str) and "id" in message


def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not valid JSON")


@dataclass(frozen=True, slots=True)
class _Call:
    """Per-HTTP-request context shared by every JSON-RPC message in the body."""

    server_name: str
    session_id: str
    agent_id: str
    trace_id: uuid.UUID
    started: float

    def elapsed_ms(self) -> int:
        return int((time.perf_counter() - self.started) * 1000)


@dataclass(frozen=True, slots=True)
class _Verdict:
    """Outcome of inspecting one JSON-RPC message."""

    message: JsonObject
    """The message to forward (arguments may have been rewritten by a handler)."""
    blocked: bool = False
    rule_id: str | None = None
    reason: str = ""
    severity: AuditSeverity = "info"
    tool: str | None = None
    inspected: bool = False
    notify: bool = False
    """A matched policy rule with ``notify_slack: true`` decided this message."""


class McpProxy:
    """Inspects MCP traffic and forwards what the policy allows."""

    def __init__(
        self,
        *,
        settings: Settings,
        policy: PolicyEngine,
        registry: ActionHandlerRegistry,
        client: httpx.AsyncClient,
        audit: AuditSink,
        alerts: AlertSink | None = None,
        scorer: ResponseScorer | None = None,
    ) -> None:
        self._settings = settings
        self._policy = policy
        self._registry = registry
        self._client = client
        self._audit = audit
        self._alerts: AlertSink = alerts if alerts is not None else NullAlerter()
        self._scorer: ResponseScorer = scorer if scorer is not None else NullScorer()
        # session id -> client label declared at initialize (a label for the audit log only)
        self._session_clients: TTLCache[str, str] = TTLCache(maxsize=10_000, ttl=24 * 3600)

    # ------------------------------------------------------------------ policy

    @property
    def policy(self) -> PolicyEngine:
        return self._policy

    def reload_policy(self) -> PolicyEngine:
        """Re-read the policy file and swap it in atomically.

        Raises :class:`toolwarden.policy_engine.PolicyError` and keeps the current policy
        active if the new file is invalid.
        """
        policy = PolicyEngine.from_yaml(self._settings.policies_path)
        self._policy = policy
        logger.info(
            "Policy reloaded: %d rule(s), %d server(s)", len(policy.rule_ids), len(policy.servers)
        )
        return policy

    # ---------------------------------------------------------------- handlers

    async def handle_post(self, server_name: str, request: Request) -> Response:
        """Handle a POSTed JSON-RPC message (or batch) addressed to ``server_name``."""
        call = self._new_call(server_name, request)

        body = await self._read_body(request)
        if body is None:
            return self._json(
                jsonrpc_error(None, INVALID_REQUEST, "Request body too large"), call, status=413
            )
        try:
            payload = json.loads(body, parse_constant=_reject_constant)
        except (ValueError, RecursionError):
            return self._json(jsonrpc_error(None, PARSE_ERROR, "Parse error"), call, status=400)

        is_batch = isinstance(payload, list)
        messages: list[Any] = payload if is_batch else [payload]
        if not messages or not all(_is_jsonrpc_message(m) for m in messages):
            return self._json(
                jsonrpc_error(None, INVALID_REQUEST, "Invalid JSON-RPC message"), call, status=400
            )

        if call.agent_id == UNKNOWN_AGENT:
            call = replace(call, agent_id=_declared_client(messages) or UNKNOWN_AGENT)

        try:
            return await self._route(call, request, messages, is_batch)
        except Exception:
            # Never surface an HTTP 500 for a valid JSON-RPC request: fail closed, in-protocol.
            logger.exception("Unhandled proxy error (trace_id=%s)", call.trace_id)
            return self._local_reply(
                call,
                messages,
                is_batch,
                rule_id=RULE_INTERNAL_ERROR,
                reason="Internal proxy error; the call was not completed",
                code=INTERNAL_ERROR,
            )

    async def handle_stream(self, server_name: str, request: Request) -> Response:
        """Relay ``GET`` (server-to-client SSE stream) and ``DELETE`` (session termination).

        These carry no JSON-RPC message from the client, so plain HTTP statuses are correct.
        """
        call = self._new_call(server_name, request)
        server = self._policy.servers.get(server_name)
        if server is None:
            return self._json({"error": f"Unknown MCP server '{server_name}'"}, call, status=404)

        timeout = self._client.timeout
        if request.method == "GET":
            # A standalone SSE stream is idle for long periods by design.
            timeout = httpx.Timeout(
                connect=timeout.connect, read=None, write=timeout.write, pool=timeout.pool
            )
        upstream_request = self._client.build_request(
            request.method,
            server.upstream_url,
            headers=self._upstream_headers(request, call),
            timeout=timeout,
        )
        try:
            upstream = await self._client.send(upstream_request, stream=True)
        except httpx.HTTPError as exc:
            logger.warning("Upstream %s unreachable: %r", server_name, exc)
            return self._json(
                {"error": f"Upstream MCP server '{server_name}' is unavailable"}, call, status=502
            )
        guard = self._guard_for(server, upstream)
        return StreamingResponse(
            self._relay(upstream, guard=guard, on_block=partial(self._stream_blocked, call, [])),
            status_code=upstream.status_code,
            headers=self._response_headers(
                upstream, call, decoded=guard is not None, guarded_sse=guard is not None
            ),
        )

    # ----------------------------------------------------------------- routing

    async def _route(
        self, call: _Call, request: Request, messages: list[JsonObject], is_batch: bool
    ) -> Response:
        policy = self._policy  # one consistent policy for the whole request, even across reloads
        server = policy.servers.get(call.server_name)
        if server is None:
            for message in messages:
                self._audit_request(
                    call, _Verdict(message, blocked=True, rule_id=RULE_UNKNOWN_SERVER)
                )
            return self._local_reply(
                call,
                messages,
                is_batch,
                rule_id=RULE_UNKNOWN_SERVER,
                reason=f"Unknown MCP server '{call.server_name}'",
                code=SERVER_ERROR,
            )

        verdicts = [await self._inspect(call, policy, server, message) for message in messages]

        if any(v.blocked for v in verdicts):
            replies: list[JsonObject] = []
            for verdict in verdicts:
                if not verdict.blocked:
                    # Nothing from a batch containing a violation is forwarded.
                    verdict = _Verdict(
                        verdict.message,
                        blocked=True,
                        rule_id=RULE_BATCH_REJECTED,
                        reason="Another call in the same batch violated a security policy",
                        tool=verdict.tool,
                        inspected=verdict.inspected,
                    )
                self._audit_request(call, verdict)
                if is_request(verdict.message):
                    replies.append(self._rejection(verdict))
            return self._reply(call, replies, is_batch)

        for verdict in verdicts:
            self._audit_request(call, verdict)
        return await self._forward(call, request, server, verdicts, is_batch)

    async def _inspect(
        self, call: _Call, policy: PolicyEngine, server: ServerConfig, message: JsonObject
    ) -> _Verdict:
        method = message.get("method")
        if method not in INSPECTED_METHODS:
            return _Verdict(message)

        params = message.get("params")
        tool: str | None = None
        arguments: JsonObject
        if method == "tools/call":
            raw_arguments = params.get("arguments") if isinstance(params, dict) else None
            if (
                not isinstance(params, dict)
                or not isinstance(params.get("name"), str)
                or not (raw_arguments is None or isinstance(raw_arguments, dict))
            ):
                return _Verdict(
                    message,
                    blocked=True,
                    rule_id=RULE_MALFORMED,
                    reason="tools/call requires a string 'name' and an object 'arguments'",
                    severity="medium",
                    inspected=True,
                )
            tool = params["name"]
            arguments = raw_arguments or {}
        else:  # resources/read
            if not isinstance(params, dict) or not isinstance(params.get("uri"), str):
                return _Verdict(
                    message,
                    blocked=True,
                    rule_id=RULE_MALFORMED,
                    reason="resources/read requires a string 'uri'",
                    severity="medium",
                    inspected=True,
                )
            arguments = params

        if self._settings.failure_mode is FailureMode.FAIL_CLOSED and not self._audit.healthy:
            return _Verdict(
                message,
                blocked=True,
                rule_id=RULE_AUDIT_UNAVAILABLE,
                reason="Audit log is unavailable and FAILURE_MODE is fail_closed",
                severity="high",
                tool=tool,
                inspected=True,
            )

        decision = policy.evaluate(server.name, tool, arguments)
        notify = decision.matched and decision.notify_slack

        def block(reason: str) -> _Verdict:
            return _Verdict(
                message,
                blocked=True,
                rule_id=decision.rule_id,
                reason=reason,
                severity=decision.severity,
                tool=tool,
                inspected=True,
                notify=notify,
            )

        try:
            handler = self._registry.get(decision.action)
        except KeyError:
            logger.error(
                "Rule %r uses action %r but no handler is registered; failing closed",
                decision.rule_id,
                decision.action,
            )
            return block(
                f"{decision.reason} (action '{decision.action}' is not available on this proxy)"
            )

        context: JsonObject = {
            "server": server.name,
            "method": method,
            "tool": tool,
            "arguments": arguments,
            "rule_id": decision.rule_id,
            "reason": decision.reason,
            "severity": decision.severity,
            "timeout_sec": decision.timeout_sec,
            "notify_slack": decision.notify_slack,
            "session_id": call.session_id,
            "agent_id": call.agent_id,
            "trace_id": str(call.trace_id),
        }
        try:
            result = await handler.handle(context)
        except Exception:
            logger.exception(
                "Action handler %r failed for rule %r; failing closed",
                decision.action,
                decision.rule_id,
            )
            return block(f"{decision.reason} (action '{decision.action}' failed)")

        if result.blocked:
            return block(result.reason or decision.reason)

        forwarded = message
        if result.modified_arguments is not None and method == "tools/call":
            forwarded = {**message, "params": {**params, "arguments": result.modified_arguments}}
        return _Verdict(
            forwarded,
            rule_id=decision.rule_id if decision.matched else None,
            reason=decision.reason if decision.matched else "",
            severity=decision.severity if decision.matched else "info",
            tool=tool,
            inspected=True,
            notify=notify,
        )

    async def _forward(
        self,
        call: _Call,
        request: Request,
        server: ServerConfig,
        verdicts: list[_Verdict],
        is_batch: bool,
    ) -> Response:
        messages = [v.message for v in verdicts]
        outgoing: Any = messages if is_batch else messages[0]
        content = json.dumps(
            outgoing, ensure_ascii=False, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
        headers = self._upstream_headers(request, call)
        headers.append(("content-type", "application/json"))
        upstream_request = self._client.build_request(
            "POST", server.upstream_url, headers=headers, content=content
        )

        def unavailable() -> Response:
            return self._local_reply(
                call,
                messages,
                is_batch,
                rule_id=None,
                reason=f"UPSTREAM_ERROR: MCP server '{server.name}' is unavailable",
                code=SERVER_ERROR,
            )

        try:
            upstream = await self._client.send(upstream_request, stream=True)
        except httpx.HTTPError as exc:
            logger.warning("Upstream %s unreachable: %r", server.name, exc)
            return unavailable()

        content_type = upstream.headers.get("content-type", "")
        if content_type.lower().startswith("text/event-stream"):
            self._remember_client(upstream, verdicts)
            guard = self._guard_for(server, upstream)
            return StreamingResponse(
                self._relay(
                    upstream,
                    on_complete=partial(self._audit_stream, call, verdicts),
                    guard=guard,
                    on_block=partial(self._stream_blocked, call, verdicts),
                ),
                status_code=upstream.status_code,
                headers=self._response_headers(
                    upstream, call, decoded=guard is not None, guarded_sse=guard is not None
                ),
            )

        try:
            body = await upstream.aread()
        except httpx.HTTPError as exc:
            logger.warning("Upstream %s failed mid-response: %r", server.name, exc)
            return unavailable()
        finally:
            await upstream.aclose()

        self._remember_client(upstream, verdicts)
        options = self._guard_options(server)
        if options is not None and body:
            try:
                try:
                    text = body.decode("utf-8")
                except UnicodeDecodeError:
                    # A client may decode this body differently (JSON permits UTF-16/32), so
                    # scoring a lossy UTF-8 reading would inspect something else.
                    if not options["fail_open"]:
                        raise GuardrailBlocked(
                            score=None, rule_id=RULE_GUARDRAIL_UNAVAILABLE
                        ) from None
                    logger.warning("Response body is not UTF-8; not inspected (fail_open)")
                else:
                    await scan_text(self._scorer, text, **options)
            except GuardrailBlocked as blocked:
                reason = self._record_guardrail_block(call, verdicts, blocked)
                return self._local_reply(
                    call,
                    messages,
                    is_batch,
                    rule_id=blocked.rule_id,
                    reason=reason,
                    code=SERVER_ERROR,
                )
        self._audit_responses(call, verdicts, _parse_json_body(body))
        return Response(
            content=body,
            status_code=upstream.status_code,
            headers=self._response_headers(upstream, call, decoded=True),
        )

    def _guard_options(self, server: ServerConfig) -> dict[str, Any] | None:
        """Inspection settings for responses from ``server``; ``None`` means do not inspect."""
        config = self._policy.document.ml_guardrail
        if (
            isinstance(self._scorer, NullScorer)
            or not config.enabled
            or not config.scan_untrusted_responses
            or server.trust_level == "trusted"
        ):
            return None
        return {
            "threshold": config.default_threshold,
            "window_chars": config.chunk_size_chars,
            # 400 of 1800 by default; a smaller configured window keeps the same proportion,
            # so the step between windows never shrinks to a few characters.
            "overlap_chars": min(_STREAM_OVERLAP_CHARS, config.chunk_size_chars // 4),
            "fail_open": self._settings.failure_mode is FailureMode.FAIL_OPEN,
        }

    def _guard_for(self, server: ServerConfig, upstream: httpx.Response) -> SseGuard | None:
        """A guard for this upstream SSE stream, or ``None`` when it is not to be inspected."""
        options = self._guard_options(server)
        content_type = upstream.headers.get("content-type", "").lower()
        if options is None or not content_type.startswith("text/event-stream"):
            return None
        return SseGuard(self._scorer, **options)

    async def _relay(
        self,
        upstream: httpx.Response,
        *,
        on_complete: Callable[[bytes | None], None] | None = None,
        guard: SseGuard | None = None,
        on_block: Callable[[GuardrailBlocked, bytes], bytes] | None = None,
    ) -> AsyncIterator[bytes]:
        """Forward the upstream body chunk by chunk, never buffering the whole stream.

        Without a ``guard`` no chunk is held back. With one, each chunk goes through the
        sliding-window inspector and only what it releases is forwarded; if it blocks, the
        upstream is closed at once and ``on_block`` supplies the final bytes for the client.

        When ``on_complete`` is given, a copy of what was relayed (bounded by
        ``_MAX_AUDITED_RESPONSE_BYTES``; ``None`` if larger) is handed to it once a stream ends
        unblocked, so streamed responses reach the audit log without delaying the client.
        """
        copy: bytearray | None = bytearray() if on_complete is not None else None
        last = b""
        blocked = False

        def relayed(data: bytes) -> None:
            nonlocal copy, last
            last = data[-1:]
            if copy is not None:
                if len(copy) + len(data) > _MAX_AUDITED_RESPONSE_BYTES:
                    copy = None
                else:
                    copy += data

        try:
            if guard is None:
                async for chunk in upstream.aiter_raw():
                    relayed(chunk)
                    yield chunk
            else:
                async for chunk in upstream.aiter_bytes():
                    # Feed in small pieces: each is released as soon as it is scored, instead
                    # of the client waiting for a whole large chunk to be scored first.
                    for start in range(0, len(chunk), _GUARD_FEED_BYTES):
                        cleared = await guard.feed(chunk[start : start + _GUARD_FEED_BYTES])
                        if cleared:
                            relayed(cleared)
                            yield cleared
                cleared = await guard.finish()
                if cleared:
                    relayed(cleared)
                    yield cleared
        except GuardrailBlocked as verdict:
            blocked = True
            await upstream.aclose()
            if on_block is not None:
                yield on_block(verdict, last)
        except httpx.HTTPError as exc:
            logger.warning("Upstream stream ended with an error: %r", exc)
        finally:
            await upstream.aclose()
            if on_complete is not None and not blocked:
                on_complete(bytes(copy) if copy is not None else None)

    def _stream_blocked(
        self, call: _Call, verdicts: list[_Verdict], blocked: GuardrailBlocked, last: bytes
    ) -> bytes:
        """Audit a stream the guardrail cut, and build what the client receives instead."""
        reason = self._record_guardrail_block(call, verdicts, blocked)
        out = blocked_event(
            {
                "error": BLOCK_CODE,
                "rule_id": blocked.rule_id,
                "trace_id": str(call.trace_id),
                "message": reason.removeprefix(f"{BLOCK_CODE}: "),
            },
            after=last,
        )
        # Answer every request of this POST in-protocol, so the agent's loop carries on.
        for verdict in verdicts:
            if not is_request(verdict.message):
                continue
            reply = self._rejection(
                dataclasses.replace(verdict, blocked=True, rule_id=blocked.rule_id, reason=reason)
            )
            data = json.dumps(reply, ensure_ascii=False, separators=(",", ":"))
            out += f"event: message\ndata: {data}\n\n".encode()
        return out

    def _record_guardrail_block(
        self, call: _Call, verdicts: list[_Verdict], blocked: GuardrailBlocked
    ) -> str:
        """Log, audit and alert on a response the guardrail refused; returns the reason."""
        if blocked.rule_id == RULE_GUARDRAIL:
            detail = "the response contained a suspected prompt injection and was withheld"
        else:
            detail = "the response could not be inspected and FAILURE_MODE is fail_closed"
        reason = f"{BLOCK_CODE}: {detail}"
        pending = [v for v in verdicts if is_request(v.message)]
        subject = next((v for v in pending if v.inspected), pending[0] if pending else None)
        method = subject.message.get("method") if subject is not None else None
        tool = subject.tool if subject is not None else None
        logger.warning(
            "Guardrail withheld a response from %s (rule %s, score %s, trace %s)",
            call.server_name,
            blocked.rule_id,
            blocked.score,
            call.trace_id,
        )
        self._audit.log(
            AuditEvent(
                trace_id=call.trace_id,
                session_id=call.session_id,
                agent_id=call.agent_id,
                mcp_server=call.server_name,
                rpc_method=method if isinstance(method, str) else "stream",
                tool_name=tool,
                direction="response",
                payload={"blocked": BLOCK_CODE, "risk_score": blocked.score},
                decision="BLOCK",
                matched_rule_id=blocked.rule_id,
                ml_risk_score=blocked.score,
                severity="high",
                latency_total_ms=call.elapsed_ms(),
            )
        )
        alert = SecurityAlert(
            rule_id=blocked.rule_id,
            severity="high",
            server=call.server_name,
            tool=tool,
            trace_id=str(call.trace_id),
            decision="BLOCK",
            reason=reason,
            agent_id=call.agent_id,
        )
        try:
            self._alerts.notify(alert)
        except Exception:  # a broken alert sink must never break the response
            logger.exception("Alert sink failed for rule %r", alert.rule_id)
        return reason

    def _audit_stream(self, call: _Call, verdicts: list[_Verdict], body: bytes | None) -> None:
        self._audit_responses(call, verdicts, _parse_sse_body(body) if body is not None else None)

    def _remember_client(self, upstream: httpx.Response, verdicts: list[_Verdict]) -> None:
        """Remember which client opened a session, so later requests can be attributed.

        Session-based MCP revisions declare ``clientInfo`` only in ``initialize``.
        """
        session_id = upstream.headers.get(SESSION_HEADER)
        if not session_id:
            return
        declared = _declared_client(
            [v.message for v in verdicts if v.message.get("method") == "initialize"]
        )
        if declared is not None:
            self._session_clients[session_id] = declared

    # ----------------------------------------------------------------- replies

    def _rejection(self, verdict: _Verdict) -> JsonObject:
        """The in-protocol reply for a request that is not being forwarded."""
        request_id = verdict.message.get("id")
        if verdict.message.get("method") in INSPECTED_METHODS:
            text = violation_text(verdict.rule_id or RULE_INTERNAL_ERROR, verdict.reason)
            return _local_result(verdict.message, text)
        return jsonrpc_error(request_id, SERVER_ERROR, verdict.reason)

    def _local_reply(
        self,
        call: _Call,
        messages: list[JsonObject],
        is_batch: bool,
        *,
        rule_id: str | None,
        reason: str,
        code: int,
    ) -> Response:
        """Answer every request in ``messages`` locally, with HTTP 200.

        Calls that an agent runtime surfaces to the model (``tools/call``, ``resources/read``)
        get an ``isError: true`` result; other methods get a JSON-RPC error object.
        """
        replies: list[JsonObject] = []
        for message in messages:
            if not is_request(message):
                continue
            request_id = message.get("id")
            if message.get("method") in INSPECTED_METHODS:
                text = violation_text(rule_id, reason) if rule_id is not None else reason
                replies.append(_local_result(message, text))
            else:
                replies.append(jsonrpc_error(request_id, code, reason))
        return self._reply(call, replies, is_batch)

    def _reply(self, call: _Call, replies: list[JsonObject], is_batch: bool) -> Response:
        if not replies:
            # Only notifications/responses were sent: nothing to answer (MCP: 202 Accepted).
            return Response(status_code=202, headers={TRACE_HEADER: str(call.trace_id)})
        return self._json(replies if is_batch else replies[0], call)

    def _json(self, content: Any, call: _Call, *, status: int = 200) -> Response:
        return JSONResponse(content, status_code=status, headers={TRACE_HEADER: str(call.trace_id)})

    # ------------------------------------------------------------------- audit

    def _audit_request(self, call: _Call, verdict: _Verdict) -> None:
        method = verdict.message.get("method")
        if not isinstance(method, str):
            return  # a client response to a server-initiated request
        self._audit.log(
            AuditEvent(
                trace_id=call.trace_id,
                session_id=call.session_id,
                agent_id=call.agent_id,
                mcp_server=call.server_name,
                rpc_method=method,
                tool_name=verdict.tool,
                direction="request",
                payload=verdict.message,
                decision="BLOCK" if verdict.blocked else "ALLOW",
                matched_rule_id=verdict.rule_id,
                severity=verdict.severity,
                latency_total_ms=call.elapsed_ms(),
            )
        )
        if verdict.notify and verdict.rule_id is not None:
            self._alert(call, verdict)

    def _alert(self, call: _Call, verdict: _Verdict) -> None:
        params = verdict.message.get("params")
        arguments = params.get("arguments") if isinstance(params, dict) else None
        alert = SecurityAlert(
            rule_id=verdict.rule_id or "",
            severity=verdict.severity,
            server=call.server_name,
            tool=verdict.tool,
            trace_id=str(call.trace_id),
            decision="BLOCK" if verdict.blocked else "ALLOW",
            reason=verdict.reason,
            agent_id=call.agent_id,
            arguments=arguments if isinstance(arguments, dict) else None,
        )
        try:
            self._alerts.notify(alert)
        except Exception:  # a broken alert sink must never break the request
            logger.exception("Alert sink failed for rule %r", alert.rule_id)

    def _audit_responses(
        self, call: _Call, verdicts: list[_Verdict], items: list[Any] | None
    ) -> None:
        """Log one response row per inspected request. ``items`` are the upstream's JSON-RPC
        messages, or ``None`` when the body was too large or not parseable."""
        inspected = [v for v in verdicts if v.inspected and is_request(v.message)]
        if not inspected:
            return
        by_id: dict[str, Any] = {}
        for item in items or []:
            if isinstance(item, dict) and "id" in item and "method" not in item:
                by_id[json.dumps(item["id"])] = item
        for verdict in inspected:
            payload = by_id.get(json.dumps(verdict.message.get("id")), {"unparsed": True})
            self._audit.log(
                AuditEvent(
                    trace_id=call.trace_id,
                    session_id=call.session_id,
                    agent_id=call.agent_id,
                    mcp_server=call.server_name,
                    rpc_method=str(verdict.message["method"]),
                    tool_name=verdict.tool,
                    direction="response",
                    payload=payload,
                    decision="ALLOW",
                    matched_rule_id=verdict.rule_id,
                    severity=verdict.severity,
                    latency_total_ms=call.elapsed_ms(),
                )
            )

    # ----------------------------------------------------------------- helpers

    def _new_call(self, server_name: str, request: Request) -> _Call:
        session_id = request.headers.get(SESSION_HEADER) or "none"
        agent_id = (
            request.headers.get(AGENT_HEADER)
            or self._session_clients.get(session_id)
            or UNKNOWN_AGENT
        )
        return _Call(
            server_name=server_name,
            session_id=session_id,
            agent_id=agent_id,
            trace_id=uuid.uuid4(),
            started=time.perf_counter(),
        )

    async def _read_body(self, request: Request) -> bytes | None:
        """Read the request body, or return ``None`` if it exceeds ``max_request_bytes``."""
        limit = self._settings.max_request_bytes
        chunks: list[bytes] = []
        size = 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > limit:
                return None
            chunks.append(chunk)
        return b"".join(chunks)

    def _upstream_headers(self, request: Request, call: _Call) -> list[tuple[str, str]]:
        headers = [
            (name, value)
            for name, value in request.headers.items()
            if name.lower() not in _DROP_REQUEST_HEADERS and name.lower() != "content-type"
        ]
        # Ask for an uncompressed body so streams can be relayed (and later inspected) as-is.
        headers.append(("accept-encoding", "identity"))
        headers.append((TRACE_HEADER, str(call.trace_id)))
        return headers

    def _response_headers(
        self, upstream: httpx.Response, call: _Call, *, decoded: bool, guarded_sse: bool = False
    ) -> dict[str, str]:
        drop = _DROP_RESPONSE_HEADERS | {"content-encoding"} if decoded else _DROP_RESPONSE_HEADERS
        headers = {
            name: value for name, value in upstream.headers.items() if name.lower() not in drop
        }
        if guarded_sse:
            # The guard reads the stream as UTF-8 (which SSE requires). Declare exactly that,
            # so a charset parameter cannot make the client decode it differently.
            headers["content-type"] = "text/event-stream; charset=utf-8"
        headers[TRACE_HEADER] = str(call.trace_id)
        return headers


def _is_jsonrpc_message(message: Any) -> bool:
    """A request/notification (string ``method``) or a response (``result`` / ``error``)."""
    if not isinstance(message, dict):
        return False
    if "method" in message:
        return isinstance(message["method"], str)
    return "result" in message or "error" in message


def _parse_json_body(body: bytes) -> list[Any] | None:
    if len(body) > _MAX_AUDITED_RESPONSE_BYTES:
        return None
    try:
        parsed = json.loads(body)
    except ValueError:
        return None
    return parsed if isinstance(parsed, list) else [parsed]


def _parse_sse_body(body: bytes) -> list[Any]:
    """JSON payloads of the ``data:`` fields of a complete SSE body (non-JSON events skipped)."""
    items: list[Any] = []
    text = body.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    for event in text.split("\n\n"):
        data = "\n".join(
            line[5:].removeprefix(" ") for line in event.split("\n") if line.startswith("data:")
        )
        if not data:
            continue
        try:
            items.append(json.loads(data))
        except ValueError:
            continue
    return items


def _declared_client(messages: list[JsonObject]) -> str | None:
    """``name/version`` the client declares about itself, used as a fallback agent label.

    Stateless MCP revisions (2026-07-28) carry ``clientInfo`` in every request's ``_meta``;
    older ones only send it in ``initialize``. It is self-reported and only a label.
    """
    for message in messages:
        params = message.get("params")
        if not isinstance(params, dict):
            continue
        meta = params.get("_meta")
        info = meta.get(CLIENT_INFO_META) if isinstance(meta, dict) else None
        if not isinstance(info, dict):
            info = params.get("clientInfo") if message.get("method") == "initialize" else None
        if isinstance(info, dict) and isinstance(info.get("name"), str) and info["name"]:
            version = info.get("version")
            label = (
                f"{info['name']}/{version}"
                if isinstance(version, str) and version
                else info["name"]
            )
            return str(label)[:128]
    return None


# --------------------------------------------------------------------- routes

router = APIRouter(prefix="/mcp", tags=["mcp"])


def _proxy(request: Request) -> McpProxy:
    proxy = request.app.state.proxy
    assert isinstance(proxy, McpProxy)
    return proxy


@router.post("/{server_name}")
async def mcp_post(server_name: str, request: Request) -> Response:
    return await _proxy(request).handle_post(server_name, request)


@router.get("/{server_name}")
async def mcp_get(server_name: str, request: Request) -> Response:
    return await _proxy(request).handle_stream(server_name, request)


@router.delete("/{server_name}")
async def mcp_delete(server_name: str, request: Request) -> Response:
    return await _proxy(request).handle_stream(server_name, request)
