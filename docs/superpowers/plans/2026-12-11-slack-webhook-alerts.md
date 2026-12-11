# Slack Webhook Alerts (TASK-203A) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Post a security alert to `SLACK_WEBHOOK_URL` whenever a policy rule with `notify_slack: true` fires, without ever delaying or failing the client's request.

**Architecture:** A new `alerts.py` owns the alert data, the Slack message and a background dispatcher. `McpProxy` gets an `AlertSink` and calls `notify()` (synchronous, non-blocking) next to its audit call. `main.py` builds the sink from settings and closes it on shutdown.

**Tech Stack:** Python 3.11+, `httpx.AsyncClient` (own client, not the upstream pool), `cachetools.TTLCache`, pytest with `httpx.MockTransport`.

**Spec:** GitHub issue `Celestial-Horizon/toolwarden#8` (acceptance criteria 1–4) and workspace `CLAUDE.md` §2.2.

## Global Constraints

- Alerts are dispatched in the background (`asyncio.create_task`); `notify()` never awaits network I/O (CLAUDE.md §2.2).
- No webhook configured → no alert, no error. A failing webhook is logged and does not affect the request.
- The alert names the rule, severity, server, tool and trace id; tool arguments go through `toolwarden.audit.sanitize_payload` first.
- The webhook URL is a secret: it never appears in a log line or an exception message that is logged.
- `ruff check` and `mypy --strict` clean; no new runtime dependency.

## Review Focus

1. **Alert flood:** an agent retrying a blocked call in a loop → at most one alert per (rule, server, tool) per 60 s; the rest are dropped and counted. *(Task 1 test)*
2. **Slack markup injection:** tool name / reason / arguments containing `<!channel>`, `<@U123>` or `&` → escaped (`&lt;`, `&gt;`, `&amp;`), so an attacker cannot ping a channel through a blocked call. *(Task 1 test)*
3. **Slow or hung webhook:** Slack not answering → request to the proxy returns immediately; the post times out after 5 s and is logged; pending posts are capped at 100 and extra alerts dropped. *(Task 1 tests)*
4. **Huge arguments:** a 1 MB argument → the arguments block is cut to 600 characters. *(Task 1 test)*
5. **Synthetic rules and unmatched calls:** `default-allow`, `default-deny`, `audit-unavailable`, `malformed-request`, `unknown-server`, `batch-rejected` never alert — only a matched policy rule with `notify_slack: true` does, whatever its action. *(Task 2 tests)*

---

### Task 1: `alerts.py` — alert model, Slack payload, background dispatcher

**Files:**
- Create: `src/toolwarden/alerts.py`
- Test: `tests/test_alerts.py`

**Interfaces:**
- Consumes: `toolwarden.audit.sanitize_payload(value) -> Any`.
- Produces:
  - `@dataclass(frozen=True, slots=True) class SecurityAlert`: `rule_id: str`, `severity: str`, `server: str`, `tool: str | None`, `trace_id: str`, `decision: str` (`"BLOCK"` / `"ALLOW"`), `reason: str`, `agent_id: str = "unknown"`, `arguments: dict[str, Any] | None = None`.
  - `class AlertSink(Protocol)`: `def notify(self, alert: SecurityAlert) -> None`, `async def aclose(self) -> None`.
  - `class NullAlerter` (implements `AlertSink`, does nothing).
  - `def build_slack_payload(alert: SecurityAlert) -> dict[str, Any]` → `{"text": <one-line fallback>, "blocks": [...]}`.
  - `class SlackAlerter(webhook_url: str, *, client: httpx.AsyncClient | None = None, timeout_sec: float = 5.0, cooldown_sec: float = 60.0, max_pending: int = 100)` with `notify`, `aclose`, and read-only counters `sent`, `failed`, `dropped`.

- [ ] **Step 1: Write failing tests** in `tests/test_alerts.py` (async tests; webhook faked with `httpx.MockTransport`; after `notify()` call `await alerter.aclose()` to flush):
  - `test_payload_names_rule_severity_server_tool_and_trace_id`: every one of those five values appears in `json.dumps(build_slack_payload(alert))`; `payload["text"]` contains rule id and server.
  - `test_payload_redacts_secrets_in_arguments`: arguments `{"sql": "SELECT 1", "api_key": "sk-live-123"}` → `"sk-live-123"` absent, `"[REDACTED]"` present.
  - `test_payload_escapes_slack_markup`: tool `"<!channel>"`, reason `"a & b <@U1>"` → dumps contains `&lt;!channel&gt;` and `&amp;`, contains no `<!channel>` and no `<@U1>`.
  - `test_payload_truncates_large_arguments`: `{"blob": "x" * 1_000_000}` → `len(json.dumps(payload)) < 4000`.
  - `test_payload_without_tool_or_arguments` (a `resources/read` block): builds without error.
  - `test_notify_posts_json_to_the_webhook`: one POST to the configured URL, body equals `build_slack_payload(alert)`, `sent == 1`.
  - `test_notify_returns_before_the_webhook_answers`: handler awaits an `asyncio.Event`; `notify()` returns, then the event is set and `aclose()` completes with `sent == 1`.
  - `test_webhook_error_status_is_logged_not_raised`: handler returns 500 → no exception, `failed == 1`, a log record at ERROR, and the webhook URL is not in `caplog.text`.
  - `test_webhook_connection_error_is_logged_not_raised`: handler raises `httpx.ConnectError` → same assertions.
  - `test_repeated_alert_for_same_rule_server_tool_is_throttled`: three identical `notify()` calls → one POST, `dropped == 2`; a different tool → second POST.
  - `test_pending_alerts_are_capped`: `max_pending=2`, handler blocked on an event, 5 distinct alerts → `dropped == 3`.
  - `test_aclose_does_not_hang_on_a_stuck_webhook`: handler never returns; `await asyncio.wait_for(alerter.aclose(), 5)` completes.
  - `test_null_alerter_does_nothing`.
- [ ] **Step 2:** Run `./.venv/bin/pytest toolwarden/tests/test_alerts.py -q` → FAIL (`ModuleNotFoundError: toolwarden.alerts`).
- [ ] **Step 3: Implement `alerts.py`.** Decisions the tests do not pin:
  - Escaping: replace `&`, `<`, `>` (in that order) in every interpolated string; arguments are rendered as `json.dumps(sanitize_payload(arguments))`, cut to 600 chars, with backticks replaced by `'` and wrapped in a ``` block.
  - Blocks: a `header` (plain_text, `ToolWarden: <decision> by rule <rule_id>`, cut to 150 chars), a `section` with `fields` for Severity / Server / Tool / Agent, a `section` with the reason, an optional arguments `section`, a `context` with the trace id.
  - `notify()`: throttle with `TTLCache(maxsize=1024, ttl=cooldown_sec)` keyed `(rule_id, server, tool)`; drop when `len(tasks) >= max_pending`; otherwise `asyncio.get_running_loop().create_task(...)`, keep the task in a set, discard on done. If there is no running loop, count as dropped.
  - `_send`: `client.post(url, json=payload, timeout=timeout_sec)`; non-2xx or `httpx.HTTPError` → `logger.error("Slack alert for rule %r failed: %s", rule_id, <status or exception class name>)` — never format the exception itself (httpx messages include the URL).
  - `aclose()`: wait up to 2 s for pending tasks, cancel the rest, close the client only if the alerter created it.
- [ ] **Step 4:** Run the same command → PASS. Run `ruff check` and `mypy` (commands in CLAUDE.md §4) → clean.
- [ ] **Step 5:** Commit `Add Slack alert dispatcher (TASK-203A)`.

### Task 2: Wire alerts into the proxy and the app

**Files:**
- Modify: `src/toolwarden/proxy.py` (`_Verdict`, `McpProxy.__init__`, `_inspect`, `_audit_request`)
- Modify: `src/toolwarden/main.py` (`create_app`, lifespan)
- Modify: `README.md` ("How it behaves": one bullet on alerts)
- Test: `tests/test_proxy.py`

**Interfaces:**
- Consumes: everything Task 1 produces.
- Produces: `McpProxy(..., alerts: AlertSink | None = None)`; `create_app(settings=None, *, upstream_transport=None, audit=None, alerts: AlertSink | None = None)`; `_Verdict.notify: bool = False`.

- [ ] **Step 1: Write failing tests** in `tests/test_proxy.py`. Add `class RecordingAlerts(NullAlerter)` collecting alerts in `.alerts`; `build()` passes it to `create_app` and `Harness` exposes it as `h.alerts`. The test policy gains `notify_slack: true` on one block rule and on one `allow` rule; one block rule stays without it.
  - `test_blocked_call_with_notify_slack_raises_an_alert`: one alert whose `rule_id`, `severity`, `server`, `tool`, `decision == "BLOCK"` match, and whose `trace_id` equals the response's `x-toolwarden-trace-id` header.
  - `test_allow_rule_with_notify_slack_raises_an_alert_and_is_forwarded`: `decision == "ALLOW"`, upstream received the call.
  - `test_rule_without_notify_slack_does_not_alert`.
  - `test_synthetic_blocks_do_not_alert`: unknown server, malformed `tools/call`, and a call that hits the policy default → `h.alerts.alerts == []`.
  - `test_alert_sink_failure_does_not_affect_the_response`: a sink whose `notify` raises → the blocked reply is still the normal `isError: true` result.
  - `test_app_without_webhook_uses_null_alerter` and `test_app_with_webhook_builds_slack_alerter` (inspect `app.state.alerts` inside `TestClient(app)`; settings `slack_webhook_url="https://hooks.slack.example/T/B/X"`).
- [ ] **Step 2:** Run `./.venv/bin/pytest toolwarden/tests/test_proxy.py -q` → the new tests FAIL.
- [ ] **Step 3: Implement.**
  - `_Verdict.notify` is set from `decision.notify_slack and decision.matched` in both the `block()` closure and the allowed return of `_inspect`; every other `_Verdict(...)` leaves it `False`.
  - `_audit_request` calls `self._alerts.notify(SecurityAlert(...))` when `verdict.notify`, inside `try/except Exception` that logs with `logger.exception` (a sink bug must not break the request). Arguments come from `verdict.message["params"]["arguments"]` when that is a dict.
  - `main.py`: `alerts` argument wins; else `SlackAlerter(url)` when `cfg.slack_webhook_url` is set, else `NullAlerter()`; stored on `app.state.alerts`; `await alerts.aclose()` in the lifespan `finally`, before the upstream client closes. Log at startup whether alerts are enabled (never the URL).
- [ ] **Step 4:** Run `./.venv/bin/pytest toolwarden/tests/ -q` → all pass; `ruff check` and `mypy` clean.
- [ ] **Step 5:** Commit `Send Slack alerts when notify_slack rules fire (TASK-203A)`.

### Task 3: QA on the real path

- [ ] **Step 1:** Start a local webhook receiver that records request bodies, start the proxy under uvicorn with `SLACK_WEBHOOK_URL` pointing at it and the shipped `policies.yaml`, send a blocked `tools/call` (`DROP TABLE`) and confirm: response time is not delayed while the receiver sleeps 3 s; exactly one alert arrives with rule, severity, server, tool and the response's trace id; a repeat within 60 s sends none; with the receiver stopped the call still returns the normal block and one ERROR line is logged without the URL.
- [ ] **Step 2:** Acceptance criterion 4 (a real Slack webhook) needs a webhook URL from the workspace owner; if none is available, record it as not verified and leave the issue Blocked (needs you).
