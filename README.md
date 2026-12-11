# ToolWarden — MCP & Agentic Security Proxy

ToolWarden is a high-performance L7 security proxy and firewall for the
[Model Context Protocol](https://modelcontextprotocol.io) (JSON-RPC 2.0 over HTTP & SSE).
It sits between MCP clients (agents) and MCP servers (tools) and provides:

- **Deterministic YAML policy enforcement** (<1 ms) on every tool call.
- **Local ONNX ModernBERT Indirect Prompt Injection detection** (<25 ms on CPU) — no data
  leaves your network.
- **Asynchronous PostgreSQL audit logging** of every request, decision and response.

## Quickstart

```bash
git clone https://github.com/Celestial-Horizon/toolwarden.git
cd toolwarden
docker-compose up --build -d
```

Then point your MCP client at the proxy instead of the upstream server:

```
http://localhost:8080/mcp/{server_name}
```

where `{server_name}` is the name of an upstream MCP server defined in your ToolWarden
configuration.

## How it behaves

- `tools/call` and `resources/read` are checked against `policies.yaml` (first matching rule
  wins). Everything else (`initialize`, `ping`, `tools/list`, notifications, ...) is forwarded
  unchanged.
- A blocked call is answered with **HTTP 200** and a JSON-RPC result carrying `isError: true`
  and `SECURITY_POLICY_VIOLATION: Action blocked by rule '<id>'. Reason: <reason>`, so the agent
  can read the reason and carry on. It is never forwarded upstream.
- Every message and decision is written to PostgreSQL (`mcp_audit_logs`) by a background
  writer; credentials in payloads are redacted.
- `FAILURE_MODE=fail_closed` (default) refuses tool calls while the audit database is
  unreachable; `fail_open` lets them through.
- A rule with `notify_slack: true` posts an alert to `SLACK_WEBHOOK_URL` in the background
  (rule, severity, server, tool, redacted arguments, trace id). Repeats of the same rule and
  server are limited to one alert per minute; a failing webhook never affects the request.
- Reload the policy without a restart: `kill -HUP <pid>` or
  `curl -X POST -H "X-Admin-Api-Key: $ADMIN_API_KEY" http://localhost:8080/admin/reload-policies`.
  An invalid file is rejected and the current policy stays active.

Responses from servers that are not `trusted` are inspected in 1800-character windows that
overlap by 400. A streamed (SSE) response is forwarded window by window, as soon as each window
scores below `ml_guardrail.default_threshold`; a window at or above it ends the stream with a
`BLOCKED_BY_GUARDRAIL` error event followed by an `isError: true` reply. A JSON response is
scanned whole and replaced by the same `isError: true` reply. Text is scored as the
client will read it (JSON escapes decoded). Content up to 400 characters long is always seen
whole by one window; with a stream, text already forwarded before a later window is flagged
has reached the client. The model that does the scoring
is not shipped yet, so until it is, responses are relayed without inspection and the proxy
enforces request policies only.

## Admin UI

Open `http://localhost:8080/ui` and sign in with the value of `ADMIN_API_KEY`. Without that
variable the UI is off and every `/ui` page answers 503.

- **Overview**: calls, blocked calls, and the median and 99th percentile proxy overhead for the
  last 24 hours, with a chart of calls per hour.
- **Audit log**: the newest calls, refreshed every 3 seconds, filtered by server and decision.
  Select a call to read its details and the sanitized payload that was recorded.
- **Policy**: the active rules and servers and the policy file, with a button that reloads the
  file. An invalid file is rejected and the current policy stays active.

Signing in sets a cookie that lasts 12 hours and is signed with the admin key, so changing the
key signs everyone out. The cookie is only marked `Secure` when the UI is reached over HTTPS:
serve it behind TLS outside local development. Wrong keys are logged but not rate
limited, and signing out does not revoke a cookie that was copied elsewhere: use a long random
key, never the placeholder from `docker-compose.yml`, and put rate limiting in front of the
proxy if `/ui` is reachable from an untrusted network. The overview and the audit log need
`DATABASE_URL`; the UI reads the audit table through its own small connection pool.

The stylesheet is prebuilt. After changing a template or `src/toolwarden/ui/styles.css`, run
`scripts/build-ui-css.sh` (needs Node.js 20+) and commit the result.

## Development

```bash
python3 -m venv .venv
./.venv/bin/pip install -e ".[dev]"
./.venv/bin/pytest
./.venv/bin/ruff check . && ./.venv/bin/mypy
```

### End-to-end check

Runs the proxy, PostgreSQL and a real upstream MCP server in containers and drives them with
the official MCP client:

```bash
./.venv/bin/pip install -e ".[e2e]"
PYTHON=./.venv/bin/python tests/e2e/run.sh --down
```

## Plugins

Policy actions are resolved through a handler registry. The built-in actions are `allow` and
`block`; additional handlers are discovered from the `toolwarden.handlers` entry-point group:

```toml
[project.entry-points."toolwarden.handlers"]
my_action = "my_package.my_module:MyActionHandler"
```

## Links

- Homepage: https://github.com/Celestial-Horizon/toolwarden
- Repository: https://github.com/Celestial-Horizon/toolwarden
- Issues: https://github.com/Celestial-Horizon/toolwarden/issues

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Copyright 2026 Celestial-Horizon.
