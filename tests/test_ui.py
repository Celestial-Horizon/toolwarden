"""Tests for the admin UI at /ui."""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from toolwarden.audit import NullAuditLogger
from toolwarden.config import Settings
from toolwarden.main import create_app
from toolwarden.ui.auth import SESSION_COOKIE, issue_session
from toolwarden.ui.store import AuditRow, HourBucket, Overview, StoreUnavailable

ADMIN_KEY = "test-admin-key"
NOW = datetime(2026, 12, 12, 10, 0, tzinfo=UTC)

POLICY = """
default_action: allow
servers:
  - name: "db"
    upstream_url: "http://upstream.test/mcp"
    trust_level: "trusted"
  - name: "web"
    upstream_url: "http://web.test/mcp"
rules:
  - id: "block-drop"
    description: "No destructive SQL"
    match:
      server: "db"
      tool: "query"
      arguments:
        sql:
          regex: "(?i)\\\\bDROP\\\\b"
    action: "block"
    severity: "critical"
    notify_slack: true
"""

XSS = '"><script>alert(1)</script><img src=x onerror=alert(2)>'


def make_row(**overrides: Any) -> AuditRow:
    values: dict[str, Any] = {
        "id": 41,
        "created_at": NOW,
        "trace_id": str(uuid.UUID(int=41)),
        "session_id": "sess-1",
        "agent_id": "claude-code",
        "mcp_server": "db",
        "rpc_method": "tools/call",
        "tool_name": "query",
        "direction": "request",
        "decision": "BLOCK",
        "matched_rule_id": "block-drop",
        "ml_risk_score": None,
        "severity": "critical",
        "latency_total_ms": 2,
        "payload": None,
    }
    return AuditRow(**{**values, **overrides})


class FakeStore:
    def __init__(self) -> None:
        self.rows = [make_row(), make_row(id=40, decision="ALLOW", matched_rule_id=None)]
        self.overview_value = Overview(
            calls=1234,
            blocked=56,
            p50_ms=1.0,
            p99_ms=17.5,
            hours=[
                HourBucket(start=NOW - timedelta(hours=23 - i), allowed=i * 3, blocked=i % 4)
                for i in range(24)
            ],
        )
        self.list_calls: list[dict[str, Any]] = []
        self.fail = False
        self.closed = False

    def _check(self) -> None:
        if self.fail:
            raise StoreUnavailable("ConnectionRefusedError")

    async def overview(self) -> Overview:
        self._check()
        return self.overview_value

    async def list_events(self, **kwargs: Any) -> list[AuditRow]:
        self._check()
        self.list_calls.append(kwargs)
        return self.rows

    async def get_event(self, event_id: int) -> AuditRow | None:
        self._check()
        for row in self.rows:
            if row.id == event_id:
                payload = {"params": {"name": row.tool_name, "arguments": {"sql": "DROP TABLE x"}}}
                return make_row(**{**_as_dict(row), "payload": row.payload or payload})
        return None

    async def servers(self) -> list[str]:
        self._check()
        return ["db", "web"]

    async def close(self) -> None:
        self.closed = True


def _as_dict(row: AuditRow) -> dict[str, Any]:
    return {name: getattr(row, name) for name in row.__dataclass_fields__}


class Ui:
    def __init__(self, client: TestClient, store: FakeStore, policy_path: Path, app: Any) -> None:
        self.client = client
        self.store = store
        self.policy_path = policy_path
        self.app = app

    def sign_in(self) -> None:
        self.client.cookies.set(SESSION_COOKIE, issue_session(ADMIN_KEY), path="/ui")


def build(tmp_path: Path, *, store: Any = "fake", **overrides: Any) -> Iterator[Ui]:
    policy_path = tmp_path / "policies.yaml"
    policy_path.write_text(POLICY, encoding="utf-8")
    values: dict[str, Any] = {
        "policies_path": policy_path,
        "admin_api_key": ADMIN_KEY,
        "database_url": None,
        "failure_mode": "fail_open",
    }
    settings = Settings(_env_file=None, **{**values, **overrides})  # type: ignore[arg-type]
    fake = FakeStore()
    app = create_app(settings, audit=NullAuditLogger(), ui_store=fake if store == "fake" else store)
    with TestClient(app, follow_redirects=False) as client:
        yield Ui(client, fake, policy_path, app)


@pytest.fixture
def ui(tmp_path: Path) -> Iterator[Ui]:
    yield from build(tmp_path)


@pytest.fixture
def signed_in(ui: Ui) -> Ui:
    ui.sign_in()
    return ui


HX = {"HX-Request": "true"}

# ----------------------------------------------------------------- sign in


def test_signed_out_page_request_redirects_to_login(ui: Ui) -> None:
    for path in ("/ui", "/ui/audit", "/ui/policy", "/ui/audit/41"):
        response = ui.client.get(path)
        assert response.status_code == 303, path
        assert response.headers["location"] == "/ui/login"


def test_signed_out_htmx_request_gets_401_and_a_redirect_header(ui: Ui) -> None:
    response = ui.client.get("/ui/partials/audit-rows", headers=HX)
    assert response.status_code == 401
    assert response.headers["hx-redirect"] == "/ui/login"
    assert "query" not in response.text


def test_login_page_renders(ui: Ui) -> None:
    response = ui.client.get("/ui/login")
    assert response.status_code == 200
    assert 'name="api_key"' in response.text and 'type="password"' in response.text


def test_login_with_the_right_key_sets_a_strict_http_only_cookie(ui: Ui) -> None:
    response = ui.client.post("/ui/login", data={"api_key": ADMIN_KEY})
    assert response.status_code == 303 and response.headers["location"] == "/ui"
    cookie = response.headers["set-cookie"]
    assert cookie.startswith(f"{SESSION_COOKIE}=")
    lowered = cookie.lower()
    assert "httponly" in lowered and "samesite=strict" in lowered and "path=/ui" in lowered
    assert "max-age=43200" in lowered
    assert ui.client.get("/ui").status_code == 200  # the client kept the cookie


def test_login_with_a_wrong_key_is_refused(ui: Ui) -> None:
    response = ui.client.post("/ui/login", data={"api_key": "nope"})
    assert response.status_code == 401
    assert "set-cookie" not in response.headers
    assert "not correct" in response.text
    assert ui.client.get("/ui").status_code == 303


def test_login_with_a_garbage_body_is_refused(ui: Ui) -> None:
    response = ui.client.post(
        "/ui/login",
        content=b"\xff\xfe\x00",
        headers={"content-type": "application/x-www-form-urlencoded"},
    )
    assert response.status_code == 401


def test_forged_or_expired_cookie_is_rejected(ui: Ui) -> None:
    ui.client.cookies.set(SESSION_COOKIE, issue_session("another-key"), path="/ui")
    assert ui.client.get("/ui").status_code == 303
    ui.client.cookies.set(SESSION_COOKIE, issue_session(ADMIN_KEY, now=1000.0), path="/ui")
    assert ui.client.get("/ui").status_code == 303


def test_admin_key_header_is_accepted(ui: Ui) -> None:
    assert ui.client.get("/ui", headers={"X-Admin-Api-Key": ADMIN_KEY}).status_code == 200
    assert ui.client.get("/ui", headers={"Authorization": f"Bearer {ADMIN_KEY}"}).status_code == 200
    assert ui.client.get("/ui", headers={"X-Admin-Api-Key": "nope"}).status_code == 303


def test_sign_out_clears_the_cookie(signed_in: Ui) -> None:
    response = signed_in.client.post("/ui/logout", headers=HX)
    assert response.status_code in (200, 303)
    assert f"{SESSION_COOKIE}=" in response.headers["set-cookie"]
    assert "max-age=0" in response.headers["set-cookie"].lower()


def test_ui_is_disabled_without_an_admin_key(tmp_path: Path) -> None:
    for ui in build(tmp_path, admin_api_key=None):
        for path in ("/ui", "/ui/login", "/ui/audit", "/ui/policy"):
            response = ui.client.get(path)
            assert response.status_code == 503, path
            assert "ADMIN_API_KEY" in response.text
        assert ui.client.post("/ui/login", data={"api_key": ""}).status_code == 503


@pytest.mark.parametrize("path", ["/ui/login", "/ui", "/ui/audit", "/ui/policy", "/ui/audit/41"])
def test_security_headers_on_every_page(signed_in: Ui, path: str) -> None:
    headers = signed_in.client.get(path).headers
    csp = headers["content-security-policy"]
    assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert headers["x-frame-options"] == "DENY"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["cache-control"] == "no-store"
    assert headers["x-content-type-options"] == "nosniff"


def test_pages_have_no_inline_script_or_style(signed_in: Ui) -> None:
    for path in ("/ui/login", "/ui", "/ui/audit", "/ui/policy", "/ui/audit/41"):
        html = signed_in.client.get(path).text
        assert not re.search(r"<script(?![^>]*\bsrc=)", html), path
        assert "<style" not in html and " style=" not in html, path
        assert not re.search(r"\son[a-z]+=", html), path


# ---------------------------------------------------------------- overview


def test_overview_shows_the_24_hour_figures(signed_in: Ui) -> None:
    html = signed_in.client.get("/ui").text
    assert "1,234" in html and "56" in html
    assert "1 ms" in html and "17.5 ms" in html
    assert html.count('class="bar-allowed"') == 23  # hour 0 has no allowed calls
    assert "<svg" in html


def test_overview_partial_refreshes_itself(signed_in: Ui) -> None:
    html = signed_in.client.get("/ui").text
    assert 'hx-get="/ui/partials/overview"' in html and "every 10s" in html
    partial = signed_in.client.get("/ui/partials/overview", headers=HX)
    assert partial.status_code == 200
    assert "<html" not in partial.text and "1,234" in partial.text


def test_overview_empty_state(signed_in: Ui) -> None:
    signed_in.store.overview_value = Overview(0, 0, None, None, [])
    html = signed_in.client.get("/ui").text
    assert "No calls in the last 24 hours" in html


def test_overview_when_the_database_is_unreachable(signed_in: Ui) -> None:
    signed_in.store.fail = True
    response = signed_in.client.get("/ui")
    assert response.status_code == 200
    assert "audit database is not reachable" in response.text


def test_pages_without_a_database(tmp_path: Path) -> None:
    for ui in build(tmp_path, store=None):
        ui.sign_in()
        for path in ("/ui", "/ui/audit"):
            response = ui.client.get(path)
            assert response.status_code == 200
            assert "Audit logging is off" in response.text and "DATABASE_URL" in response.text
        assert ui.client.get("/ui/policy").status_code == 200  # works without a database


# --------------------------------------------------------------- audit log


def test_audit_page_lists_events_and_refreshes_every_3s(signed_in: Ui) -> None:
    html = signed_in.client.get("/ui/audit").text
    assert "block-drop" in html and "query" in html and "claude-code" in html
    assert "Blocked" in html and "Allowed" in html
    assert 'hx-get="/ui/partials/audit-rows' in html and "every 3s" in html
    assert '<option value="web"' in html and '<option value="BLOCK"' in html


def test_audit_filters_reach_the_store(signed_in: Ui) -> None:
    html = signed_in.client.get("/ui/audit?server=web&decision=BLOCK&before=500").text
    assert signed_in.store.list_calls[-1] == {
        "server": "web",
        "decision": "BLOCK",
        "before_id": 500,
        "limit": 100,
    }
    # The self-refresh keeps the filters, and the form shows them as selected.
    assert "server=web" in html and "decision=BLOCK" in html
    assert re.search(r'<option value="web"[^>]*selected', html)


@pytest.mark.parametrize(
    "query",
    [
        "decision=DROP%20TABLE",
        "before=abc",
        "before=-5",
        "before=99999999999999999999999",
        "server=%00%27",
    ],
)
def test_hostile_filter_values_do_not_break_the_page(signed_in: Ui, query: str) -> None:
    response = signed_in.client.get(f"/ui/audit?{query}")
    assert response.status_code == 200
    call = signed_in.store.list_calls[-1]
    assert call["decision"] in (None, "BLOCK", "ALLOW", "REQUIRE_APPROVAL", "ALERT")
    assert call["before_id"] is None or 0 < call["before_id"] < 2**63


def test_audit_rows_partial(signed_in: Ui) -> None:
    response = signed_in.client.get("/ui/partials/audit-rows?decision=ALLOW", headers=HX)
    assert response.status_code == 200
    assert "<html" not in response.text and "<tr" in response.text
    assert signed_in.store.list_calls[-1]["decision"] == "ALLOW"


def test_audit_empty_state(signed_in: Ui) -> None:
    signed_in.store.rows = []
    assert "No matching calls" in signed_in.client.get("/ui/audit").text


def test_audit_detail_shows_the_sanitized_payload(signed_in: Ui) -> None:
    response = signed_in.client.get("/ui/audit/41", headers=HX)
    assert response.status_code == 200
    assert "DROP TABLE x" in response.text and "block-drop" in response.text
    assert str(uuid.UUID(int=41)) in response.text


def test_audit_detail_missing_row(signed_in: Ui) -> None:
    assert signed_in.client.get("/ui/audit/999", headers=HX).status_code == 404
    assert signed_in.client.get("/ui/audit/not-a-number").status_code in (404, 422)


def test_attacker_controlled_text_is_rendered_inert(signed_in: Ui) -> None:
    signed_in.store.rows = [
        make_row(
            tool_name=XSS,
            matched_rule_id=XSS,
            agent_id=XSS,
            mcp_server=XSS,
            session_id=XSS,
            payload={"params": {"arguments": {XSS: XSS}}},
        )
    ]
    for path in ("/ui/audit", "/ui/partials/audit-rows", "/ui/audit/41"):
        html = signed_in.client.get(path, headers=HX).text
        assert "<script>alert" not in html and "<img src=x" not in html, path
        assert "&lt;script&gt;" in html, path


def test_audit_when_the_database_is_unreachable(signed_in: Ui) -> None:
    signed_in.store.fail = True
    for path in ("/ui/audit", "/ui/partials/audit-rows", "/ui/audit/41"):
        response = signed_in.client.get(path, headers=HX)
        assert response.status_code == 200, path
        assert "audit database is not reachable" in response.text, path


# ------------------------------------------------------------------ policy


def test_policy_page_shows_the_active_policy(signed_in: Ui) -> None:
    html = signed_in.client.get("/ui/policy").text
    assert "block-drop" in html and "No destructive SQL" in html
    assert "upstream.test" in html and "trusted" in html
    assert "default_action: allow" in html  # the file text
    assert 'hx-post="/ui/policy/reload"' in html


def test_reload_policy_picks_up_a_changed_file(signed_in: Ui) -> None:
    signed_in.policy_path.write_text(
        POLICY.replace('id: "block-drop"', 'id: "block-drop-v2"'), encoding="utf-8"
    )
    response = signed_in.client.post("/ui/policy/reload", headers=HX)
    assert response.status_code == 200
    assert "Policy reloaded: 1 rule, 2 servers" in response.text
    assert "block-drop-v2" in signed_in.client.get("/ui/policy").text
    assert signed_in.app.state.proxy.policy.rule_ids == ["block-drop-v2"]


def test_reload_with_an_invalid_file_keeps_the_old_policy(signed_in: Ui) -> None:
    signed_in.policy_path.write_text("rules: [not valid", encoding="utf-8")
    response = signed_in.client.post("/ui/policy/reload", headers=HX)
    assert response.status_code == 422
    assert "Policy not reloaded" in response.text and "still active" in response.text
    assert signed_in.app.state.proxy.policy.rule_ids == ["block-drop"]
    page = signed_in.client.get("/ui/policy")
    assert page.status_code == 200 and "block-drop" in page.text


def test_reload_requires_proof_of_same_origin(signed_in: Ui) -> None:
    assert signed_in.client.post("/ui/policy/reload").status_code == 403
    cross = signed_in.client.post("/ui/policy/reload", headers={"Origin": "https://evil.example"})
    assert cross.status_code == 403
    same = signed_in.client.post("/ui/policy/reload", headers={"Origin": "http://testserver"})
    assert same.status_code == 200
    assert signed_in.client.post("/ui/logout").status_code == 403


def test_reload_requires_a_session(ui: Ui) -> None:
    assert ui.client.post("/ui/policy/reload", headers=HX).status_code == 401


# ------------------------------------------------------------------ static


def test_static_assets_are_served_without_a_session(ui: Ui) -> None:
    script = ui.client.get("/ui/static/htmx.min.js")
    assert script.status_code == 200 and "javascript" in script.headers["content-type"]
    css = ui.client.get("/ui/static/app.css")
    assert css.status_code == 200 and css.headers["content-type"].startswith("text/css")
    assert ui.client.get("/ui/static/../auth.py").status_code in (303, 404)


def test_store_is_closed_on_shutdown(tmp_path: Path) -> None:
    store: FakeStore | None = None
    for ui in build(tmp_path):
        store = ui.store
    assert store is not None and store.closed


def test_sub_millisecond_overhead_is_not_shown_as_zero(signed_in: Ui) -> None:
    signed_in.store.overview_value = Overview(10, 1, 0.0, 0.4, [])
    html = signed_in.client.get("/ui").text
    assert html.count("under 1 ms") == 2 and "0 ms" not in html.replace("under 1 ms", "")


def test_policy_page_hides_credentials_in_upstream_urls(signed_in: Ui) -> None:
    signed_in.policy_path.write_text(
        POLICY.replace(
            "http://web.test/mcp", "https://svc-user:s3cretpw@web.test/mcp?token=abc123&x=1"
        ),
        encoding="utf-8",
    )
    assert signed_in.client.post("/ui/policy/reload", headers=HX).status_code == 200
    html = signed_in.client.get("/ui/policy").text
    assert "web.test/mcp" in html
    assert "s3cretpw" not in html and "abc123" not in html and "svc-user" not in html


def test_policy_page_does_not_claim_inspection_without_a_scoring_model(signed_in: Ui) -> None:
    html = signed_in.client.get("/ui/policy").text
    assert "no scoring model is loaded" in html
    assert "Response inspection is on" not in html


# ------------------------------------------------- review findings (TASK-202)


def test_oversize_login_body_is_refused_without_reading_it_all(ui: Ui) -> None:
    sent = 0

    def body() -> Iterator[bytes]:
        nonlocal sent
        for _ in range(64):
            sent += 1
            yield b"a" * 65536

    response = ui.client.post(
        "/ui/login", content=body(), headers={"content-type": "application/x-www-form-urlencoded"}
    )
    assert response.status_code == 413
    assert "set-cookie" not in response.headers


def test_login_with_a_large_declared_length_is_refused(ui: Ui) -> None:
    response = ui.client.post("/ui/login", content=b"api_key=" + b"a" * 10_000)
    assert response.status_code == 413


def test_reload_error_does_not_show_url_credentials(
    signed_in: Ui, caplog: pytest.LogCaptureFixture
) -> None:
    signed_in.policy_path.write_text(
        POLICY.replace("http://web.test/mcp", "htps://svc:s3cretpw@web.test/mcp?token=abc123"),
        encoding="utf-8",
    )
    with caplog.at_level("DEBUG"):
        response = signed_in.client.post("/ui/policy/reload", headers=HX)
    assert response.status_code == 422
    assert "s3cretpw" not in response.text and "abc123" not in response.text
    assert "s3cretpw" not in caplog.text and "abc123" not in caplog.text


def test_audit_page_still_lists_rows_when_the_server_list_fails(signed_in: Ui) -> None:
    async def broken() -> list[str]:
        raise StoreUnavailable("QueryCanceledError")

    signed_in.store.servers = broken  # type: ignore[method-assign]
    html = signed_in.client.get("/ui/audit").text
    assert "block-drop" in html and "not reachable" not in html
    assert '<option value="web"' in html  # servers named in the policy are still offered


def test_overview_is_cached_briefly_across_polls(signed_in: Ui) -> None:
    calls = 0
    original = signed_in.store.overview

    async def counting() -> Overview:
        nonlocal calls
        calls += 1
        return await original()

    signed_in.store.overview = counting  # type: ignore[method-assign]
    for _ in range(5):
        assert signed_in.client.get("/ui/partials/overview", headers=HX).status_code == 200
    assert calls == 1


def test_overview_failure_is_not_cached(signed_in: Ui) -> None:
    signed_in.store.fail = True
    assert "not reachable" in signed_in.client.get("/ui").text
    signed_in.store.fail = False
    assert "1,234" in signed_in.client.get("/ui").text


def test_missing_row_detail_is_swappable_by_htmx(signed_in: Ui) -> None:
    response = signed_in.client.get("/ui/audit/999", headers=HX)
    assert response.status_code == 404 and "not in the audit log" in response.text
    config = signed_in.client.get("/ui/audit").text
    assert '{"code":"404","swap":true}' in config.replace("&#34;", '"').replace("&quot;", '"')


def test_wrong_keys_never_lock_out_the_right_key(ui: Ui, caplog: pytest.LogCaptureFixture) -> None:
    # Everyone behind one load balancer shares an address, so a lockout would let anyone who
    # can reach the port keep the operator out. Failures are logged instead.
    with caplog.at_level("WARNING"):
        for _ in range(30):
            assert ui.client.post("/ui/login", data={"api_key": "nope"}).status_code == 401
    assert caplog.text.count("sign-in failed") == 30
    assert ui.client.post("/ui/login", data={"api_key": ADMIN_KEY}).status_code == 303


async def test_capped_read_stops_at_the_limit() -> None:
    from toolwarden.ui.routes import _read_capped

    class Body:
        def __init__(self) -> None:
            self.headers: dict[str, str] = {}
            self.chunks_read = 0

        async def stream(self):  # type: ignore[no-untyped-def]
            for _ in range(1000):
                self.chunks_read += 1
                yield b"a" * 1024

    body = Body()
    assert await _read_capped(body, 4096) is None  # type: ignore[arg-type]
    assert body.chunks_read == 5  # stopped as soon as the limit was passed


def test_wrong_header_key_is_logged(ui: Ui, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level("WARNING"):
        ui.client.get("/ui", headers={"X-Admin-Api-Key": "guess-123"})
    assert "wrong admin key" in caplog.text and "guess-123" not in caplog.text
