"""The admin UI: server-rendered pages under ``/ui``.

Pages are Jinja2 templates (autoescape on); HTMX swaps server-rendered partials for the live
parts. Nothing here touches the proxy path: reads go through the UI's own
:class:`toolwarden.ui.store.AuditStore`.
"""

from __future__ import annotations

import json
import logging
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from toolwarden import __version__
from toolwarden.config import Settings
from toolwarden.policy_engine import PolicyEngine, PolicyError, PolicyRule
from toolwarden.stream_guard import NullScorer
from toolwarden.ui.auth import (
    SESSION_COOKIE,
    SESSION_TTL_SEC,
    issue_session,
    key_matches,
    verify_session,
)
from toolwarden.ui.store import DECISIONS, AuditRow, AuditStore, Overview, StoreUnavailable

logger = logging.getLogger(__name__)

UI_DIR = Path(__file__).parent
STATIC_DIR = UI_DIR / "static"
PAGE_SIZE = 100
_MAX_LOGIN_BODY = 4096
_OVERVIEW_TTL_SEC = 5.0
_LOGIN_MAX_FAILURES = 10
_LOGIN_WINDOW_SEC = 60.0
_LOGIN_TRACKED_CLIENTS = 2048
_MAX_POLICY_TEXT = 256 * 1024

SECURITY_HEADERS = {
    "content-security-policy": (
        "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    ),
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
}

DECISION_LABELS = {
    "ALLOW": "Allowed",
    "BLOCK": "Blocked",
    "REQUIRE_APPROVAL": "Needs approval",
    "ALERT": "Alert",
}

templates = Jinja2Templates(directory=str(UI_DIR / "templates"))
router = APIRouter(prefix="/ui", include_in_schema=False)


# ---------------------------------------------------------------- formatting


def _milliseconds(value: float | None) -> str:
    if value is None:
        return "n/a"
    # Latency is recorded in whole milliseconds, so a typical policy decision is stored as 0.
    return "under 1 ms" if value < 1 else f"{round(value, 1):g} ms"


_URL_USERINFO = re.compile(r"(?<=://)[^/\s\"']*@")
_URL_QUERY = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]*://[^\s\"'?#]+)\?[^\s\"'#]*")


def redact_urls(text: str) -> str:
    """Hide what a URL may carry as a credential: the user-info part and the query string."""
    return _URL_QUERY.sub(r"\1?[hidden]", _URL_USERINFO.sub("", text))


def _plural(count: int, noun: str) -> str:
    return f"{count:,} {noun}" if count == 1 else f"{count:,} {noun}s"


def _pretty_json(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True, default=str)


templates.env.filters["ms"] = _milliseconds
templates.env.filters["pretty_json"] = _pretty_json
templates.env.filters["redact_urls"] = redact_urls
templates.env.globals["decision_labels"] = DECISION_LABELS
templates.env.globals["version"] = __version__


def timeline(overview: Overview) -> dict[str, Any]:
    """Geometry for the 24-hour chart: one stacked bar per hour, drawn as SVG rectangles."""
    width, height, bar, gap, base = 720, 150, 22, 8, 126
    peak = max((hour.allowed + hour.blocked for hour in overview.hours), default=0)
    bars: list[dict[str, Any]] = []
    for index, hour in enumerate(overview.hours):
        scale = (base - 6) / peak if peak else 0.0
        allowed_h = round(hour.allowed * scale, 1)
        blocked_h = round(hour.blocked * scale, 1)
        # A non-zero count is never drawn thinner than 2 units, so a single block stays visible.
        allowed_h = max(allowed_h, 2.0) if hour.allowed else 0.0
        blocked_h = max(blocked_h, 2.0) if hour.blocked else 0.0
        x = index * (bar + gap)
        bars.append(
            {
                "x": x,
                "width": bar,
                "allowed_h": allowed_h,
                "allowed_y": round(base - allowed_h, 1),
                "blocked_h": blocked_h,
                "blocked_y": round(base - allowed_h - blocked_h, 1),
                "label": hour.start.strftime("%H:%M"),
                "show_label": index % 6 == 0 or index == len(overview.hours) - 1,
                "label_x": x + bar / 2,
                "title": (
                    f"{hour.start.strftime('%H:%M')} UTC: "
                    f"{_plural(hour.allowed, 'allowed call')}, {hour.blocked:,} blocked"
                ),
            }
        )
    return {"width": width, "height": height, "base": base, "bars": bars, "peak": peak}


def _match_summary(rule: PolicyRule) -> str:
    parts = [
        f"server {rule.match.server}" if rule.match.server else "any server",
        f"tool {rule.match.tool}" if rule.match.tool else "any tool",
    ]
    if rule.match.arguments:
        parts.append("arguments: " + ", ".join(sorted(rule.match.arguments)))
    return "; ".join(parts)


# ---------------------------------------------------------------- access


def _settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def _store(request: Request) -> AuditStore | None:
    store: AuditStore | None = request.app.state.ui_store
    return store


def _is_htmx(request: Request) -> bool:
    return request.headers.get("hx-request") == "true"


def _render(
    request: Request, name: str, context: dict[str, Any] | None = None, *, status: int = 200
) -> HTMLResponse:
    response = templates.TemplateResponse(request, name, context or {}, status_code=status)
    response.headers.update(SECURITY_HEADERS)
    return response


def _guard(request: Request) -> Response | None:
    """``None`` when the request may proceed; otherwise the response to send instead."""
    admin_key = _settings(request).admin_api_key
    if admin_key is None:
        return _render(request, "disabled.html", status=503)
    key = admin_key.get_secret_value()
    if verify_session(request.cookies.get(SESSION_COOKIE), key):
        return None
    provided = request.headers.get("x-admin-api-key")
    if provided is None:
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        provided = token if scheme.lower() == "bearer" else None
    if provided is not None:
        if key_matches(provided, key):
            return None
        logger.warning("Admin UI: wrong admin key in a request header from %s", _client(request))
    if _is_htmx(request) or request.method != "GET":
        response = Response(status_code=401, headers={"hx-redirect": "/ui/login"})
        response.headers.update(SECURITY_HEADERS)
        return response
    return _redirect("/ui/login")


def _client(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _recent_failures(request: Request) -> list[float]:
    """Timestamps of this client's wrong sign-in keys inside the throttle window."""
    failures: dict[str, list[float]] | None = getattr(request.app.state, "ui_login_failures", None)
    if failures is None:
        failures = {}
        request.app.state.ui_login_failures = failures
    if len(failures) > _LOGIN_TRACKED_CLIENTS:
        failures.clear()
    cutoff = time.monotonic() - _LOGIN_WINDOW_SEC
    recent = [stamp for stamp in failures.get(_client(request), []) if stamp > cutoff]
    failures[_client(request)] = recent
    return recent


async def _read_capped(request: Request, limit: int) -> bytes | None:
    """The request body, or ``None`` when it is larger than ``limit`` (read is abandoned)."""
    declared = request.headers.get("content-length", "")
    if declared.isascii() and declared.isdigit() and int(declared[:12]) > limit:
        return None
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > limit:
            return None
    return bytes(body)


def _redirect(location: str) -> Response:
    response = RedirectResponse(location, status_code=303)
    response.headers.update(SECURITY_HEADERS)
    return response


def _same_origin(request: Request) -> bool:
    """Proof that a state-changing request was sent by this UI, not by another site.

    HTMX requests carry a custom header, which a cross-site form or a simple cross-origin
    request cannot set. A plain form post is accepted when its ``Origin`` is this host.
    """
    if _is_htmx(request):
        return True
    origin = request.headers.get("origin")
    host = request.headers.get("host")
    return bool(origin and host) and urlsplit(origin).netloc == host


def _forbidden() -> Response:
    response = Response("Cross-site request refused", status_code=403)
    response.headers.update(SECURITY_HEADERS)
    return response


# ---------------------------------------------------------------- sign in


@router.get("/login")
async def login_page(request: Request) -> Response:
    if _settings(request).admin_api_key is None:
        return _render(request, "disabled.html", status=503)
    return _render(request, "login.html", {"error": None})


@router.post("/login")
async def login(request: Request) -> Response:
    admin_key = _settings(request).admin_api_key
    if admin_key is None:
        return _render(request, "disabled.html", status=503)
    key = admin_key.get_secret_value()
    failures = _recent_failures(request)
    if len(failures) >= _LOGIN_MAX_FAILURES:
        return _render(
            request,
            "login.html",
            {"error": "Too many wrong keys. Wait a minute, then try again."},
            status=429,
        )
    body = await _read_capped(request, _MAX_LOGIN_BODY)
    if body is None:
        return _render(request, "login.html", {"error": "That request is too large."}, status=413)
    fields = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
    provided = fields.get("api_key", [""])[0]
    if not key_matches(provided, key):
        failures.append(time.monotonic())
        logger.warning("Admin UI sign-in failed from %s", _client(request))
        return _render(request, "login.html", {"error": "That key is not correct."}, status=401)
    response = _redirect("/ui")
    response.set_cookie(
        SESSION_COOKIE,
        issue_session(key),
        max_age=SESSION_TTL_SEC,
        path="/ui",
        httponly=True,
        samesite="strict",
        secure=request.url.scheme == "https",
    )
    return response


@router.post("/logout")
async def logout(request: Request) -> Response:
    if not _same_origin(request):
        return _forbidden()
    response: Response
    if _is_htmx(request):
        response = Response(status_code=200, headers={"hx-redirect": "/ui/login"})
        response.headers.update(SECURITY_HEADERS)
    else:
        response = _redirect("/ui/login")
    response.delete_cookie(SESSION_COOKIE, path="/ui", httponly=True, samesite="strict")
    return response


# ---------------------------------------------------------------- overview


async def _overview_context(request: Request) -> dict[str, Any]:
    store = _store(request)
    if store is None:
        return {"state": "off"}
    # Every open tab polls this. The figures cover 24 hours, so a few seconds of reuse costs
    # nothing and keeps the aggregate queries off the audit database most of the time.
    cached: tuple[float, dict[str, Any]] | None = getattr(request.app.state, "ui_overview", None)
    if cached is not None and time.monotonic() - cached[0] < _OVERVIEW_TTL_SEC:
        return cached[1]
    try:
        overview = await store.overview()
    except StoreUnavailable as exc:
        logger.warning("Admin UI: audit database unavailable (%s)", exc)
        return {"state": "down"}
    context = {"state": "ok", "overview": overview, "chart": timeline(overview)}
    request.app.state.ui_overview = (time.monotonic(), context)
    return context


@router.get("")
@router.get("/")
async def overview_page(request: Request) -> Response:
    if (denied := _guard(request)) is not None:
        return denied
    return _render(
        request, "overview.html", {"nav": "overview", **await _overview_context(request)}
    )


@router.get("/partials/overview")
async def overview_partial(request: Request) -> Response:
    if (denied := _guard(request)) is not None:
        return denied
    return _render(request, "_overview_body.html", await _overview_context(request))


# --------------------------------------------------------------- audit log


def _filters(request: Request) -> dict[str, Any]:
    query = request.query_params
    server = (query.get("server") or "").replace("\x00", "").strip()[:200] or None
    decision = query.get("decision")
    before: int | None = None
    raw_before = query.get("before") or ""
    if raw_before.isascii() and raw_before.isdigit() and len(raw_before) <= 18:
        before = int(raw_before) or None
    return {
        "server": server,
        "decision": decision if decision in DECISIONS else None,
        "before_id": before,
    }


def _query_string(filters: dict[str, Any], **extra: Any) -> str:
    values = {
        "server": filters["server"],
        "decision": filters["decision"],
        "before": filters["before_id"],
        **extra,
    }
    return urlencode({name: value for name, value in values.items() if value})


async def _audit_context(request: Request, *, with_servers: bool) -> dict[str, Any]:
    filters = _filters(request)
    context: dict[str, Any] = {
        "filters": filters,
        "refresh_query": _query_string(filters),
        "decisions": DECISIONS,
        "servers": [],
        "rows": [],
        "older_query": None,
    }
    store = _store(request)
    if store is None:
        return {**context, "state": "off"}
    try:
        rows: list[AuditRow] = await store.list_events(**filters, limit=PAGE_SIZE)
    except StoreUnavailable as exc:
        logger.warning("Admin UI: audit database unavailable (%s)", exc)
        return {**context, "state": "down"}
    if with_servers:
        # The filter's choices are a convenience: if listing them fails or is slow on a large
        # table, offer the servers the policy names and still show the rows.
        known = set(request.app.state.proxy.policy.servers)
        try:
            known.update(await store.servers())
        except StoreUnavailable as exc:
            logger.warning("Admin UI: could not list servers seen in the audit log (%s)", exc)
        context["servers"] = sorted(known)
    context["rows"] = rows
    if len(rows) == PAGE_SIZE:
        context["older_query"] = _query_string(filters, before=rows[-1].id)
    return {**context, "state": "ok"}


@router.get("/audit")
async def audit_page(request: Request) -> Response:
    if (denied := _guard(request)) is not None:
        return denied
    context = await _audit_context(request, with_servers=True)
    return _render(request, "audit.html", {"nav": "audit", **context})


@router.get("/partials/audit-rows")
async def audit_rows(request: Request) -> Response:
    if (denied := _guard(request)) is not None:
        return denied
    return _render(request, "_audit_rows.html", await _audit_context(request, with_servers=False))


@router.get("/audit/{event_id}")
async def audit_detail(request: Request, event_id: str) -> Response:
    if (denied := _guard(request)) is not None:
        return denied
    template = "_audit_detail.html" if _is_htmx(request) else "audit_detail.html"
    context: dict[str, Any] = {"nav": "audit", "row": None, "state": "ok"}
    if not (event_id.isascii() and event_id.isdigit() and len(event_id) <= 18):
        return _render(request, template, context, status=404)
    store = _store(request)
    if store is None:
        return _render(request, template, {**context, "state": "off"})
    try:
        row = await store.get_event(int(event_id))
    except StoreUnavailable as exc:
        logger.warning("Admin UI: audit database unavailable (%s)", exc)
        return _render(request, template, {**context, "state": "down"})
    return _render(request, template, {**context, "row": row}, status=200 if row else 404)


# ------------------------------------------------------------------ policy


def _policy_context(request: Request, result: dict[str, Any] | None = None) -> dict[str, Any]:
    policy: PolicyEngine = request.app.state.proxy.policy
    path = _settings(request).policies_path
    try:
        text = redact_urls(path.read_text(encoding="utf-8", errors="replace")[:_MAX_POLICY_TEXT])
    except OSError as exc:
        text = f"(could not read {path}: {type(exc).__name__})"
    document = policy.document
    return {
        "nav": "policy",
        "document": document,
        "rules": [(rule, _match_summary(rule)) for rule in document.rules],
        "policy_path": str(path),
        "policy_text": text,
        "inspecting": not isinstance(getattr(request.app.state, "scorer", None), NullScorer | None),
        "result": result,
    }


@router.get("/policy")
async def policy_page(request: Request) -> Response:
    if (denied := _guard(request)) is not None:
        return denied
    return _render(request, "policy.html", _policy_context(request))


@router.post("/policy/reload")
async def policy_reload(request: Request) -> Response:
    if (denied := _guard(request)) is not None:
        return denied
    if not _same_origin(request):
        return _forbidden()
    try:
        policy: PolicyEngine = request.app.state.proxy.reload_policy()
    except PolicyError as exc:
        detail = redact_urls(str(exc))
        logger.error(
            "Policy reload from the admin UI failed; keeping the current policy: %s", detail
        )
        result = {"ok": False, "detail": detail}
        return _render(request, "_policy_body.html", _policy_context(request, result), status=422)
    result = {
        "ok": True,
        "detail": (
            f"Policy reloaded: {_plural(len(policy.rule_ids), 'rule')}, "
            f"{_plural(len(policy.servers), 'server')}"
        ),
    }
    return _render(request, "_policy_body.html", _policy_context(request, result))
