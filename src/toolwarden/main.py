"""FastAPI entry point and lifespan.

Wires together settings, the policy engine, the action handler registry, the upstream HTTP
client, the audit logger and the MCP proxy routes. Run with::

    uvicorn toolwarden.main:app --host 0.0.0.0 --port 8080
"""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import logging
import signal
from collections.abc import AsyncIterator
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from toolwarden import __version__
from toolwarden.alerts import AlertSink, NullAlerter, SlackAlerter
from toolwarden.audit import AuditLogger, NullAuditLogger
from toolwarden.config import FailureMode, Settings, load_settings
from toolwarden.plugins import ActionHandlerRegistry
from toolwarden.policy_engine import PolicyEngine, PolicyError
from toolwarden.proxy import McpProxy
from toolwarden.proxy import router as mcp_router
from toolwarden.stream_guard import ResponseScorer
from toolwarden.ui.routes import STATIC_DIR
from toolwarden.ui.routes import router as ui_router
from toolwarden.ui.store import AuditStore, PostgresAuditStore

logger = logging.getLogger(__name__)

DEFAULT_ADMIN_KEY = "change_me_in_production"

AuditBackend = AuditLogger | NullAuditLogger


def _build_audit(settings: Settings) -> AuditBackend:
    if settings.database_url is None:
        logger.warning("DATABASE_URL is not set: audit logging is DISABLED")
        return NullAuditLogger()
    return AuditLogger(
        settings.database_url.get_secret_value(),
        queue_size=settings.audit_queue_size,
        batch_size=settings.audit_batch_size,
    )


def _build_client(
    settings: Settings, transport: httpx.AsyncBaseTransport | None
) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=transport,
        timeout=httpx.Timeout(
            settings.upstream_timeout_sec, connect=settings.upstream_connect_timeout_sec
        ),
        limits=httpx.Limits(
            max_connections=settings.upstream_max_connections,
            max_keepalive_connections=settings.upstream_max_connections // 2,
        ),
        follow_redirects=False,
    )


def _require_admin(request: Request) -> None:
    """Authorize an admin request with ``X-Admin-Api-Key`` or ``Authorization: Bearer``."""
    settings: Settings = request.app.state.settings
    if settings.admin_api_key is None:
        raise HTTPException(status_code=503, detail="Admin API is disabled (ADMIN_API_KEY unset)")
    provided = request.headers.get("x-admin-api-key")
    if provided is None:
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        provided = token if scheme.lower() == "bearer" else ""
    expected = settings.admin_api_key.get_secret_value()
    if not hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8")):
        raise HTTPException(status_code=401, detail="Invalid admin API key")


def create_app(
    settings: Settings | None = None,
    *,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
    audit: AuditBackend | None = None,
    alerts: AlertSink | None = None,
    scorer: ResponseScorer | None = None,
    ui_store: AuditStore | None = None,
) -> FastAPI:
    """Create the ToolWarden application.

    ``settings`` defaults to the environment. ``upstream_transport``, ``audit`` and
    ``ui_store`` exist so tests can substitute the upstream network and the database.
    """

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        cfg = settings or load_settings()
        # No-op when the host (uvicorn --log-config, tests) already configured logging.
        logging.getLogger("httpx").setLevel(logging.WARNING)  # one INFO line per upstream call
        logging.basicConfig(
            level=cfg.log_level.upper(), format="%(asctime)s %(levelname)s %(name)s: %(message)s"
        )
        # An invalid policy at startup is fatal: never run a firewall without its rules.
        policy = PolicyEngine.from_yaml(cfg.policies_path)
        for name in policy.unknown_rule_servers():
            logger.warning("A policy rule names server %r, which is not in 'servers'", name)
        if cfg.admin_api_key is not None and (
            cfg.admin_api_key.get_secret_value() == DEFAULT_ADMIN_KEY
        ):
            logger.warning("ADMIN_API_KEY is the default placeholder; change it")

        audit_backend = audit if audit is not None else _build_audit(cfg)
        try:
            await audit_backend.start()
        except Exception as exc:
            if cfg.failure_mode is FailureMode.FAIL_CLOSED:
                await audit_backend.stop()
                raise RuntimeError(
                    f"Audit database is unreachable and FAILURE_MODE is fail_closed: {exc}"
                ) from exc
            logger.error("Audit database is unreachable; continuing (fail_open): %s", exc)

        client = _build_client(cfg, upstream_transport)
        alert_sink: AlertSink
        if alerts is not None:
            alert_sink = alerts
        elif cfg.slack_webhook_url is not None:
            alert_sink = SlackAlerter(cfg.slack_webhook_url.get_secret_value())
            logger.info("Slack alerts are enabled")
        else:
            alert_sink = NullAlerter()
        proxy = McpProxy(
            settings=cfg,
            policy=policy,
            registry=ActionHandlerRegistry(),
            client=client,
            audit=audit_backend,
            alerts=alert_sink,
            scorer=scorer,
        )
        app.state.settings = cfg
        app.state.alerts = alert_sink
        app.state.scorer = scorer
        app.state.proxy = proxy
        app.state.audit = audit_backend
        # The admin UI reads the audit log through its own small pool (created on first use),
        # so a dashboard query never competes with audit writes or the proxy path.
        store: AuditStore | None = ui_store
        if store is None and cfg.database_url is not None:
            store = PostgresAuditStore(cfg.database_url.get_secret_value())
        app.state.ui_store = store

        def on_sighup() -> None:
            try:
                proxy.reload_policy()
            except PolicyError as exc:
                logger.error("SIGHUP policy reload failed; keeping the current policy: %s", exc)

        loop = asyncio.get_running_loop()
        sighup_installed = False
        with contextlib.suppress(NotImplementedError, ValueError, RuntimeError, AttributeError):
            loop.add_signal_handler(signal.SIGHUP, on_sighup)
            sighup_installed = True

        logger.info(
            "ToolWarden %s started: %d rule(s), %d server(s), failure_mode=%s",
            __version__,
            len(policy.rule_ids),
            len(policy.servers),
            cfg.failure_mode.value,
        )
        try:
            yield
        finally:
            if sighup_installed:
                loop.remove_signal_handler(signal.SIGHUP)
            await alert_sink.aclose()
            if store is not None:
                with contextlib.suppress(Exception):
                    await store.close()
            await audit_backend.stop()
            await client.aclose()

    app = FastAPI(
        title="ToolWarden",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.include_router(mcp_router)
    app.include_router(ui_router)
    app.mount("/ui/static", StaticFiles(directory=STATIC_DIR), name="ui-static")

    @app.get("/healthz")
    async def healthz(request: Request) -> dict[str, Any]:
        backend: AuditBackend = request.app.state.audit
        if isinstance(backend, NullAuditLogger):
            audit_state = "disabled"
        else:
            audit_state = "ok" if backend.healthy else "degraded"
        return {"status": "ok", "version": __version__, "audit": audit_state}

    @app.post("/admin/reload-policies")
    async def reload_policies(request: Request) -> JSONResponse:
        _require_admin(request)
        proxy: McpProxy = request.app.state.proxy
        try:
            policy = proxy.reload_policy()
        except PolicyError as exc:
            logger.error("Policy reload failed; keeping the current policy: %s", exc)
            return JSONResponse({"status": "error", "detail": str(exc)}, status_code=422)
        return JSONResponse(
            {"status": "reloaded", "rules": len(policy.rule_ids), "servers": len(policy.servers)}
        )

    return app


app = create_app()


def run() -> None:
    """Run the proxy with uvicorn using the configured host and port."""
    import uvicorn

    cfg = load_settings()
    uvicorn.run("toolwarden.main:app", host=cfg.host, port=cfg.port)
