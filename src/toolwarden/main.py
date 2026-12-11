"""Application entry point.

Builds the FastAPI application and wires together configuration, the policy engine, the
injection detector, the audit logger, the action handler registry and the MCP proxy routes.
"""

from __future__ import annotations

from fastapi import FastAPI

from toolwarden import __version__


def create_app() -> FastAPI:
    """Create the ToolWarden FastAPI application."""
    return FastAPI(title="ToolWarden", version=__version__)


def run() -> None:
    """Run the proxy with uvicorn using the configured host and port."""
    raise NotImplementedError
