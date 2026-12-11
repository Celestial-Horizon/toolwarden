"""Runtime configuration (Pydantic Settings).

Settings are read from environment variables (no prefix, matching ``docker-compose.yml``) and
an optional ``.env`` file. Upstream MCP servers and policy rules are not configured here: they
live in the YAML file at ``POLICIES_PATH`` and are parsed by :mod:`toolwarden.policy_engine`.
"""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Any

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class FailureMode(StrEnum):
    """What the proxy does when a security dependency (ML engine, audit database) fails."""

    FAIL_CLOSED = "fail_closed"
    FAIL_OPEN = "fail_open"


class Settings(BaseSettings):
    """Process-wide ToolWarden settings."""

    model_config = SettingsConfigDict(
        env_file=".env",
        extra="ignore",
        # ``model_dir`` is a legitimate field name here, not a pydantic ``model_`` API.
        protected_namespaces=("settings_",),
    )

    # HTTP listener
    host: str = "0.0.0.0"
    port: int = Field(default=8080, ge=1, le=65535)
    log_level: str = "INFO"

    # Database (audit log). Unset disables audit logging.
    database_url: SecretStr | None = None

    # Policy and model paths
    policies_path: Path = Path("policies.yaml")
    model_dir: Path = Path("models/modernbert_guard_int8")

    # ONNX inference tuning
    onnx_intra_threads: int = Field(default=4, ge=1)
    onnx_max_workers: int = Field(default=2, ge=1)
    injection_threshold: float = Field(default=0.85, ge=0.0, le=1.0)

    # Failure policy on ML/DB error: fail_closed (prod) | fail_open (dev)
    failure_mode: FailureMode = FailureMode.FAIL_CLOSED

    # Optional Slack webhook for security alerts
    slack_webhook_url: SecretStr | None = None

    # Admin API key for /ui and /admin/*. Unset disables the admin API.
    admin_api_key: SecretStr | None = None

    # Upstream HTTP client
    upstream_connect_timeout_sec: float = Field(default=5.0, gt=0)
    upstream_timeout_sec: float = Field(default=60.0, gt=0)
    upstream_max_connections: int = Field(default=100, ge=1)

    # Largest JSON-RPC request body the proxy will parse.
    max_request_bytes: int = Field(default=4 * 1024 * 1024, ge=1024)

    # Audit writer
    audit_queue_size: int = Field(default=10_000, ge=1)
    audit_batch_size: int = Field(default=100, ge=1)

    @field_validator("database_url", "slack_webhook_url", "admin_api_key", mode="before")
    @classmethod
    def _blank_is_unset(cls, value: Any) -> Any:
        """docker-compose passes unset optional variables as empty strings."""
        if isinstance(value, str) and not value.strip():
            return None
        return value


def load_settings() -> Settings:
    """Build :class:`Settings` from the environment."""
    return Settings()
