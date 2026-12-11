"""Runtime configuration.

Settings are read from environment variables (prefix ``TOOLWARDEN_``) and an optional ``.env``
file. Upstream MCP server definitions and policy rules live in YAML files referenced from here.
"""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel
from pydantic_settings import BaseSettings, SettingsConfigDict


class UpstreamServer(BaseModel):
    """An upstream MCP server that the proxy forwards to."""

    name: str
    url: str


class Settings(BaseSettings):
    """Process-wide ToolWarden settings."""

    model_config = SettingsConfigDict(env_prefix="TOOLWARDEN_", env_file=".env", extra="ignore")

    host: str = "0.0.0.0"
    port: int = 8080
    policy_path: Path = Path("config/policy.yaml")
    servers_path: Path = Path("config/servers.yaml")
    model_path: Path = Path("models/modernbert-ipi.onnx")
    tokenizer_path: Path = Path("models/tokenizer.json")
    database_url: str | None = None


def load_settings() -> Settings:
    """Build :class:`Settings` from the environment."""
    return Settings()


def load_upstream_servers(path: Path) -> dict[str, UpstreamServer]:
    """Parse the upstream server definitions in ``path``, keyed by server name."""
    raise NotImplementedError
