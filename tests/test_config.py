"""Tests for runtime settings."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from toolwarden.config import FailureMode, Settings

COMPOSE_ENV = {
    "DATABASE_URL": "postgresql://toolwarden:pw@postgres:5432/toolwarden",
    "POLICIES_PATH": "/app/policies.yaml",
    "MODEL_DIR": "/app/models/modernbert_guard_int8",
    "ONNX_INTRA_THREADS": "4",
    "ONNX_MAX_WORKERS": "2",
    "INJECTION_THRESHOLD": "0.85",
    "FAILURE_MODE": "fail_closed",
    "SLACK_WEBHOOK_URL": "",
    "ADMIN_API_KEY": "change_me_in_production",
}


def _settings(**kwargs: object) -> Settings:
    return Settings(_env_file=None, **kwargs)  # type: ignore[arg-type]


def test_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in COMPOSE_ENV:
        monkeypatch.delenv(name, raising=False)

    settings = _settings()

    assert settings.port == 8080
    assert settings.database_url is None
    assert settings.failure_mode is FailureMode.FAIL_CLOSED
    assert settings.policies_path == Path("policies.yaml")
    assert settings.onnx_intra_threads == 4
    assert settings.admin_api_key is None


def test_reads_every_docker_compose_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in COMPOSE_ENV.items():
        monkeypatch.setenv(name, value)

    settings = _settings()

    assert settings.database_url is not None
    assert settings.database_url.get_secret_value() == COMPOSE_ENV["DATABASE_URL"]
    assert settings.policies_path == Path("/app/policies.yaml")
    assert settings.model_dir == Path("/app/models/modernbert_guard_int8")
    assert settings.onnx_intra_threads == 4
    assert settings.onnx_max_workers == 2
    assert settings.injection_threshold == 0.85
    assert settings.failure_mode is FailureMode.FAIL_CLOSED
    assert settings.admin_api_key is not None
    assert settings.admin_api_key.get_secret_value() == "change_me_in_production"


def test_empty_optional_variables_are_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "")
    monkeypatch.setenv("DATABASE_URL", "  ")
    monkeypatch.setenv("ADMIN_API_KEY", "")

    settings = _settings()

    assert settings.slack_webhook_url is None
    assert settings.database_url is None
    assert settings.admin_api_key is None


def test_fail_open(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAILURE_MODE", "fail_open")

    assert _settings().failure_mode is FailureMode.FAIL_OPEN


@pytest.mark.parametrize(
    ("name", "value"),
    [("FAILURE_MODE", "sometimes"), ("INJECTION_THRESHOLD", "1.5"), ("PORT", "0")],
)
def test_invalid_values_are_rejected(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    monkeypatch.setenv(name, value)

    with pytest.raises(ValidationError):
        _settings()


def test_secrets_are_not_in_repr() -> None:
    settings = _settings(database_url="postgresql://u:hunter2@db/x", admin_api_key="s3cret")

    assert "hunter2" not in repr(settings)
    assert "s3cret" not in repr(settings)
