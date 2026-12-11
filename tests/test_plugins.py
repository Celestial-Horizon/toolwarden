"""Tests for built-in action handler resolution."""

import asyncio

import pytest

from toolwarden.plugins import (
    ActionHandler,
    ActionHandlerRegistry,
    ActionResult,
    AllowActionHandler,
    BlockActionHandler,
)


def test_builtin_handlers_are_registered() -> None:
    registry = ActionHandlerRegistry()

    assert "allow" in registry
    assert "block" in registry
    assert {"allow", "block"} <= set(registry.names())


def test_builtin_handlers_resolve_to_expected_classes() -> None:
    registry = ActionHandlerRegistry()

    assert type(registry.get("allow")) is AllowActionHandler
    assert type(registry.get("block")) is BlockActionHandler


def test_registry_without_external_plugins_has_only_builtins() -> None:
    registry = ActionHandlerRegistry(load_external=False)

    assert registry.names() == ["allow", "block"]


def test_allow_handler_does_not_block() -> None:
    result = asyncio.run(ActionHandlerRegistry().get("allow").handle({}))

    assert result == ActionResult(decision="allow", blocked=False)


def test_block_handler_blocks_with_default_reason() -> None:
    result = asyncio.run(ActionHandlerRegistry().get("block").handle({}))

    assert result.decision == "block"
    assert result.blocked is True
    assert result.reason == "Blocked by policy"


def test_block_handler_uses_reason_from_context() -> None:
    result = asyncio.run(ActionHandlerRegistry().get("block").handle({"reason": "PII detected"}))

    assert result.reason == "PII detected"


def test_unknown_action_raises_key_error() -> None:
    with pytest.raises(KeyError, match="no_such_action"):
        ActionHandlerRegistry().get("no_such_action")


def test_register_custom_handler() -> None:
    class AuditOnlyHandler(ActionHandler):
        async def handle(self, context: dict) -> ActionResult:
            return ActionResult(decision="audit_only", blocked=False)

    registry = ActionHandlerRegistry(load_external=False)
    handler = AuditOnlyHandler()
    registry.register("audit_only", handler)

    assert registry.get("audit_only") is handler


def test_register_rejects_non_handler() -> None:
    registry = ActionHandlerRegistry(load_external=False)

    with pytest.raises(TypeError):
        registry.register("bogus", object())  # type: ignore[arg-type]
