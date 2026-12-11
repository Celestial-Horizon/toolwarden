"""Action handler plugin architecture.

A policy rule resolves to a named *action* (for example ``allow`` or ``block``). Each action is
implemented by an :class:`ActionHandler`. The open-source core ships the ``allow`` and ``block``
handlers; additional handlers are discovered at runtime from the ``toolwarden.handlers``
entry-point group, so external packages can add actions without modifying the core::

    [project.entry-points."toolwarden.handlers"]
    my_action = "my_package.my_module:MyActionHandler"
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from importlib.metadata import entry_points
from typing import Any

from pydantic import BaseModel

logger = logging.getLogger(__name__)

ENTRY_POINT_GROUP = "toolwarden.handlers"


class ActionResult(BaseModel):
    """Outcome of applying an action to an intercepted MCP request."""

    decision: str
    blocked: bool
    reason: str | None = None
    modified_arguments: dict[str, Any] | None = None


class ActionHandler(ABC):
    """Base class for all action handlers, built-in and external."""

    @abstractmethod
    async def handle(self, context: dict[str, Any]) -> ActionResult:
        """Apply this action to the request described by ``context``."""


class AllowActionHandler(ActionHandler):
    """Forwards the request to the upstream MCP server unchanged."""

    async def handle(self, context: dict[str, Any]) -> ActionResult:
        return ActionResult(decision="allow", blocked=False)


class BlockActionHandler(ActionHandler):
    """Rejects the request before it reaches the upstream MCP server."""

    async def handle(self, context: dict[str, Any]) -> ActionResult:
        return ActionResult(
            decision="block",
            blocked=True,
            reason=context.get("reason") or "Blocked by policy",
        )


class ActionHandlerRegistry:
    """Maps action names to handler instances.

    Built-in handlers are registered first. External handlers are then loaded from the
    ``toolwarden.handlers`` entry-point group. An external handler can never replace a built-in
    one, and a plugin that fails to load is logged and skipped rather than taking the proxy down.
    """

    def __init__(self, *, load_external: bool = True) -> None:
        self._handlers: dict[str, ActionHandler] = {}
        self.register("allow", AllowActionHandler())
        self.register("block", BlockActionHandler())
        self._builtin_names: frozenset[str] = frozenset(self._handlers)
        if load_external:
            self.load_external_handlers()

    def register(self, name: str, handler: ActionHandler) -> None:
        """Register ``handler`` under ``name``, replacing any existing handler of that name."""
        if not isinstance(handler, ActionHandler):
            raise TypeError(
                f"Handler for action {name!r} must be an ActionHandler instance, "
                f"got {type(handler).__name__}"
            )
        self._handlers[name] = handler

    def load_external_handlers(self) -> list[str]:
        """Load handlers from the entry-point group and return the names that were registered."""
        loaded: list[str] = []
        for entry_point in entry_points(group=ENTRY_POINT_GROUP):
            name = entry_point.name
            if name in self._builtin_names:
                logger.warning(
                    "Ignoring plugin %r (%s): built-in handlers cannot be overridden",
                    name,
                    entry_point.value,
                )
                continue
            try:
                handler_cls = entry_point.load()
                if not (isinstance(handler_cls, type) and issubclass(handler_cls, ActionHandler)):
                    raise TypeError(f"{entry_point.value} is not an ActionHandler subclass")
                self.register(name, handler_cls())
            except Exception:
                logger.exception(
                    "Failed to load action handler plugin %r (%s)", name, entry_point.value
                )
                continue
            loaded.append(name)
        return loaded

    def get(self, name: str) -> ActionHandler:
        """Return the handler registered under ``name``.

        Raises:
            KeyError: if no handler is registered for ``name``.
        """
        try:
            return self._handlers[name]
        except KeyError:
            raise KeyError(
                f"No action handler registered for {name!r} (available: {self.names()})"
            ) from None

    def names(self) -> list[str]:
        """Return the sorted names of all registered actions."""
        return sorted(self._handlers)

    def __contains__(self, name: object) -> bool:
        return name in self._handlers

    def __len__(self) -> int:
        return len(self._handlers)
