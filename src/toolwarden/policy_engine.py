"""Deterministic YAML policy engine.

Evaluates each intercepted MCP request against an ordered list of rules and returns the name of
the action to apply (resolved through :class:`toolwarden.plugins.ActionHandlerRegistry`).
Evaluation is pure, in-memory and targets <1 ms per request.
"""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel


class PolicyRule(BaseModel):
    """A single rule: match criteria plus the action to apply on match."""

    name: str
    action: str
    server: str | None = None
    tool: str | None = None
    reason: str | None = None


class PolicyDecision(BaseModel):
    """Result of evaluating a request against the policy."""

    action: str
    rule: str | None = None
    reason: str | None = None


class PolicyEngine:
    """Evaluates requests against an ordered rule list; first match wins."""

    def __init__(self, rules: list[PolicyRule], default_action: str = "block") -> None:
        self.rules = rules
        self.default_action = default_action

    @classmethod
    def from_yaml(cls, path: Path) -> PolicyEngine:
        """Load and validate a policy file."""
        raise NotImplementedError

    def evaluate(self, server: str, method: str, params: dict | None = None) -> PolicyDecision:
        """Return the decision for a JSON-RPC ``method`` call addressed to ``server``."""
        raise NotImplementedError
