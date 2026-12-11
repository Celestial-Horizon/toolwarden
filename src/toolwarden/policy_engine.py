"""L1 deterministic YAML policy engine.

Parses ``policies.yaml`` (upstream server registry, ML guardrail settings, ordered rules) and
evaluates each incoming ``tools/call`` / ``resources/read`` request against the rules. The
result names the *action* to apply, which the proxy resolves through
:class:`toolwarden.plugins.ActionHandlerRegistry`.

Matching semantics:

* Rules are evaluated in file order; the first rule that matches wins.
* A rule matches when its ``server`` and ``tool`` (if given) equal the request's, and every
  argument predicate holds. If no rule matches, ``default_action`` applies.
* A predicate on an argument that is absent or ``null`` does not match.
* When the argument value is a list, a predicate holds if it holds for *any* element.
* Several operators in one predicate must all hold for the same value.
* ``regex`` / ``not_regex`` use :func:`re.search`. Non-string values are matched against their
  JSON text.
* ``gt`` / ``lt`` accept numbers and numeric strings (``"6000"`` is compared as ``6000``).

Everything is pre-compiled at load time; evaluation is pure, in-memory and allocation-light.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

DEFAULT_ALLOW_RULE_ID = "default-allow"
DEFAULT_DENY_RULE_ID = "default-deny"

Severity = Literal["info", "low", "medium", "high", "critical"]
TrustLevel = Literal["trusted", "semi-trusted", "untrusted"]

Scalar = str | int | float | bool


class PolicyError(ValueError):
    """The policy file is missing, unreadable or invalid."""


class _StrictModel(BaseModel):
    # Unknown keys are rejected: a typo in a security policy must not silently disable a rule.
    model_config = ConfigDict(extra="forbid", frozen=True)


class MLGuardrailConfig(_StrictModel):
    """Settings for the L3 ML inspection of upstream responses."""

    enabled: bool = True
    default_threshold: float = Field(default=0.85, ge=0.0, le=1.0)
    scan_untrusted_responses: bool = True
    max_chunks_per_request: int = Field(default=3, ge=1)
    chunk_size_chars: int = Field(default=1800, ge=1)


class ServerConfig(_StrictModel):
    """An upstream MCP server reachable through ``/mcp/{name}``."""

    name: str = Field(min_length=1)
    upstream_url: str
    trust_level: TrustLevel = "untrusted"

    @field_validator("upstream_url")
    @classmethod
    def _http_url(cls, value: str) -> str:
        if not value.startswith(("http://", "https://")):
            raise ValueError("upstream_url must start with http:// or https://")
        return value


class ArgumentPredicate(_StrictModel):
    """Operators applied to one tool argument. All given operators must hold."""

    regex: str | None = None
    not_regex: str | None = None
    gt: float | None = None
    lt: float | None = None
    eq: Scalar | None = None
    in_: list[Scalar] | None = Field(default=None, alias="in")

    @field_validator("regex", "not_regex")
    @classmethod
    def _valid_regex(cls, value: str | None) -> str | None:
        if value is not None:
            try:
                re.compile(value)
            except re.error as exc:
                raise ValueError(f"invalid regular expression {value!r}: {exc}") from exc
        return value

    @model_validator(mode="after")
    def _has_operator(self) -> ArgumentPredicate:
        operators = (self.regex, self.not_regex, self.gt, self.lt, self.eq, self.in_)
        if all(operator is None for operator in operators):
            raise ValueError(
                "argument predicate needs at least one of: regex, not_regex, gt, lt, eq, in"
            )
        return self


class RuleMatch(_StrictModel):
    """Match criteria of a rule. Omitted criteria match anything."""

    server: str | None = None
    tool: str | None = None
    arguments: dict[str, ArgumentPredicate] = Field(default_factory=dict)


class PolicyRule(_StrictModel):
    """One rule: match criteria plus the action to apply on match."""

    id: str = Field(min_length=1)
    description: str = ""
    match: RuleMatch = Field(default_factory=RuleMatch)
    action: str = Field(min_length=1)
    severity: Severity = "medium"
    notify_slack: bool = False
    timeout_sec: int | None = Field(default=None, gt=0)

    @field_validator("action")
    @classmethod
    def _normalize_action(cls, value: str) -> str:
        return value.strip().lower()


class PolicyDocument(_StrictModel):
    """The whole ``policies.yaml`` file."""

    version: str = "1.0"
    default_action: Literal["allow", "deny"] = "allow"
    ml_guardrail: MLGuardrailConfig = Field(default_factory=MLGuardrailConfig)
    servers: list[ServerConfig] = Field(default_factory=list)
    rules: list[PolicyRule] = Field(default_factory=list)

    @model_validator(mode="after")
    def _unique_names(self) -> PolicyDocument:
        for kind, names in (
            ("server name", [s.name for s in self.servers]),
            ("rule id", [r.id for r in self.rules]),
        ):
            duplicates = sorted({n for n in names if names.count(n) > 1})
            if duplicates:
                raise ValueError(f"duplicate {kind}: {', '.join(duplicates)}")
        reserved = {DEFAULT_ALLOW_RULE_ID, DEFAULT_DENY_RULE_ID} & {r.id for r in self.rules}
        if reserved:
            raise ValueError(f"reserved rule id: {', '.join(sorted(reserved))}")
        return self


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    """Result of evaluating one request."""

    action: str
    rule_id: str
    reason: str
    severity: Severity = "info"
    notify_slack: bool = False
    timeout_sec: int | None = None
    matched: bool = False
    """True when an explicit rule matched, False when ``default_action`` was applied."""


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _as_number(value: Any) -> float | None:
    """Coerce a JSON number or numeric string to float; anything else is not comparable."""
    if _is_number(value):
        number = float(value)
    elif isinstance(value, str):
        try:
            number = float(value.strip())
        except ValueError:
            return None
    else:
        return None
    return None if math.isnan(number) else number


def _as_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)


def _equal(value: Any, expected: Scalar) -> bool:
    """JSON equality: booleans only equal booleans, numbers compare numerically."""
    if isinstance(expected, bool) or isinstance(value, bool):
        return isinstance(expected, bool) and isinstance(value, bool) and value == expected
    if _is_number(expected):
        return _is_number(value) and value == expected
    return isinstance(value, str) and value == expected


@dataclass(frozen=True, slots=True)
class _CompiledPredicate:
    argument: str
    regex: re.Pattern[str] | None
    not_regex: re.Pattern[str] | None
    gt: float | None
    lt: float | None
    has_eq: bool
    eq: Scalar | None
    in_: tuple[Scalar, ...] | None

    def _holds(self, value: Any) -> bool:
        if self.regex is not None or self.not_regex is not None:
            text = _as_text(value)
            if self.regex is not None and self.regex.search(text) is None:
                return False
            if self.not_regex is not None and self.not_regex.search(text) is not None:
                return False
        if self.gt is not None or self.lt is not None:
            number = _as_number(value)
            if number is None:
                return False
            if self.gt is not None and not number > self.gt:
                return False
            if self.lt is not None and not number < self.lt:
                return False
        if self.has_eq and (self.eq is None or not _equal(value, self.eq)):
            return False
        return self.in_ is None or any(_equal(value, option) for option in self.in_)

    def matches(self, arguments: dict[str, Any]) -> bool:
        value = arguments.get(self.argument)
        if value is None:
            return False
        if isinstance(value, list):
            return any(item is not None and self._holds(item) for item in value)
        return self._holds(value)


@dataclass(frozen=True, slots=True)
class _CompiledRule:
    rule: PolicyRule
    server: str | None
    tool: str | None
    predicates: tuple[_CompiledPredicate, ...]

    def matches(self, server: str, tool: str | None, arguments: dict[str, Any]) -> bool:
        if self.server is not None and self.server != server:
            return False
        if self.tool is not None and self.tool != tool:
            return False
        return all(predicate.matches(arguments) for predicate in self.predicates)


def _compile_rule(rule: PolicyRule) -> _CompiledRule:
    predicates = tuple(
        _CompiledPredicate(
            argument=name,
            regex=re.compile(p.regex) if p.regex is not None else None,
            not_regex=re.compile(p.not_regex) if p.not_regex is not None else None,
            gt=p.gt,
            lt=p.lt,
            has_eq=p.eq is not None,
            eq=p.eq,
            in_=tuple(p.in_) if p.in_ is not None else None,
        )
        for name, p in rule.match.arguments.items()
    )
    return _CompiledRule(
        rule=rule, server=rule.match.server, tool=rule.match.tool, predicates=predicates
    )


class PolicyEngine:
    """Immutable, pre-compiled policy. Reloading builds a new engine and swaps it in."""

    def __init__(self, document: PolicyDocument) -> None:
        self.document = document
        self.servers: dict[str, ServerConfig] = {s.name: s for s in document.servers}
        self._rules: tuple[_CompiledRule, ...] = tuple(_compile_rule(r) for r in document.rules)
        if document.default_action == "allow":
            self._default = PolicyDecision(
                action="allow",
                rule_id=DEFAULT_ALLOW_RULE_ID,
                reason="No policy rule matched (default_action: allow)",
            )
        else:
            self._default = PolicyDecision(
                action="block",
                rule_id=DEFAULT_DENY_RULE_ID,
                reason="No policy rule allows this call (default_action: deny)",
                severity="medium",
            )

    @classmethod
    def from_dict(cls, data: Any) -> PolicyEngine:
        """Validate a parsed policy document."""
        if not isinstance(data, dict):
            raise PolicyError("policy file must contain a YAML mapping at the top level")
        try:
            return cls(PolicyDocument.model_validate(data))
        except ValidationError as exc:
            raise PolicyError(f"invalid policy: {exc}") from exc

    @classmethod
    def from_yaml(cls, path: Path) -> PolicyEngine:
        """Load and validate a policy file."""
        try:
            text = Path(path).read_text(encoding="utf-8")
        except OSError as exc:
            raise PolicyError(f"cannot read policy file {path}: {exc}") from exc
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise PolicyError(f"policy file {path} is not valid YAML: {exc}") from exc
        return cls.from_dict(data)

    @property
    def rule_ids(self) -> list[str]:
        return [compiled.rule.id for compiled in self._rules]

    def unknown_rule_servers(self) -> list[str]:
        """Servers named by rules but missing from ``servers`` (such rules can never match)."""
        return sorted(
            {c.server for c in self._rules if c.server is not None and c.server not in self.servers}
        )

    def evaluate(
        self, server: str, tool: str | None, arguments: dict[str, Any] | None = None
    ) -> PolicyDecision:
        """Return the decision for a call to ``tool`` on ``server`` with ``arguments``.

        For ``resources/read`` pass ``tool=None`` and the request params (``{"uri": ...}``) as
        ``arguments``; rules that name a ``tool`` then do not apply.
        """
        args = arguments if arguments is not None else {}
        for compiled in self._rules:
            if compiled.matches(server, tool, args):
                rule = compiled.rule
                return PolicyDecision(
                    action=rule.action,
                    rule_id=rule.id,
                    reason=rule.description or f"Matched policy rule '{rule.id}'",
                    severity=rule.severity,
                    notify_slack=rule.notify_slack,
                    timeout_sec=rule.timeout_sec,
                    matched=True,
                )
        return self._default
