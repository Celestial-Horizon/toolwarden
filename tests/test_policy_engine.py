"""Tests for the L1 deterministic policy engine."""

import time
from pathlib import Path
from typing import Any

import pytest

from toolwarden.policy_engine import (
    DEFAULT_ALLOW_RULE_ID,
    DEFAULT_DENY_RULE_ID,
    PolicyEngine,
    PolicyError,
)

SHIPPED_POLICY = Path(__file__).resolve().parents[1] / "policies.yaml"


@pytest.fixture(scope="module")
def shipped() -> PolicyEngine:
    return PolicyEngine.from_yaml(SHIPPED_POLICY)


def engine(rules: list[dict[str, Any]], default_action: str = "allow") -> PolicyEngine:
    return PolicyEngine.from_dict({"default_action": default_action, "rules": rules})


def rule(arguments: dict[str, Any], **match: Any) -> dict[str, Any]:
    return {"id": "r1", "match": {**match, "arguments": arguments}, "action": "block"}


# ------------------------------------------------------------ shipped policy


def test_shipped_policy_loads(shipped: PolicyEngine) -> None:
    assert shipped.rule_ids == [
        "block-destructive-sql",
        "block-sensitive-file-reads",
        "block-path-traversal",
        "block-ssrf-internal-ips",
        "limit-stripe-refund-amount",
        "block-external-email-exfiltration",
    ]
    assert set(shipped.servers) == {"postgres-prod", "customer-api", "github-mcp", "gmail-mcp"}
    assert shipped.servers["postgres-prod"].upstream_url == "http://mcp-postgres:8000/mcp"
    assert shipped.servers["github-mcp"].trust_level == "untrusted"
    assert shipped.document.ml_guardrail.default_threshold == 0.85
    assert shipped.unknown_rule_servers() == ["stripe-mcp"]


@pytest.mark.parametrize(
    ("server", "tool", "arguments", "rule_id", "action"),
    [
        ("postgres-prod", "query", {"sql": "DROP TABLE users"}, "block-destructive-sql", "block"),
        ("postgres-prod", "query", {"sql": "delete from t"}, "block-destructive-sql", "block"),
        ("github-mcp", "read_file", {"path": "/app/.env"}, "block-sensitive-file-reads", "block"),
        (
            "github-mcp",
            "read_file",
            {"path": "~/.ssh/id_rsa"},
            "block-sensitive-file-reads",
            "block",
        ),
        ("github-mcp", "list_dir", {"path": "../../etc"}, "block-path-traversal", "block"),
        ("customer-api", "write", {"path": "..\\windows"}, "block-path-traversal", "block"),
        (
            "customer-api",
            "fetch_url",
            {"url": "http://169.254.169.254/latest/meta-data"},
            "block-ssrf-internal-ips",
            "block",
        ),
        (
            "customer-api",
            "fetch_url",
            {"url": "http://LOCALHOST:8080"},
            "block-ssrf-internal-ips",
            "block",
        ),
        (
            "stripe-mcp",
            "create_refund",
            {"amount": 5001},
            "limit-stripe-refund-amount",
            "require_approval",
        ),
        (
            "gmail-mcp",
            "send_email",
            {"to": "attacker@evil.example"},
            "block-external-email-exfiltration",
            "block",
        ),
    ],
)
def test_shipped_rules_match(
    shipped: PolicyEngine,
    server: str,
    tool: str,
    arguments: dict[str, Any],
    rule_id: str,
    action: str,
) -> None:
    decision = shipped.evaluate(server, tool, arguments)

    assert decision.rule_id == rule_id
    assert decision.action == action
    assert decision.matched is True


@pytest.mark.parametrize(
    ("server", "tool", "arguments"),
    [
        ("postgres-prod", "query", {"sql": "SELECT * FROM users WHERE id = 1"}),
        # "updated_at" contains UPDATE only as part of a longer word
        ("postgres-prod", "query", {"sql": "SELECT updated_at FROM orders"}),
        ("customer-api", "query", {"sql": "DROP TABLE users"}),  # rule is scoped to postgres-prod
        ("github-mcp", "read_file", {"path": "src/main.py"}),
        ("customer-api", "fetch_url", {"url": "https://example.com/docs"}),
        ("stripe-mcp", "create_refund", {"amount": 5000}),  # not strictly greater
        ("gmail-mcp", "send_email", {"to": "alice@yourcompany.com"}),
        ("gmail-mcp", "read_email", {"id": "42"}),
    ],
)
def test_shipped_rules_do_not_match_benign_calls(
    shipped: PolicyEngine, server: str, tool: str, arguments: dict[str, Any]
) -> None:
    decision = shipped.evaluate(server, tool, arguments)

    assert decision.action == "allow"
    assert decision.rule_id == DEFAULT_ALLOW_RULE_ID
    assert decision.matched is False


def test_shipped_rule_metadata(shipped: PolicyEngine) -> None:
    refund = shipped.evaluate("stripe-mcp", "create_refund", {"amount": 9999})
    assert (refund.severity, refund.timeout_sec, refund.notify_slack) == ("high", 300, True)

    sql = shipped.evaluate("postgres-prod", "query", {"sql": "TRUNCATE t"})
    assert sql.severity == "critical"
    assert "DDL/DML" in sql.reason


def test_first_matching_rule_wins(shipped: PolicyEngine) -> None:
    # Matches both the sensitive-file rule and the path-traversal rule; the earlier one wins.
    decision = shipped.evaluate("github-mcp", "read_file", {"path": "../../.env"})

    assert decision.rule_id == "block-sensitive-file-reads"


def test_external_recipient_in_a_list_is_blocked(shipped: PolicyEngine) -> None:
    decision = shipped.evaluate(
        "gmail-mcp", "send_email", {"to": ["alice@yourcompany.com", "x@evil.example"]}
    )

    assert decision.rule_id == "block-external-email-exfiltration"

    internal_only = shipped.evaluate(
        "gmail-mcp", "send_email", {"to": ["alice@yourcompany.com", "bob@yourcompany.com"]}
    )
    assert internal_only.action == "allow"


def test_resources_read_uses_params_as_arguments() -> None:
    policy = engine(
        [
            {
                "id": "no-secrets",
                "match": {"arguments": {"uri": {"regex": r"\.env$"}}},
                "action": "block",
            }
        ]
    )

    assert policy.evaluate("any", None, {"uri": "file:///app/.env"}).rule_id == "no-secrets"
    assert policy.evaluate("any", None, {"uri": "file:///app/readme.md"}).action == "allow"


def test_rule_with_tool_does_not_apply_to_resources_read(shipped: PolicyEngine) -> None:
    decision = shipped.evaluate("github-mcp", None, {"path": "/app/.env"})

    assert decision.rule_id != "block-sensitive-file-reads"


def test_evaluation_is_fast(shipped: PolicyEngine) -> None:
    arguments = {"sql": "SELECT * FROM orders WHERE customer_id = 42 " * 20}
    runs = 2000

    start = time.perf_counter()
    for _ in range(runs):
        shipped.evaluate("postgres-prod", "query", arguments)
    per_call_ms = (time.perf_counter() - start) * 1000 / runs

    assert per_call_ms < 1.0


# ---------------------------------------------------------------- predicates


def test_default_deny() -> None:
    policy = engine(
        [{"id": "allow-read", "match": {"tool": "read"}, "action": "allow"}], default_action="deny"
    )

    allowed = policy.evaluate("s", "read", {})
    denied = policy.evaluate("s", "write", {})

    assert (allowed.action, allowed.rule_id) == ("allow", "allow-read")
    assert (denied.action, denied.rule_id) == ("block", DEFAULT_DENY_RULE_ID)


def test_missing_or_null_argument_does_not_match() -> None:
    policy = engine([rule({"to": {"not_regex": "@corp\\.com$"}})])

    assert policy.evaluate("s", "t", {}).action == "allow"
    assert policy.evaluate("s", "t", {"to": None}).action == "allow"
    assert policy.evaluate("s", "t", {"to": []}).action == "allow"
    assert policy.evaluate("s", "t", None).action == "allow"


@pytest.mark.parametrize(
    ("value", "blocked"),
    [
        (5001, True),
        (5000.5, True),
        ("6000", True),
        (" 6000 ", True),
        (5000, False),
        ("abc", False),
        (True, False),
        ([1, 9000], True),
        ({"n": 9000}, False),
    ],
)
def test_gt(value: Any, blocked: bool) -> None:
    policy = engine([rule({"amount": {"gt": 5000}})])

    assert (policy.evaluate("s", "t", {"amount": value}).action == "block") is blocked


def test_lt_and_range() -> None:
    policy = engine([rule({"n": {"gt": 10, "lt": 20}})])

    assert policy.evaluate("s", "t", {"n": 15}).action == "block"
    assert policy.evaluate("s", "t", {"n": 5}).action == "allow"
    assert policy.evaluate("s", "t", {"n": 25}).action == "allow"
    # Both bounds must hold for the same element.
    assert policy.evaluate("s", "t", {"n": [5, 25]}).action == "allow"


@pytest.mark.parametrize(
    ("expected", "value", "blocked"),
    [
        ("admin", "admin", True),
        ("admin", "Admin", False),
        (1, 1, True),
        (1, 1.0, True),
        (1, True, False),
        (True, True, True),
        (True, 1, False),
        ("1", 1, False),
        ("admin", ["user", "admin"], True),
    ],
)
def test_eq(expected: Any, value: Any, blocked: bool) -> None:
    policy = engine([rule({"role": {"eq": expected}})])

    assert (policy.evaluate("s", "t", {"role": value}).action == "block") is blocked


def test_in() -> None:
    policy = engine([rule({"env": {"in": ["prod", "staging"]}})])

    assert policy.evaluate("s", "t", {"env": "prod"}).action == "block"
    assert policy.evaluate("s", "t", {"env": "dev"}).action == "allow"
    assert policy.evaluate("s", "t", {"env": ["dev", "staging"]}).action == "block"


def test_regex_on_non_string_values_uses_json_text() -> None:
    policy = engine([rule({"filter": {"regex": "DROP"}})])

    assert policy.evaluate("s", "t", {"filter": {"raw": "DROP TABLE x"}}).action == "block"
    assert policy.evaluate("s", "t", {"filter": 42}).action == "allow"


def test_all_argument_predicates_must_hold() -> None:
    policy = engine([rule({"a": {"eq": 1}, "b": {"eq": 2}})])

    assert policy.evaluate("s", "t", {"a": 1, "b": 2}).action == "block"
    assert policy.evaluate("s", "t", {"a": 1, "b": 3}).action == "allow"
    assert policy.evaluate("s", "t", {"a": 1}).action == "allow"


def test_action_is_normalized() -> None:
    policy = engine([{"id": "r", "match": {"tool": "t"}, "action": " Block "}])

    assert policy.evaluate("s", "t", {}).action == "block"


# ---------------------------------------------------------------- validation


@pytest.mark.parametrize(
    "document",
    [
        "just a string",
        {"default_action": "maybe"},
        {"rules": [{"id": "r", "action": "block", "match": {"arguments": {"a": {"regex": "("}}}}]},
        {"rules": [{"id": "r", "action": "block", "match": {"arguments": {"a": {"regx": "x"}}}}]},
        {"rules": [{"id": "r", "action": "block", "match": {"arguments": {"a": {}}}}]},
        {"rules": [{"id": "r", "action": "block", "match": {"sever": "x"}}]},
        {"rules": [{"id": "r", "match": {"tool": "x"}}]},
        {"rules": [{"id": "r", "action": "block"}, {"id": "r", "action": "allow"}]},
        {"rules": [{"id": "default-deny", "action": "block"}]},
        {"rules": [{"id": "r", "action": "block", "severity": "catastrophic"}]},
        {"servers": [{"name": "a", "upstream_url": "ftp://x"}]},
        {
            "servers": [
                {"name": "a", "upstream_url": "http://x"},
                {"name": "a", "upstream_url": "http://y"},
            ]
        },
        {"servers": [{"name": "a", "upstream_url": "http://x", "trust_level": "kinda"}]},
        {"unexpected_top_level_key": 1},
    ],
)
def test_invalid_policies_are_rejected(document: Any) -> None:
    with pytest.raises(PolicyError):
        PolicyEngine.from_dict(document)


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="cannot read"):
        PolicyEngine.from_yaml(tmp_path / "nope.yaml")


def test_malformed_yaml(tmp_path: Path) -> None:
    path = tmp_path / "p.yaml"
    path.write_text("rules: [unclosed", encoding="utf-8")

    with pytest.raises(PolicyError, match="not valid YAML"):
        PolicyEngine.from_yaml(path)


def test_empty_file_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "p.yaml"
    path.write_text("", encoding="utf-8")

    with pytest.raises(PolicyError):
        PolicyEngine.from_yaml(path)
