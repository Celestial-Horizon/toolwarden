"""Tests for the admin UI session cookie."""

from __future__ import annotations

import pytest

from toolwarden.ui.auth import SESSION_TTL_SEC, issue_session, key_matches, verify_session

KEY = "s3cret-admin-key"


def test_session_round_trip() -> None:
    token = issue_session(KEY, now=1000.0)
    assert verify_session(token, KEY, now=1000.0 + SESSION_TTL_SEC - 1)


def test_session_expires() -> None:
    token = issue_session(KEY, now=1000.0)
    assert not verify_session(token, KEY, now=1000.0 + SESSION_TTL_SEC + 1)


def test_session_signed_with_another_key_is_rejected() -> None:
    assert not verify_session(issue_session("old-key", now=1000.0), KEY, now=1001.0)


def test_tampered_expiry_is_rejected() -> None:
    expiry, signature = issue_session(KEY, now=1000.0).split(".")
    forged = f"{int(expiry) + 10_000_000}.{signature}"
    assert not verify_session(forged, KEY, now=1001.0)


def test_tampered_signature_is_rejected() -> None:
    token = issue_session(KEY, now=1000.0)
    flipped = token[:-1] + ("0" if token[-1] != "0" else "1")
    assert not verify_session(flipped, KEY, now=1001.0)


@pytest.mark.parametrize("token", ["", None, "abc", "1.2.3", ".", "x.y", "9999999999.", "１２.ab"])
def test_malformed_token_is_rejected(token: str | None) -> None:
    assert not verify_session(token, KEY, now=1.0)


def test_key_matches() -> None:
    assert key_matches(KEY, KEY)
    assert not key_matches("nope", KEY)
    assert not key_matches("", KEY)
    assert not key_matches("ключ", KEY)  # non-ASCII input must not raise


def test_absurdly_long_expiry_is_rejected_not_an_error() -> None:
    assert not verify_session("9" * 5000 + ".abc", KEY, now=1.0)
