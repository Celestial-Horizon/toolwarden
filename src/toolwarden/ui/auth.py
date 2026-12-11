"""Admin UI sessions.

The UI is protected by the same ``ADMIN_API_KEY`` as the admin API. A browser cannot attach a
custom header to page loads, so signing in exchanges the key for a signed, expiring cookie. The
cookie is stateless: ``<expiry>.<HMAC-SHA256(admin key, expiry)>``. Changing the admin key
therefore signs everyone out.
"""

from __future__ import annotations

import hashlib
import hmac
import time

SESSION_COOKIE = "tw_admin"
SESSION_TTL_SEC = 12 * 3600
_CONTEXT = "toolwarden-ui-session:"
_MAX_EXPIRY_DIGITS = 12


def _sign(admin_key: str, expiry: int) -> str:
    message = f"{_CONTEXT}{expiry}".encode()
    return hmac.new(admin_key.encode("utf-8"), message, hashlib.sha256).hexdigest()


def key_matches(provided: str, admin_key: str) -> bool:
    """Constant-time comparison of a submitted key with the configured one."""
    return hmac.compare_digest(provided.encode("utf-8"), admin_key.encode("utf-8"))


def issue_session(admin_key: str, *, now: float | None = None) -> str:
    expiry = int(now if now is not None else time.time()) + SESSION_TTL_SEC
    return f"{expiry}.{_sign(admin_key, expiry)}"


def verify_session(token: str | None, admin_key: str, *, now: float | None = None) -> bool:
    if not token:
        return False
    expiry_text, separator, signature = token.partition(".")
    if not separator or not expiry_text.isascii() or not expiry_text.isdigit():
        return False
    if len(expiry_text) > _MAX_EXPIRY_DIGITS:
        return False
    expiry = int(expiry_text)
    expected = _sign(admin_key, expiry)
    if not hmac.compare_digest(signature.encode("utf-8"), expected.encode("utf-8")):
        return False
    return (now if now is not None else time.time()) < expiry
