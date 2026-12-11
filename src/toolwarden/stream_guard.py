"""Sliding-window inspection of Server-Sent Events streams.

An upstream MCP server can answer with an SSE stream of any length. :class:`SseGuard` sits in
the relay path as an incremental filter: raw bytes go in, and the bytes that have been scored
clean come out. Only the window being scored is held back, so memory stays bounded and the
client keeps receiving data while a long response is still arriving.

The text of the ``data:`` fields is scored in windows of ``window_chars`` characters that
overlap by ``overlap_chars``, so content split across a window boundary, or across two events,
is still seen whole by one window. Scoring itself is delegated to a :class:`ResponseScorer`;
the ML engine provides the real one.
"""

from __future__ import annotations

import codecs
import json
import logging
import math
import re
from typing import Any, Protocol

logger = logging.getLogger(__name__)

RULE_GUARDRAIL = "ml-guardrail"
RULE_GUARDRAIL_UNAVAILABLE = "ml-guardrail-unavailable"
BLOCK_CODE = "BLOCKED_BY_GUARDRAIL"

_LINE_END_RE = re.compile(r"\r\n|\n|\r")
_DATA_PREFIX = "data:"
_CLASSIFY_CHARS = len(_DATA_PREFIX) + 1  # enough to see "data:" and the optional space


_ESCAPE_RE = re.compile(r"\\(?:u[0-9a-fA-F]{4}|[^u]|(?:u[0-9a-fA-F]{0,3})?$)")
_SIMPLE_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f"}
_BOM = "\ufeff"


class _JsonUnescaper:
    """Incrementally turns JSON string escapes into the characters a client will read.

    MCP payloads are JSON, so ``\\u0049`` in the stream is ``I`` to the model. The scorer must
    see what the model will see, or an upstream could hide text behind escapes. Escapes are
    decoded wherever they occur (a backslash is only legal inside a JSON string), and an
    escape or surrogate pair split across two calls is carried over.
    """

    def __init__(self) -> None:
        self._carry = ""

    def feed(self, text: str) -> str:
        if not self._carry and "\\" not in text:
            return text
        text, self._carry = self._carry + text, ""
        decoded = _ESCAPE_RE.sub(self._replace, text)
        if decoded and "\ud800" <= decoded[-1] <= "\udbff":
            # A high surrogate waiting for its other half in the next call.
            self._carry = decoded[-1] + self._carry
            decoded = decoded[:-1]
        return _join_surrogates(decoded)

    def flush(self) -> str:
        rest, self._carry = self._carry, ""
        return _join_surrogates(rest)

    def _replace(self, match: re.Match[str]) -> str:
        escape = match.group(0)
        if len(escape) == 1 or (escape[1] == "u" and len(escape) < 6):
            self._carry = escape  # incomplete, at the very end: wait for the rest
            return ""
        if escape[1] == "u":
            return chr(int(escape[2:], 16))  # noqa: FURB166 - the prefix is "\\u", not "0x"
        return _SIMPLE_ESCAPES.get(escape[1], escape[1])


def _join_surrogates(text: str) -> str:
    if not any("\ud800" <= char <= "\udfff" for char in text):
        return text
    return text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")


class ResponseScorer(Protocol):
    """Scores a piece of response text: 0.0 is benign, 1.0 is a certain prompt injection."""

    async def score(self, text: str) -> float: ...


class NullScorer:
    """Stands in until a model is installed. The proxy does not guard streams with it."""

    async def score(self, text: str) -> float:
        return 0.0


class GuardrailBlocked(Exception):
    """A window scored at or above the threshold, or could not be scored (fail closed)."""

    def __init__(self, *, score: float | None, rule_id: str) -> None:
        super().__init__(f"{BLOCK_CODE}: {rule_id}")
        self.score = score
        self.rule_id = rule_id


def blocked_event(payload: dict[str, Any], *, after: bytes) -> bytes:
    """The SSE bytes that end a blocked stream.

    ``after`` is what was last sent to the client. If that left a line unfinished, the line is
    closed first. Because ``event:`` is then set to ``error``, an event the client had only
    partly received is dispatched as an ``error`` event (which MCP clients ignore) and never as
    a ``message`` holding truncated JSON.
    """
    prefix = b"" if not after or after.endswith((b"\n", b"\r")) else b"\n"
    data = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return prefix + f"event: error\ndata: {data}\n\n".encode()


class SseGuard:
    """Releases SSE bytes only after the text they carry has been scored clean."""

    def __init__(
        self,
        scorer: ResponseScorer,
        *,
        threshold: float,
        window_chars: int = 1800,
        overlap_chars: int = 400,
        max_hold_bytes: int = 8192,
        fail_open: bool = False,
    ) -> None:
        if not 0 <= overlap_chars < window_chars:
            raise ValueError("overlap_chars must be smaller than window_chars")
        self._scorer = scorer
        self._threshold = threshold
        self._window = window_chars
        self._overlap = overlap_chars
        self._step = window_chars - overlap_chars
        self._max_hold = max_hold_bytes
        self._fail_open = fail_open

        self._held = bytearray()
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._tail = ""  # the last ``overlap_chars`` of text already scored
        self._pending: list[str] = []  # data text not scored yet
        self._pending_len = 0
        self._unescaper = _JsonUnescaper()
        self._blocked = False
        self._at_start = True

        # Line parser state.
        self._head = ""  # start of the current line, until it can be classified
        self._is_data: bool | None = None
        self._line_has_chars = False
        self._skip_lf = False  # the previous chunk ended in "\r"; a leading "\n" belongs to it
        self._event_ended = False

        self.max_score = 0.0
        self.windows_scored = 0

    @property
    def held_bytes(self) -> int:
        return len(self._held)

    async def feed(self, chunk: bytes) -> bytes:
        """Take the next upstream chunk; return the bytes that may be forwarded now."""
        if self._blocked:
            return b""
        self._held += chunk
        self._parse(self._decoder.decode(chunk))
        if (
            self._pending_len >= self._step
            or self._event_ended
            or len(self._held) >= self._max_hold
        ):
            return await self._clear(final=False)
        return b""

    async def finish(self) -> bytes:
        """The upstream stream ended: score what is left and return the remaining bytes."""
        if self._blocked:
            return b""
        self._parse(self._decoder.decode(b"", final=True))
        return await self._clear(final=True)

    # ----------------------------------------------------------------- parsing

    def _parse(self, text: str) -> None:
        if not text:
            return
        if self._at_start:
            # SSE parsers drop one leading byte-order mark; classify lines the way they do.
            self._at_start = False
            text = text.removeprefix(_BOM)
            if not text:
                return
        pos = 1 if self._skip_lf and text[0] == "\n" else 0
        self._skip_lf = text[-1] == "\r"
        for match in _LINE_END_RE.finditer(text, pos):
            self._line_part(text[pos : match.start()])
            self._line_end()
            pos = match.end()
        self._line_part(text[pos:])

    def _line_part(self, part: str) -> None:
        if not part:
            return
        self._line_has_chars = True
        if self._is_data is True:
            self._add(part)
        elif self._is_data is None:
            self._head += part
            if len(self._head) >= _CLASSIFY_CHARS:
                self._classify()

    def _classify(self) -> None:
        head, self._head = self._head, ""
        if head == "data":
            self._is_data = True
        elif head.startswith(_DATA_PREFIX):
            self._is_data = True
            self._add(head[len(_DATA_PREFIX) :].removeprefix(" "))
        else:
            self._is_data = False

    def _line_end(self) -> None:
        if self._is_data is None and self._head:
            self._classify()
        if self._is_data:
            self._add("\n")
        if not self._line_has_chars:
            self._event_ended = True
        self._head = ""
        self._is_data = None
        self._line_has_chars = False

    def _add(self, text: str) -> None:
        text = self._unescaper.feed(text)
        if text:
            self._pending.append(text)
            self._pending_len += len(text)

    # ----------------------------------------------------------------- scoring

    async def _clear(self, *, final: bool) -> bytes:
        self._event_ended = False
        if final:
            rest = self._unescaper.flush()
            if rest:
                self._pending.append(rest)
                self._pending_len += len(rest)
        if self._pending_len:
            text = self._tail + "".join(self._pending)
            self._pending.clear()
            self._pending_len = 0
            start = 0
            while True:
                await self._check(text[start : start + self._window])
                start += self._step
                if start >= len(text) - self._overlap:
                    break
            self._tail = text[-self._overlap :] if self._overlap else ""
        # Never release half of a multi-byte character: a block right after it would leave
        # the client with invalid UTF-8.
        incomplete = 0 if final else len(self._decoder.getstate()[0])
        cut = len(self._held) - incomplete
        released = bytes(self._held[:cut])
        del self._held[:cut]
        return released

    async def _check(self, window: str) -> None:
        try:
            score = float(await self._scorer.score(window))
            if not math.isfinite(score) or not 0.0 <= score <= 1.0:
                raise ValueError(f"scorer returned {score!r}, expected a number in [0, 1]")
        except Exception:
            if self._fail_open:
                logger.warning("Response scorer failed; letting the window through (fail_open)")
                return
            logger.exception("Response scorer failed; blocking the stream (fail_closed)")
            self._block(score=None, rule_id=RULE_GUARDRAIL_UNAVAILABLE)
        self.windows_scored += 1
        self.max_score = max(self.max_score, score)
        if score >= self._threshold:
            self._block(score=score, rule_id=RULE_GUARDRAIL)

    def _block(self, *, score: float | None, rule_id: str) -> None:
        self._blocked = True
        self._held.clear()
        self._pending.clear()
        self._pending_len = 0
        raise GuardrailBlocked(score=score, rule_id=rule_id)


async def scan_text(
    scorer: ResponseScorer,
    text: str,
    *,
    threshold: float,
    window_chars: int = 1800,
    overlap_chars: int = 400,
    fail_open: bool = False,
) -> float:
    """Score a complete (non-streamed) text with the same windows; returns the highest score.

    Raises :class:`GuardrailBlocked` exactly as :class:`SseGuard` does.
    """
    guard = SseGuard(
        scorer,
        threshold=threshold,
        window_chars=window_chars,
        overlap_chars=overlap_chars,
        fail_open=fail_open,
    )
    guard._add(text)
    await guard._clear(final=True)
    return guard.max_score
