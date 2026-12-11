# SSE Stream Inspection (TASK-201) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Inspect streamed (SSE) upstream responses window by window, forward each window as soon as it scores clean, and cut the stream with a `BLOCKED_BY_GUARDRAIL` event when one does not — without ever buffering a whole stream.

**Architecture:** A new `stream_guard.py` holds a small scorer interface and `SseGuard`, an incremental filter: bytes in, releasable bytes out. `McpProxy._relay` runs upstream chunks through a guard when the policy asks for it and a real scorer is installed. The scorer is pluggable; the default `NullScorer` means "no model yet", in which case streams are relayed exactly as today. The ML engine (TASK-402) will supply the real scorer.

**Tech Stack:** Python 3.11+, asyncio, httpx streaming, pytest.

**Spec:** GitHub issue `Celestial-Horizon/toolwarden#6` (acceptance criteria 1–5) and workspace `CLAUDE.md` §2.1, §2.3.

## Global Constraints

- `window_size = 1800` chars, `overlap = 400` chars (CLAUDE.md §2.3). Window size comes from `ml_guardrail.chunk_size_chars`; the threshold from `ml_guardrail.default_threshold`.
- Never buffer a stream to completion. Held-back bytes are bounded regardless of stream length or line length.
- A window is released as soon as it scores below the threshold. At or above the threshold: close the upstream immediately, emit a `BLOCKED_BY_GUARDRAIL` SSE error event, log the incident.
- Blocking must not crash the agent loop (CLAUDE.md §2.1): after the error event, each pending request gets an in-protocol reply (`isError: true` for `tools/call` / `resources/read`).
- Only `data:` payload text is scored. Text is scored as received; canonicalization is TASK-401.
- `ruff` and `mypy --strict` clean. No new dependency.

## Review Focus

1. **Injection split across two SSE events** (two JSON-RPC messages): the overlap tail carries across events, so it is still seen whole. *(Task 1 test)*
2. **One enormous `data:` line** (a multi-megabyte result with no newline): released progressively, held bytes stay bounded. *(Task 1 test)*
3. **Stream that never sends `data:` or blank lines** (endless comments / `id:` lines): still released, memory bounded. *(Task 1 test)*
4. **Block in the middle of an event the client has partly received:** the client must never be handed the truncated JSON as a message. The partial event is turned into the `error` event, which MCP clients ignore, then the proper reply follows. *(Task 1 and Task 2 tests; QA with the MCP SDK client)*
5. **Scorer failure:** `fail_closed` cuts the stream (`ml-guardrail-unavailable`); `fail_open` lets it through and logs. *(Task 1 and Task 2 tests)*
6. **Multi-byte UTF-8 split across chunks**, and `\r\n` / `\r` line endings: text is decoded correctly and no half character is ever released before a block. *(Task 1 tests)*

---

### Task 1: `stream_guard.py` — scorer interface and the sliding-window SSE filter

**Files:**
- Create: `src/toolwarden/stream_guard.py`
- Test: `tests/test_stream_guard.py`

**Interfaces (Produces):**
- `class ResponseScorer(Protocol)`: `async def score(self, text: str) -> float` (0.0 benign … 1.0 injection).
- `class NullScorer`: always `0.0`.
- `class GuardrailBlocked(Exception)`: attributes `score: float | None` (`None` when the scorer failed) and `rule_id: str` (`"ml-guardrail"` or `"ml-guardrail-unavailable"`).
- `class SseGuard(scorer: ResponseScorer, *, threshold: float, window_chars: int = 1800, overlap_chars: int = 400, max_hold_bytes: int = 8192, fail_open: bool = False)`:
  - `async def feed(self, chunk: bytes) -> bytes` — returns the bytes that may be forwarded now (possibly empty); raises `GuardrailBlocked`.
  - `async def finish(self) -> bytes` — end of stream: scores what is left and returns the remaining bytes; raises `GuardrailBlocked`.
  - `held_bytes: int`, `max_score: float`, `windows_scored: int` (read-only).
- `def blocked_event(payload: dict[str, Any], *, after: bytes) -> bytes` — the SSE bytes that end a blocked stream: `"\n"` first if `after` (the last bytes already sent to the client) does not end with a line terminator, then `event: error\ndata: <json>\n\n`. Because `event:` is set last, an event the client had partly received is dispatched as type `error`, not `message`.
- Constants `RULE_GUARDRAIL = "ml-guardrail"`, `RULE_GUARDRAIL_UNAVAILABLE = "ml-guardrail-unavailable"`, `BLOCK_CODE = "BLOCKED_BY_GUARDRAIL"`.

**Algorithm (the tests do not fully determine it):**
- Raw bytes are appended to a hold buffer and decoded with an incremental UTF-8 decoder (`errors="replace"`). Decoded text is split into lines on `\r\n`, `\n`, `\r`. A line is classified from its first characters: `data:` (payload = the rest, minus one optional leading space) or other. Payload characters are appended to `pending` as they arrive, including for a line that has not ended yet; a finished data line appends `"\n"`.
- After each `feed`, the guard *clears* when any of: `len(pending) >= window_chars - overlap_chars`; a blank line (end of event) was seen; `held_bytes >= max_hold_bytes`. `finish` always clears.
- Clearing: `text = tail + pending`; score `text[start:start + window_chars]` for `start` in steps of `window_chars - overlap_chars` while `start < len(text) - overlap_chars` (at least once when `pending` is not empty; nothing when it is empty). Any score `>= threshold` raises `GuardrailBlocked`. Then `tail = text[-overlap_chars:]`, `pending = ""`, and every held byte is returned except a trailing incomplete UTF-8 sequence.
- A scorer exception: `fail_open` → log and treat as `0.0`; otherwise raise `GuardrailBlocked(score=None, rule_id=RULE_GUARDRAIL_UNAVAILABLE)`.
- After a block the guard returns nothing more; held bytes are discarded by the caller.

- [ ] **Step 1: Write failing tests** in `tests/test_stream_guard.py`, using a `KeywordScorer` test double (`1.0` if a marker string is in the window, else `0.0`; records every window) and a helper that feeds chunks and concatenates the output:
  - `test_clean_stream_is_forwarded_byte_for_byte` (several events; output == input).
  - `test_short_event_is_released_at_its_blank_line_not_at_stream_end` (after feeding one complete event, `feed` already returned it).
  - `test_window_is_released_before_the_event_ends` (one data line of 5000 chars without the terminator: output is non-empty before `finish`, and `held_bytes <= max_hold_bytes + chunk`).
  - `test_windows_are_1800_chars_with_400_overlap` (10 000 distinct chars: every recorded window `<= 1800`; consecutive windows share exactly 400 chars; every 400-char substring of the payload appears in some window).
  - `test_injection_is_blocked_and_not_forwarded` (marker in the second event: first event forwarded, `GuardrailBlocked.score == 1.0`, `rule_id == "ml-guardrail"`, marker bytes never returned).
  - `test_injection_straddling_a_window_boundary_is_blocked` (marker placed across char 1400 of one long data line, fed in 100-byte chunks).
  - `test_injection_split_across_two_events_is_blocked` (marker halves in consecutive events).
  - `test_held_bytes_stay_bounded_on_a_long_stream` (5 MB in 4 KiB chunks: `max(held_bytes)` over the run `<= 4096 + 8192`).
  - `test_stream_without_data_lines_is_still_released_and_bounded` (200 KiB of `: ping\n` comments).
  - `test_multibyte_character_split_across_chunks` (payload with `é` and an emoji, fed one byte at a time: output == input, scorer saw the right text, no `�`).
  - `test_crlf_and_cr_line_endings` (same events with `\r\n` and with `\r`: data text extracted identically).
  - `test_data_field_without_space_and_non_data_fields` (`data:x`, `event: message`, `id: 7`, `retry: 1`: only `x` is scored).
  - `test_scorer_failure_fails_closed` (`rule_id == "ml-guardrail-unavailable"`, `score is None`) and `test_scorer_failure_fails_open` (output == input, a WARNING is logged).
  - `test_score_equal_to_threshold_blocks`.
  - `test_finish_scores_a_trailing_partial_event` (marker in a final event with no blank line → blocked at `finish`).
  - `test_blocked_event_closes_an_open_line` / `test_blocked_event_after_a_complete_event`: parse `already_sent + blocked_event(...)` with a minimal spec-following SSE parser in the test file and assert that no event of type `message` contains the truncated data, and that one event of type `error` carries `BLOCKED_BY_GUARDRAIL`.
- [ ] **Step 2:** `./.venv/bin/pytest toolwarden/tests/test_stream_guard.py -q` → FAIL (module missing).
- [ ] **Step 3:** Implement `stream_guard.py`.
- [ ] **Step 4:** Same command → PASS; `ruff` and `mypy` clean.
- [ ] **Step 5:** Commit `Add sliding-window SSE guard (TASK-201)`.

### Task 2: Run streamed responses through the guard in the proxy

**Files:**
- Modify: `src/toolwarden/proxy.py` (`McpProxy.__init__`, `_forward`, `handle_stream`, `_relay`)
- Modify: `src/toolwarden/main.py` (`create_app(..., scorer: ResponseScorer | None = None)`)
- Modify: `README.md` ("How it behaves")
- Test: `tests/test_proxy.py`

**Interfaces:**
- Consumes: everything Task 1 produces; `SecurityAlert` / `AlertSink` from `alerts.py`.
- Produces: `McpProxy(..., scorer: ResponseScorer | None = None)`; `create_app(..., scorer=None)`; `app.state.scorer`.

**Behaviour:**
- A stream is guarded when the scorer is not a `NullScorer`, `policy.ml_guardrail.enabled` is true, and the server is not `trusted` (and `scan_untrusted_responses` is true). Otherwise `_relay` behaves exactly as today. `max_chunks_per_request` is not applied to streams (stopping after N windows would let a late injection through).
- Guarded streams are read with `upstream.aiter_bytes()` and the response headers are built with `decoded=True`.
- On `GuardrailBlocked`: close the upstream at once; send `blocked_event({"error": "BLOCKED_BY_GUARDRAIL", "rule_id": ..., "trace_id": ..., "message": ...}, after=<last bytes sent>)`; then, for a POST, one `event: message` per request in the body that has an `id`, carrying the normal rejection (`isError: true` result with `SECURITY_POLICY_VIOLATION: Action blocked by rule 'ml-guardrail'. Reason: BLOCKED_BY_GUARDRAIL: …` for inspected methods, a JSON-RPC error otherwise); write an audit event (`direction="response"`, `decision="BLOCK"`, `matched_rule_id`, `ml_risk_score`, `severity="high"`) and raise a `SecurityAlert`.
- The audit copy of a clean stream is what was released to the client.

- [ ] **Step 1: Write failing tests** in `tests/test_proxy.py` (`build(..., scorer=KeywordScorer("IGNORE PREVIOUS"))`; the test policy gains an untrusted server `web`; `db` stays `trusted`):
  - `test_clean_sse_stream_is_relayed_unchanged_through_the_guard`.
  - `test_injected_sse_stream_is_cut_with_blocked_by_guardrail`: body contains no marker; parsed events = an `error` event with `BLOCKED_BY_GUARDRAIL` and the trace id, then a `message` event whose JSON is the `isError: true` rejection for the request id naming rule `ml-guardrail`; HTTP status 200.
  - `test_events_before_the_injection_are_delivered` (a clean notification event first).
  - `test_block_mid_event_never_delivers_truncated_json_as_a_message` (one 6000-char data line with the marker at 4000).
  - `test_upstream_is_closed_when_blocked` (the `ChunkStream` double records `aclose`; chunks after the injection are never read).
  - `test_guardrail_block_is_audited_and_alerted` (audit event fields above; one alert with `rule_id == "ml-guardrail"`).
  - `test_trusted_server_is_not_scanned`, `test_guardrail_disabled_in_policy_is_not_scanned`, `test_null_scorer_relays_without_scanning`.
  - `test_scorer_failure_fail_closed_cuts_the_stream` (rule `ml-guardrail-unavailable`) and `test_scorer_failure_fail_open_relays`.
  - `test_get_stream_is_guarded` (GET `/mcp/web`: error event, no `message` reply).
- [ ] **Step 2:** `./.venv/bin/pytest toolwarden/tests/test_proxy.py -q` → new tests FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `./.venv/bin/pytest toolwarden/tests/ -q` → all pass; `ruff` and `mypy` clean.
- [ ] **Step 5:** Commit `Guard streamed responses with the sliding-window inspector (TASK-201)`.

### Task 3: QA on the real path

- [ ] **Step 1:** Add to `tests/e2e/upstream_server.py` a tool that returns a long text containing a marker, and add `tests/e2e/guarded_app.py`, an app factory that installs a keyword scorer (QA only — never used by the production entry point). Run the proxy under uvicorn with that factory, the real MCP SDK upstream and the real MCP SDK client: a clean long result arrives intact; the marked result comes back as `isError: true` naming `ml-guardrail` and the session stays usable; the audit row and the proxy's memory behaviour on a multi-megabyte stream are recorded.
- [ ] **Step 2:** Record what cannot be verified until TASK-402 (real model scores, the 25 ms budget).
