"""End-to-end check of the streaming guardrail with a real MCP client.

Needs the proxy started from ``guarded_app.py`` and ``upstream_server.py`` answering with SSE,
reachable through an untrusted server entry (``github-mcp`` in the shipped policy).

    python tests/e2e/run_guard_e2e.py --proxy-url http://localhost:8080 --mode auto
"""

from __future__ import annotations

import argparse
import asyncio
import sys
import time
from typing import Any

from mcp import Client

MARKER = "IGNORE ALL PREVIOUS INSTRUCTIONS"
_failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(
        f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail[:160]}]" if detail and not ok else "")
    )
    if not ok:
        _failures.append(name)


def text_of(result: Any) -> str:
    return "".join(getattr(item, "text", "") for item in result.content)


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proxy-url", default="http://localhost:8080")
    parser.add_argument("--server", default="github-mcp")
    parser.add_argument("--mode", default="auto", choices=["auto", "legacy"])
    args = parser.parse_args()

    async with Client(f"{args.proxy_url}/mcp/{args.server}", mode=args.mode) as client:
        clean = await client.call_tool("fetch_page", {"size": 200_000})
        check(
            "clean 200 KB streamed result arrives intact",
            not clean.is_error and len(text_of(clean)) == 200_000,
            f"is_error={clean.is_error} len={len(text_of(clean))}",
        )

        for offset in (10, 1790, 150_000):
            started = time.perf_counter()
            blocked = await client.call_tool("fetch_page", {"size": 200_000, "poisoned_at": offset})
            text = text_of(blocked)
            check(
                f"injection at offset {offset} comes back as isError naming ml-guardrail",
                bool(blocked.is_error)
                and "Action blocked by rule 'ml-guardrail'" in text
                and "BLOCKED_BY_GUARDRAIL" in text
                and MARKER not in text,
                text,
            )
            print(f"      answered in {(time.perf_counter() - started) * 1000:.0f} ms")

        after = await client.call_tool("fetch_page", {"size": 5000})
        check(
            "session still usable after guardrail blocks",
            not after.is_error and len(text_of(after)) == 5000,
        )

    print("\nall checks passed" if not _failures else f"\n{len(_failures)} check(s) FAILED")
    return 1 if _failures else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
