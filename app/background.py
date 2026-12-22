"""The background tasks of Netlens (scans, service checks, planned updates, alerts, ...) run for as long as the program does. Each guards its own rounds, but an
error outside that guard used to end a task for good, without a word: the pages kept working while, for example, planned updates never started again.

`start()` runs a task under supervision: when it ends with an error it is written to the log and started again after a pause that grows from seconds to minutes.
One that keeps stopping shows under "Needs attention" (`problems()`), and so in Ask, MCP and the reports. A task that hangs without an error is not noticed here."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from typing import Any

log = logging.getLogger(__name__)

FIRST_PAUSE_S = 5.0
LONGEST_PAUSE_S = 300.0
RECENT_S = 3600.0            # failures older than this no longer count
MANY = 3                     # this many failures within RECENT_S is a problem somebody should see

_failures: dict[str, list[tuple[float, str]]] = {}          # task name -> (when, kind of error) of its recent failures


def start(name: str, factory: Callable[[], Awaitable[Any]]) -> asyncio.Task:
    """Run `factory()` (a function that makes the coroutine, so it can be made again) under supervision. Cancelling the returned task cancels it."""
    _failures.pop(name, None)
    return asyncio.create_task(_supervise(name, factory), name=f"netlens: {name}")


async def _supervise(name: str, factory: Callable[[], Awaitable[Any]]) -> None:
    while True:
        try:
            await factory()
            return                          # it ended by itself, on purpose
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - whatever ended it, it starts again
            failed = _recent(name)
            failed.append((time.monotonic(), type(exc).__name__))
            _failures[name] = failed
            pause = min(FIRST_PAUSE_S * 2 ** (len(failed) - 1), LONGEST_PAUSE_S)
            log.exception("the background task '%s' stopped with an error; it starts again in %d seconds", name, pause)
        await asyncio.sleep(pause)


def _recent(name: str) -> list[tuple[float, str]]:
    since = time.monotonic() - RECENT_S
    return [f for f in _failures.get(name, []) if f[0] >= since]


def problems() -> list[dict[str, Any]]:
    """The tasks that keep stopping: name, how often in the last hour, and the kind of error (the details are in the log, not here)."""
    out = []
    for name in sorted(_failures):
        failed = _recent(name)
        if len(failed) >= MANY:
            out.append({"name": name, "times": len(failed), "error": failed[-1][1]})
    return out
