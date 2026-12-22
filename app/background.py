"""The background tasks of Netlens (scans, service checks, planned updates, alerts, ...) run for as long as the program does. Each guards its own rounds, but an
error outside that guard used to end a task for good, without a word: the pages kept working while, for example, planned updates never started again.

`start()` runs a task under supervision: when it ends with an error it is written to the log and started again after a pause that grows from seconds to minutes.
One that keeps stopping shows under "Needs attention" (`problems()`), and so in Ask, MCP and the reports.

A task can also hang without an error. The ones the monitoring depends on (`ESSENTIAL`) call `beat()` every round; one that has not for much longer than a round takes is
listed too (`silent()`), and the outside heartbeat (app/heartbeat.py) reports it."""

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

ESSENTIAL = {"scans": 900.0, "service checks": 900.0, "presence checks": 900.0}      # task name -> seconds without a round after which it counts as hanging

_beats: dict[str, tuple[float, float]] = {}                 # task name -> (its last round, how long the next may take)
_failures: dict[str, list[tuple[float, str]]] = {}          # task name -> (when, kind of error) of its recent failures


def start(name: str, factory: Callable[[], Awaitable[Any]]) -> asyncio.Task:
    """Run `factory()` (a function that makes the coroutine, so it can be made again) under supervision. Cancelling the returned task cancels it."""
    _failures.pop(name, None)
    beat(name)
    return asyncio.create_task(_supervise(name, factory), name=f"netlens: {name}")


async def _supervise(name: str, factory: Callable[[], Awaitable[Any]]) -> None:
    while True:
        try:
            await factory()
            _beats.pop(name, None)
            return                          # it ended by itself, on purpose
        except asyncio.CancelledError:
            _beats.pop(name, None)
            raise
        except Exception as exc:  # noqa: BLE001 - whatever ended it, it starts again
            failed = _recent(name)
            failed.append((time.monotonic(), type(exc).__name__))
            _failures[name] = failed
            pause = min(FIRST_PAUSE_S * 2 ** (len(failed) - 1), LONGEST_PAUSE_S)
            log.exception("the background task '%s' stopped with an error; it starts again in %d seconds", name, pause)
        await asyncio.sleep(pause)


def beat(name: str, rest: float = 0.0) -> None:
    """An essential task says that it made a round. `rest` is how long it now waits on purpose. (Of other tasks nothing is remembered.)"""
    if name in ESSENTIAL:
        _beats[name] = (time.monotonic(), ESSENTIAL[name] + rest)


def silent() -> list[dict[str, Any]]:
    """The essential tasks that run but have not made a round for too long: name and minutes."""
    now = time.monotonic()
    return [{"name": name, "minutes": int((now - at) // 60)} for name, (at, limit) in sorted(_beats.items()) if now - at > limit]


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
