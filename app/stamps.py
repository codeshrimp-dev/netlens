"""Time stamps as Netlens stores them: UTC, to the second, as text that sorts in time order ("2026-12-12T09:30:00Z")."""

from __future__ import annotations

from datetime import UTC, datetime

STAMP = "%Y-%m-%dT%H:%M:%SZ"


def now() -> datetime:
    """The current moment, in UTC."""
    return datetime.now(UTC)


def fmt(moment: datetime) -> str:
    """A moment as stored text."""
    return moment.strftime(STAMP)


def parse(text: str) -> datetime:
    """Stored text as a moment in UTC (a ValueError for anything else)."""
    return datetime.strptime(text, STAMP).replace(tzinfo=UTC)


def parse_or_none(text: str | None) -> datetime | None:
    """Like parse, but None for an empty or malformed value."""
    try:
        return parse(text) if text else None
    except (TypeError, ValueError):
        return None
