"""Sizes as Netlens shows them, the same as the web interface (charts.js fmtBytes): steps of 1024, one decimal below 100."""

from __future__ import annotations

UNITS = ("B", "KB", "MB", "GB", "TB", "PB")


def nice_bytes(n: float | None) -> str:
    if n is None:
        return "?"
    value, sign, i = abs(float(n)), "-" if n < 0 else "", 0
    while value >= 1024 and i < len(UNITS) - 1:
        value /= 1024
        i += 1
    if i == 0:
        return f"{sign}{int(value)} B"
    return f"{sign}{value:.0f} {UNITS[i]}" if value >= 100 else f"{sign}{value:.1f} {UNITS[i]}"
