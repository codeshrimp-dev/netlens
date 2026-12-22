"""The setup code (optional, NETLENS_SETUP_CODE=on): whoever creates the first administrator must be able to read Netlens' own log.

A fresh Netlens lets its first visitor create the administrator. At home that is the owner, and a code would only be in the way, so it is off by default. On a network with
more people, or where an installation may be started and forgotten, it could be anyone. With the setting on, the first-run screen asks for a code that Netlens writes to its log (`docker logs netlens`) and to the file `setup-code` in the data folder: only somebody who manages
the machine can read those. The code stays the same until it is used, and is removed with the first account. Installations with NETLENS_TOKEN have no first-run screen.
"""

from __future__ import annotations

import hmac
import logging
import os
import re
import secrets
from pathlib import Path

log = logging.getLogger(__name__)

FILE = "setup-code"
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"          # no I, O, 0 and 1: it is typed over from a log
LENGTH = 8                                             # 40 bits, and five wrong tries per minute and address


def _path(db_path: str | os.PathLike) -> Path:
    return Path(db_path).resolve().parent / FILE


def _read(db_path: str | os.PathLike) -> str:
    try:
        text = _plain(_path(db_path).read_text())
    except OSError:
        return ""
    return text if len(text) == LENGTH else ""


def _plain(text: str) -> str:
    return re.sub(r"[\s-]", "", str(text or "")).upper()


def ensure(db_path: str | os.PathLike, quiet: bool = False) -> str:
    """The code, made (and written to the log) when there is none yet."""
    found = _read(db_path)
    if found:
        return found
    code = "".join(secrets.choice(ALPHABET) for _ in range(LENGTH))
    path = _path(db_path)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        found = _read(db_path)                         # another request was first; anything unreadable is replaced
        if found:
            return found
        path.unlink(missing_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(f"{code[:4]}-{code[4:]}\n")
    if not quiet:
        announce(code)
    return code


def announce(code: str) -> None:
    log.warning("Netlens is not set up yet. Open it in a browser and enter this setup code: %s-%s", code[:4], code[4:])


def matches(db_path: str | os.PathLike, given: str) -> bool:
    return hmac.compare_digest(_plain(given).encode(), ensure(db_path).encode())


def remove(db_path: str | os.PathLike) -> None:
    try:
        _path(db_path).unlink(missing_ok=True)
    except OSError:
        log.warning("could not remove the used setup code")
