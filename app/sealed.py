"""A backup sealed with a passphrase, so that it can be kept on somebody else's computer (app/offsite.py).

What is inside: a line of facts (JSON: when, by which version, and the key of the stored passwords when that key is a file next to the database), then the backup file itself,
compressed. The key is included on purpose: one file and one passphrase bring everything back on an empty machine.

The file: a header (magic, version, scrypt parameters, a random salt, a random nonce prefix), then chunks of 1 MiB, each encrypted with AES-256-GCM under a key that scrypt makes
from the passphrase and the salt. The nonce of a chunk is the prefix, its number and a flag that marks the last one, and the header is authenticated with every chunk. So a
changed, swapped, missing or added chunk, and a file that was cut short, are refused instead of restored. (This is the known "STREAM" construction.)
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import struct
import zlib
from pathlib import Path
from typing import Any, BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"NLBACKUP"
VERSION = 1
SUFFIX = ".nlb"
CHUNK = 1024 * 1024
TAG = 16
_HEADER = struct.Struct(">8sBBBB16s7s")             # magic, version, log2(n), r, p, salt, nonce prefix
LOG_N, R, P = 16, 8, 1                              # 64 MiB and about a fifth of a second per try
MIN_PASSPHRASE = 12
MAX_META = 64 * 1024


class SealError(Exception):
    """A sentence for the user."""


def is_sealed(path: "str | os.PathLike") -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


def _key(passphrase: str, salt: bytes, log_n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(passphrase.encode(), salt=salt, n=2 ** log_n, r=r, p=p, dklen=32, maxmem=130 * 2 ** log_n * r + 2 ** 20)


class _Writer:
    def __init__(self, out: BinaryIO, passphrase: str) -> None:
        salt, prefix = secrets.token_bytes(16), secrets.token_bytes(7)
        self.header = _HEADER.pack(MAGIC, VERSION, LOG_N, R, P, salt, prefix)
        self.box, self.prefix = AESGCM(_key(passphrase, salt, LOG_N, R, P)), prefix
        self.out, self.count, self.held = out, 0, bytearray()
        out.write(self.header)

    def _chunk(self, data: bytes, last: bool) -> None:
        nonce = self.prefix + struct.pack(">IB", self.count, 1 if last else 0)
        self.out.write(self.box.encrypt(nonce, data, self.header))
        self.count += 1

    def write(self, data: bytes) -> None:
        self.held += data
        while len(self.held) > CHUNK:                       # a full chunk is only written when more follows: the last one is marked
            self._chunk(bytes(self.held[:CHUNK]), False)
            del self.held[:CHUNK]

    def close(self) -> None:
        self._chunk(bytes(self.held), True)


def seal(src: "str | os.PathLike", dest: "str | os.PathLike", passphrase: str, meta: dict[str, Any] | None = None) -> None:
    """Write the sealed copy of `src` to `dest` (readable by the Netlens user only)."""
    if len(passphrase) < MIN_PASSPHRASE:
        raise SealError(f"the passphrase needs at least {MIN_PASSPHRASE} characters")
    facts = json.dumps(meta or {}).encode()
    pack = zlib.compressobj(6)
    with open(src, "rb") as f, os.fdopen(os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as out:
        w = _Writer(out, passphrase)
        w.write(pack.compress(struct.pack(">I", len(facts)) + facts))
        while data := f.read(CHUNK):
            w.write(pack.compress(data))
        w.write(pack.flush())
        w.close()
        out.flush()
        os.fsync(out.fileno())


def _plain(f: BinaryIO, passphrase: str):
    """The decrypted chunks, in order. Raises SealError when the passphrase is wrong or anything about the file is not as it was written."""
    head = f.read(_HEADER.size)
    if len(head) < _HEADER.size or not head.startswith(MAGIC):
        raise SealError("this is not an encrypted Netlens backup")
    _, version, log_n, r, p, salt, prefix = _HEADER.unpack(head)
    if version != VERSION:
        raise SealError("this encrypted backup comes from a newer Netlens version; update Netlens first")
    if not 14 <= log_n <= 18 or r != 8 or not 1 <= p <= 4:             # the file decides how much memory the key takes: only what Netlens itself would write
        raise SealError("the encrypted backup is damaged")
    box = AESGCM(_key(passphrase, salt, log_n, r, p))
    count, data = 0, f.read(CHUNK + TAG)
    while True:
        after = f.read(CHUNK + TAG)
        try:
            yield box.decrypt(prefix + struct.pack(">IB", count, 0 if after else 1), data, head)
        except InvalidTag:
            raise SealError("the passphrase is wrong, or the file is damaged" if count == 0 else "the encrypted backup is damaged or incomplete") from None
        if not after:
            return
        count, data = count + 1, after


def unseal(src: "str | os.PathLike", dest: "str | os.PathLike", passphrase: str, max_bytes: int | None = None) -> dict[str, Any]:
    """Write the backup inside `src` to `dest` and return its facts. Nothing is left at `dest` when it fails."""
    dest = Path(dest)
    try:
        with open(src, "rb") as f, os.fdopen(os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as out:
            unpack = zlib.decompressobj()
            facts: dict[str, Any] | None = None
            held, written = bytearray(), 0
            for chunk in _plain(f, passphrase):
                while chunk:
                    held += unpack.decompress(chunk, CHUNK)             # in pieces: a small file can unpack to a very large one
                    chunk = unpack.unconsumed_tail
                    if facts is None:
                        if len(held) < 4:
                            continue
                        size = struct.unpack(">I", held[:4])[0]
                        if size > MAX_META:
                            raise SealError("the encrypted backup is damaged")
                        if len(held) < 4 + size:
                            continue
                        facts = json.loads(bytes(held[4:4 + size]))
                        del held[:4 + size]
                    written += len(held)
                    if max_bytes is not None and written > max_bytes:
                        raise SealError("there is not enough free disk space to unpack the backup")
                    out.write(held)
                    held.clear()
            rest = unpack.flush()
            out.write(rest)
            if facts is None or not unpack.eof or not isinstance(facts, dict):
                raise SealError("the encrypted backup is damaged or incomplete")
            return facts
    except (zlib.error, ValueError):
        dest.unlink(missing_ok=True)
        raise SealError("the encrypted backup is damaged") from None
    except BaseException:
        dest.unlink(missing_ok=True)
        raise
