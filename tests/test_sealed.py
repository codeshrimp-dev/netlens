import os
import stat
import struct

import pytest

from app import sealed

PW = "correct horse battery"


@pytest.fixture(autouse=True)
def cheap(monkeypatch):
    monkeypatch.setattr(sealed, "LOG_N", 14)


def make(tmp_path, data, meta=None):
    src, out = tmp_path / "a.db", tmp_path / "a.nlb"
    src.write_bytes(data)
    sealed.seal(src, out, PW, meta)
    return out


@pytest.mark.parametrize("size", [0, 1, 4096, sealed.CHUNK - 40, sealed.CHUNK, sealed.CHUNK + 1, 3 * sealed.CHUNK + 17])
def test_round_trip_with_data_that_does_not_compress(tmp_path, size):
    data = os.urandom(size)
    out = make(tmp_path, data, {"key": "k", "at": "now"})
    assert sealed.is_sealed(out) and stat.S_IMODE(out.stat().st_mode) == 0o600
    assert sealed.unseal(out, tmp_path / "back", PW) == {"key": "k", "at": "now"}
    assert (tmp_path / "back").read_bytes() == data


def test_database_pages_get_smaller_and_nothing_is_readable(tmp_path):
    data = b"SQLite format 3\x00" + b"device-name-printer " * 200_000
    out = make(tmp_path, data, {"key": "SECRETKEY"})
    raw = out.read_bytes()
    assert len(raw) < len(data) / 10 and b"SQLite" not in raw and b"SECRETKEY" not in raw and b"printer" not in raw
    assert make(tmp_path, data).read_bytes()[12:28] != raw[12:28]                       # a new salt, so a new key, for every file


def test_wrong_passphrase_and_short_passphrase(tmp_path):
    out = make(tmp_path, b"x" * 100)
    with pytest.raises(sealed.SealError, match="passphrase is wrong"):
        sealed.unseal(out, tmp_path / "back", PW + "!")
    assert not (tmp_path / "back").exists()
    with pytest.raises(sealed.SealError, match="12 characters"):
        sealed.seal(out, tmp_path / "b", "short")


def test_every_kind_of_tampering_is_refused(tmp_path):
    out = make(tmp_path, os.urandom(3 * sealed.CHUNK + 1000))
    good, head, size = out.read_bytes(), sealed._HEADER.size, sealed.CHUNK + sealed.TAG
    chunks = [good[head + i * size:head + (i + 1) * size] for i in range(4)]
    assert len(chunks[3]) > 0 and len(good) < head + 4 * size + 1

    def refused(raw):
        out.write_bytes(raw)
        with pytest.raises(sealed.SealError):
            sealed.unseal(out, tmp_path / "back", PW)
        assert not (tmp_path / "back").exists()

    refused(good[:head + 2 * size])                                                     # cut at a chunk boundary
    refused(good[:-1])
    refused(good + b"x")
    refused(good[:head] + chunks[1] + chunks[0] + chunks[2] + chunks[3])                # swapped
    refused(good[:head] + chunks[0] + chunks[2] + chunks[3])                            # one missing
    refused(good[:head] + chunks[0] + chunks[0] + chunks[1] + chunks[2] + chunks[3])    # one twice
    for at in (8, 9, 10, 11, 13, 30, head + 5, len(good) - 3):
        refused(good[:at] + bytes([good[at] ^ 1]) + good[at + 1:])
    refused(b"")
    refused(b"SQLite format 3\x00" + b"\0" * 100)
    out.write_bytes(good)
    sealed.unseal(out, tmp_path / "back", PW)


def test_the_file_cannot_ask_for_a_lot_of_memory_or_disk(tmp_path):
    out = make(tmp_path, b"\0" * (20 * sealed.CHUNK))
    with pytest.raises(sealed.SealError, match="disk space"):
        sealed.unseal(out, tmp_path / "back", PW, max_bytes=5 * sealed.CHUNK)
    assert not (tmp_path / "back").exists()
    raw = bytearray(out.read_bytes())
    raw[9] = 30                                                                         # scrypt with 2**30
    out.write_bytes(raw)
    with pytest.raises(sealed.SealError, match="damaged"):
        sealed.unseal(out, tmp_path / "back", PW)
    raw[8] = 2
    out.write_bytes(raw)
    with pytest.raises(sealed.SealError, match="newer"):
        sealed.unseal(out, tmp_path / "back", PW)
    assert struct.calcsize(">8sBBBB16s7s") == sealed._HEADER.size
