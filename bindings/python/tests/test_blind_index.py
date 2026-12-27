"""The blind index (docs/blind-index.md): the vectors every language checks,
and its key. With a database: test_sqlalchemy.py."""

from __future__ import annotations

import pytest

import kmipkit._library
from kmipkit import BlindIndex, Client, Envelope, Integrity

from .conftest import Servers
from .test_envelope import REPOSITORY, kms_key, options


def unhex(digits: str) -> bytes:
    return b"" if digits == "-" else bytes.fromhex(digits)


def test_common_blind_index_vectors(servers: Servers) -> None:
    with Client(options(servers)) as client, Envelope(kms_key(client)) as envelope:
        key = b""
        checked = 0
        for line in (REPOSITORY / "docs/blind-index/vectors.txt").read_text().splitlines():
            what, *words = line.split(" ")
            if what == "key":
                key = envelope.seal(client, unhex(words[0]), b"kmipkit blind index key 1")
            elif what != "#":
                value = unhex(words[1])
                with BlindIndex(envelope, client, key, unhex(words[0])) as index:
                    assert index.fingerprint(value) == words[2], line
                    if what == "text":
                        assert index.fingerprint(value.decode()) == words[2], line
                checked += 1
        assert checked == 15


def test_a_new_key_outlives_its_kms_key_and_what_is_no_key_does_not_open(
    servers: Servers,
) -> None:
    with Client(options(servers)) as client:
        old, rotated = kms_key(client), kms_key(client)
        with Envelope(old) as first, Envelope(rotated) as second:
            key = BlindIndex.new_key(first, client)
            index = BlindIndex(first, client, key, b"t.c")
            made = index.fingerprint("a value")
            assert index.fingerprint(None) is None
            with pytest.raises(TypeError):
                index.fingerprint(7)  # type: ignore[call-overload]
            with pytest.raises(ValueError, match="not valid Unicode") as raised:
                index.fingerprint("ES91\ud800")
            # An error of Unicode carries the whole value.
            assert type(raised.value) is ValueError
            assert raised.value.__context__ is None
            index.close()
            with pytest.raises(ValueError, match="closed"):
                index.fingerprint("a value")
            with BlindIndex(second, client, first.rewrap(client, key, rotated), b"t.c") as moved:
                assert moved.fingerprint("a value") == made
            with pytest.raises(Integrity):
                BlindIndex(first, client, first.seal(client, bytes(32), b"t.c"), b"t.c")


def test_an_older_library_says_so(servers: Servers, monkeypatch: pytest.MonkeyPatch) -> None:
    with Client(options(servers)) as client, Envelope(kms_key(client)) as envelope:
        monkeypatch.setattr(kmipkit._library, "_missing", {"1.3.0"})
        with pytest.raises(NotImplementedError, match=r"1\.3\.0"):
            BlindIndex.new_key(envelope, client)
