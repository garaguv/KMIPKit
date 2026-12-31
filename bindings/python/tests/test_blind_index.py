"""The blind index (docs/blind-index.md): the vectors every language checks,
and its key. With a database: test_sqlalchemy.py."""

from __future__ import annotations

from typing import Any

import pytest

from kmipkit import BlindIndex, Client, ConfigurationError, Envelope, Integrity

from .cases import rows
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


def test_common_made_by_an_older_version(servers: Servers) -> None:
    given = options(servers)
    given.port = servers.envelope()
    with Client(given) as client, Envelope("vector-kms-key") as envelope:
        for kind, *words in rows("made_by_an_older_version"):
            column, value, made = map(unhex, words[:3])
            if kind == "value":
                assert envelope.open(client, made, column) == value
                continue
            with BlindIndex(envelope, client, made, column) as index:
                assert index.fingerprint(value) == words[3]
            if kind == "any":
                with pytest.raises(Integrity):
                    BlindIndex.open_bound(envelope, client, made, column)
            else:
                with BlindIndex.open_bound(envelope, client, made, column) as index:
                    assert index.fingerprint(value) == words[3]


def test_common_blind_index_key_of_a_column(servers: Servers) -> None:
    iban, email = b"customers.iban", b"customers.email"
    with Client(options(servers)) as client, Envelope(kms_key(client)) as envelope:

        def made(key: bytes, column: bytes) -> tuple[str | None, str | None]:
            """The fingerprint of `a`, taking any key and only one of the column;
            None if the key is not of it."""
            found: list[str | None] = []
            for opening in (BlindIndex, BlindIndex.open_bound):
                try:
                    with opening(envelope, client, key, column) as index:
                        found.append(index.fingerprint("a"))
                except Integrity:
                    found.append(None)
            return found[0], found[1]

        of_iban = BlindIndex.new_key(envelope, client, iban)
        any_key, bound = made(of_iban, iban)
        assert any_key is not None and any_key == bound
        assert made(of_iban, email) == (None, None)
        of_any = BlindIndex.new_key_for_any_column(envelope, client)
        any_key, bound = made(of_any, iban)
        assert any_key is not None and bound is None
        before, bound = made(of_any, email)
        assert before is not None and bound is None
        of_email = BlindIndex.bind_key(envelope, client, of_any, email)
        assert made(of_email, email) == (before, before)
        assert made(of_email, iban) == (None, None)
        for unnamed in (
            lambda: BlindIndex.new_key(envelope, client, b""),
            lambda: BlindIndex.bind_key(envelope, client, of_any, b""),
            lambda: BlindIndex.open_bound(envelope, client, of_iban, b""),
        ):
            with pytest.raises(ConfigurationError):
                unnamed()
        nothing: Any = None
        with pytest.raises(TypeError, match="new_key_for_any_column"):
            BlindIndex.new_key(envelope, client)
        with pytest.raises(TypeError, match="new_key_for_any_column"):
            BlindIndex.new_key(envelope, client, nothing)
        for context, opens, fingerprint in rows("blind_index_key_of_a_column"):
            sealed = envelope.seal(client, bytes([7]) * 32, unhex(context))
            assert made(sealed, iban) == (
                None if opens == "-" else fingerprint,
                fingerprint if opens == "bound" else None,
            )


def test_a_new_key_outlives_its_kms_key_and_what_is_no_key_does_not_open(
    servers: Servers,
) -> None:
    with Client(options(servers)) as client:
        old, rotated = kms_key(client), kms_key(client)
        with Envelope(old) as first, Envelope(rotated) as second:
            key = BlindIndex.new_key_for_any_column(first, client)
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
