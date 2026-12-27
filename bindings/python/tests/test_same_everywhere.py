"""What is a mistake in every language is one here: an identifier or data left
out, an object used after its close, a trace that raises
(docs/decisions/0070-the-same-failure-in-every-language.md)."""

from __future__ import annotations

import asyncio
import logging
import sys
from collections.abc import Callable
from typing import Any

import pytest

import kmipkit
from kmipkit import (
    AsyncPool,
    Batch,
    Client,
    ClosedError,
    DataSource,
    Id,
    Item,
    operations,
    structures,
)
from kmipkit.constants import Encoding, Tag, Version


class Keeps:
    """Keeps what is sent, and answers nothing."""

    def __init__(self) -> None:
        self.sent: list[bytes] = []

    def exchange(self, request: bytes) -> bytes:
        self.sent.append(request)
        raise ConnectionResetError("no answer")


def unsent() -> Batch:
    """A batch that is not sent."""
    return Client.over(Keeps(), Version.V2_1).batch()


WITHOUT_ONE: list[Callable[[Any], object]] = [
    lambda on: on.activate(None),
    lambda on: on.destroy(None),
    lambda on: on.revoke(None, structures.RevocationReason(1).to_item()),
    lambda on: on.get(None),
    lambda on: on.get_attributes(None),
    lambda on: on.encrypt(None, b"data"),
    lambda on: on.certify(None),
]


@pytest.mark.parametrize("call", WITHOUT_ONE)
def test_an_identifier_left_out_is_deprecated(call: Callable[[Any], object]) -> None:
    batch = unsent()
    with pytest.warns(DeprecationWarning, match=r"Id\.placeholder\(\)") as told:
        call(batch)
    # The warning is of the line of the program, and the request goes as in 1.3.0.
    assert [warning.filename for warning in told] == [__file__]
    assert len(batch) == 1
    request: Any = batch.requests[0]
    assert request.unique_identifier is None


def test_an_identifier_left_out_is_deprecated_in_a_client_and_a_pool() -> None:
    with pytest.warns(DeprecationWarning, match=r"Id\.placeholder\(\)") as told:
        message = sent(lambda client: client.destroy(None))
    assert [warning.filename for warning in told] == [__file__]
    assert message.find(Tag.UNIQUE_IDENTIFIER) is None

    kept: list[bytes] = []

    class Transport:
        async def exchange(self, request: bytes) -> bytes:
            kept.append(request)
            raise ConnectionResetError("no answer")

    async def main() -> None:
        async with await AsyncPool.over(Transport(), Version.V2_1) as pool:
            await pool.destroy(None)

    with (
        pytest.warns(DeprecationWarning, match=r"Id\.placeholder\(\)") as told,
        pytest.raises(kmipkit.ConnectionFailure),
    ):
        asyncio.run(main())
    assert [warning.filename for warning in told] == [__file__]
    assert Item.decode(kept[0], Encoding.TTLV).find(Tag.UNIQUE_IDENTIFIER) is None


def sent(call: Callable[[Client], object]) -> Item:
    transport = Keeps()
    with (
        Client.over(transport, Version.V2_1) as client,
        pytest.raises(kmipkit.ConnectionFailure),
    ):
        call(client)
    return Item.decode(transport.sent[0], Encoding.TTLV)


def test_an_empty_identifier_is_sent_as_it_is() -> None:
    identifier = sent(lambda client: client.get("")).find(Tag.UNIQUE_IDENTIFIER)
    assert identifier is not None
    assert identifier.value == ""


def test_the_placeholder_is_asked_for() -> None:
    sent(lambda client: client.activate(Id.placeholder()))
    # A request written as such still leaves it to the server.
    sent(lambda client: client.send(operations.ActivateRequest()))


def test_a_certificate_request_has_the_key_in_it() -> None:
    sent(lambda client: client.certify(None, certificate_request_value=b"request"))


@pytest.mark.parametrize("name", ["encrypt", "decrypt", "sign", "mac"])
def test_data_left_out_is_deprecated(name: str) -> None:
    batch = unsent()
    call: Callable[..., object] = getattr(batch, name)
    with pytest.warns(DeprecationWarning, match="None as the data") as told:
        call("key", None)
    assert [warning.filename for warning in told] == [__file__]
    # Any warning of these would be an error (pyproject.toml).
    call("key", b"")
    call("key", DataSource.output_of(0))
    call("key", None, correlation_value=b"part", final_indicator=True)
    assert len(batch) == 4


def test_data_may_be_a_digest_in_its_place() -> None:
    batch = unsent()
    batch.sign("key", None, digested_data=b"digest")
    batch.signature_verify("key", None, b"signature", digested_data=b"digest")
    with pytest.warns(DeprecationWarning, match="None as the data"):
        batch.signature_verify("key", None, b"signature")
    assert len(batch) == 3


def test_a_closed_object_says_so_in_a_class_of_its_own() -> None:
    client = Client.over(Keeps(), Version.V2_1)
    client.close()
    with pytest.raises(ClosedError, match="is closed"):
        client.get("a")
    # What it was before 1.4.0.
    assert issubclass(ClosedError, ValueError)


def test_a_trace_that_raises_is_logged(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    unraisable: list[Any] = []
    monkeypatch.setattr(sys, "unraisablehook", unraisable.append)

    def broken(event: kmipkit.Event) -> None:
        raise OSError("the file is gone")

    transport = Keeps()
    with caplog.at_level(logging.ERROR, "kmipkit"), Client.over(transport, Version.V2_1) as client:
        client.set_trace(broken)
        with pytest.raises(kmipkit.ConnectionFailure):
            client.get("a")
    assert transport.sent
    record = next(r for r in caplog.records if r.message == "a trace failed; the call goes on")
    assert record.exc_info
    assert str(record.exc_info[1]) == "the file is gone"
    assert unraisable
