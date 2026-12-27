"""`keep_unread_answer`: the start of an answer that cannot be read, kept in
the error for diagnosis, against the server of the test program that
answers every request with a message that cannot be read
(`kmipkit-test-server --unreadable`)."""

from __future__ import annotations

import asyncio
import dataclasses
import pickle

import pytest

import kmipkit
from kmipkit import (
    AsyncPool,
    Batch,
    Call,
    Client,
    Event,
    InvalidResponse,
    Options,
    Profile,
    Settings,
    UnreadAnswer,
)
from kmipkit.constants import Encoding, Negotiation, Version
from kmipkit.operations import DiscoverVersionsRequest

from .conftest import Servers

# What the server answers, in each encoding.
JSON = (
    b'{"tag":"ResponseMessage","value":[{"tag":"NoSuchTag","type":"TextString","value":"hunter2"}]}'
)
XML = b'<ResponseMessage><NoSuchTag type="TextString" value="hunter2"/></ResponseMessage>'
TTLV = bytes.fromhex("42007B0100000008 42007BFF00000000")


def unreadable(servers: Servers, **changes: object) -> Options:
    """Options of the server that cannot be read: JSON and KMIP 2.1 unless
    `changes` say otherwise."""
    base = Options(
        host="localhost",
        port=servers.unreadable_port,
        ca_file=servers.ca,
        certificate_file=servers.certificate,
        key_file=servers.key,
        timeout_ms=10_000,
        encoding=Encoding.JSON,
        version=Version.V2_1,
    )
    return dataclasses.replace(base, **changes)  # type: ignore[arg-type]


def failure(client: Client, call: Call | None = None) -> InvalidResponse:
    with pytest.raises(InvalidResponse) as failed:
        client.discover_versions(call=call)
    return failed.value


def test_nothing_is_kept_by_default(servers: Servers) -> None:
    with Client(unreadable(servers)) as client:
        error = failure(client)
    assert error.unread_answer is None
    # The hint says how to keep it, with the names of Python.
    assert error.hint is not None
    assert "`keep_unread_answer` in `Options` or `Call`" in error.hint
    assert "`KmipError.unread_answer`" in error.hint
    assert "kmip_" not in error.hint


def test_the_connection_keeps_the_start(servers: Servers) -> None:
    with Client(unreadable(servers, keep_unread_answer=9)) as client:
        answer = failure(client).unread_answer
    assert answer is not None
    assert answer.encoding == Encoding.JSON
    assert answer.data == JSON[:9]
    assert answer.length == len(JSON) == 93
    assert answer.is_truncated
    assert answer.text == JSON[:9].decode() + "\n[truncated: 9 of 93 bytes kept]"
    assert repr(answer) == "UnreadAnswer(encoding=JSON, length=93, kept=9, data=<redacted>)"
    assert str(answer) == repr(answer)


def test_a_call_keeps_more_or_nothing(servers: Servers) -> None:
    with Client(unreadable(servers, keep_unread_answer=9)) as client:
        whole = failure(client, Call(keep_unread_answer=1000)).unread_answer
        assert whole is not None
        assert whole.data == JSON and not whole.is_truncated
        assert whole.text == JSON.decode()
        # Negative: nothing, whatever the connection keeps.
        assert failure(client, Call(keep_unread_answer=0)).unread_answer is None
        # 0 says nothing: the connection's 9 bytes.
        said = failure(client, Call()).unread_answer
        assert said is not None and said.data == JSON[:9]
    # A call keeps it on a connection that does not; more than the most is the most.
    with Client(unreadable(servers)) as client:
        most = failure(client, Call(keep_unread_answer=UnreadAnswer.MAX * 4)).unread_answer
        assert most is not None and most.data == JSON
    assert UnreadAnswer.MAX == 1 << 20


def test_it_is_only_where_it_is_asked_for(servers: Servers) -> None:
    events: list[Event] = []
    with Client(unreadable(servers, keep_unread_answer=1000, trace=events.append)) as client:
        error = failure(client)
    assert error.unread_answer is not None and b"hunter2" in error.unread_answer.data
    assert "hunter2" in error.unread_answer.text
    shown = [str(error), repr(error), error.message, error.hint or "", repr(error.unread_answer)]
    for event in events:
        shown += [event.text, event.message or "", event.error or "", event.hint or ""]
    assert events
    assert not [text for text in shown if "hunter2" in text]
    # A copy of the exception (another process) has it as well.
    copy = pickle.loads(pickle.dumps(error))
    assert copy.unread_answer == error.unread_answer


def test_ttlv_and_xml(servers: Servers) -> None:
    with Client(unreadable(servers, encoding=Encoding.TTLV, keep_unread_answer=1000)) as client:
        ttlv = failure(client).unread_answer
    assert ttlv is not None
    assert ttlv.encoding == Encoding.TTLV
    assert ttlv.data == TTLV and ttlv.length == 16
    assert ttlv.text == "42007B010000000842007BFF00000000"
    with Client(unreadable(servers, encoding=Encoding.XML, keep_unread_answer=1000)) as client:
        xml = failure(client).unread_answer
    assert xml is not None
    assert (xml.encoding, xml.data, xml.length) == (Encoding.XML, XML, 81)


def test_the_raw_send_a_batch_and_the_connect(servers: Servers) -> None:
    with Client(unreadable(servers)) as client:
        with pytest.raises(InvalidResponse) as raw:
            client.send_raw(DiscoverVersionsRequest(), Call(keep_unread_answer=1000))
        assert raw.value.unread_answer is not None
        assert raw.value.unread_answer.data == JSON
        batch = Batch(client, keep_unread_answer=20)
        batch.discover_versions()
        with pytest.raises(InvalidResponse) as batched:
            client.send_batch(batch)
        assert batched.value.unread_answer is not None
        assert batched.value.unread_answer.data == JSON[:20]
    # The agreement on the version, when only a refusal ends it.
    agreeing = unreadable(
        servers, version=None, negotiation=Negotiation.ONLY_REFUSALS, keep_unread_answer=1000
    )
    with pytest.raises(InvalidResponse) as connecting:
        Client(agreeing)
    assert connecting.value.unread_answer is not None
    assert connecting.value.unread_answer.data == JSON


def test_the_asynchronous_pool(servers: Servers) -> None:
    async def run() -> None:
        async with await AsyncPool.connect(unreadable(servers), 1) as pool:
            with pytest.raises(InvalidResponse) as failed:
                await pool.discover_versions(call=Call(keep_unread_answer=1000))
            assert failed.value.unread_answer is not None
            assert failed.value.unread_answer.data == JSON
            with pytest.raises(InvalidResponse) as nothing:
                await pool.discover_versions()
            assert nothing.value.unread_answer is None

    asyncio.run(run())


def test_the_settings_say_it_too(servers: Servers) -> None:
    assert Profile.find("Cosmian KMS", "5.30.0").settings().keep_unread_answer is None
    assert Settings(keep_unread_answer=5).or_(Settings(keep_unread_answer=9)) == Settings(
        keep_unread_answer=5
    )
    assert Call().with_settings(Settings(keep_unread_answer=0)) == Call(keep_unread_answer=0)
    assert unreadable(servers).with_settings(Settings(keep_unread_answer=7)).keep_unread_answer == 7
    with Client(unreadable(servers)) as client:
        assert client.settings().keep_unread_answer is None
        client.set_settings(Settings(keep_unread_answer=12))
        assert client.settings() == Settings(keep_unread_answer=12)
        answer = failure(client).unread_answer
        assert answer is not None and answer.data == JSON[:12]
        # Zero is nothing, and is not one that was not given.
        client.set_settings(Settings(keep_unread_answer=0))
        assert client.settings().keep_unread_answer == 0
        assert failure(client).unread_answer is None
    # Checked as any number of the options is.
    with pytest.raises(TypeError, match=r"Options\.keep_unread_answer"):
        Client(unreadable(servers, keep_unread_answer="all"))
    with (
        pytest.raises(ValueError, match=r"Call\.keep_unread_answer"),
        Client(unreadable(servers)) as client,
    ):
        client.discover_versions(call=Call(keep_unread_answer=2**63))
    with pytest.raises(ValueError, match="cannot be negative"):
        Client(unreadable(servers, keep_unread_answer=-1))


def test_an_error_made_by_hand_has_none() -> None:
    assert kmipkit.KmipError("made here").unread_answer is None
