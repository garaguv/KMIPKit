"""More of the common tests (test_common_cases.py): the settings in each place
that takes them, and what a server that says what it saw is needed for."""

from __future__ import annotations

import asyncio
import dataclasses
import time
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import Any

import pytest

import kmipkit
from kmipkit import (
    AsyncPool,
    Attributes,
    Batch,
    Call,
    Client,
    ConnectionFailure,
    DataSource,
    Envelope,
    Id,
    Item,
    KmipError,
    KmipServerError,
    Naming,
    Options,
    Retry,
    Settings,
    transfer,
)
from kmipkit.constants import (
    AsynchronousIndicator,
    CredentialType,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    Encoding,
    EnumerationNames,
    ExtensionNames,
    IdentifierCheck,
    JsonDateTimes,
    JsonNumbers,
    MaskNames,
    ObjectType,
    Operation,
    StructureTypes,
    Tag,
    TagNames,
    TextReading,
    TransferOutcome,
    UnreadableAttributes,
    Version,
    XmlNamespace,
)
from kmipkit.operations import (
    CreateRequest,
    DestroyRequest,
    EncryptRequest,
    GetAttributesRequest,
)
from kmipkit.vendors import Cosmian

from .cases import rows, unhex
from .conftest import Servers

VALUES: dict[str, Any] = {
    "tag_names": TagNames.HEXADECIMAL,
    "enumeration_names": EnumerationNames.HEXADECIMAL,
    "mask_names": MaskNames.NUMBER,
    "extension_names": ExtensionNames.BY_NAME,
    "json_numbers": JsonNumbers.HEXADECIMAL,
    "json_date_times": JsonDateTimes.HEXADECIMAL,
    "structure_types": StructureTypes.WRITTEN,
    "xml_namespace": XmlNamespace.WRITTEN,
    "text_reading": TextReading.STRICT,
    "unreadable_attributes": UnreadableAttributes.KEEP,
    "identifier_check": IdentifierCheck.OFF,
    "keep_unread_answer": 4096,
}


def watch(servers: Servers, how: str) -> int:
    return int(servers._ask(f"watch {how}").removeprefix("watch "))


def to(servers: Servers, port: int, **more: Any) -> Options:
    return Options(
        host="localhost",
        port=port,
        ca_file=servers.ca,
        certificate_file=servers.certificate,
        key_file=servers.key,
        version=Version.V2_1,
        **more,
    )


def usage() -> Attributes:
    return (
        Attributes()
        .add_cryptographic_algorithm(CryptographicAlgorithm.AES)
        .add_cryptographic_length(256)
        .add_cryptographic_usage_mask(
            CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT
        )
    )


def said(given: Settings) -> dict[str, Any]:
    fields = ((field.name, getattr(given, field.name)) for field in dataclasses.fields(given))
    return {name: value for name, value in fields if value not in (0, None)}


def answer_to(send: Callable[[], Any], receipt: Any) -> object:
    return send().get(receipt)


def run(ask: Callable[[], Any]) -> object:
    return asyncio.run(ask())


def came(ask: Callable[[], object]) -> str:
    """What came of a request, in the words of the lines, or what the server says."""
    try:
        ask()
    except KmipServerError as error:
        return error.result_message or ""
    except KmipError as error:
        assert not error.nothing_was_sent
        kept = error.unread_answer
        return "kept" if kept is not None and b"hunter2" in kept.data else "refused"
    return "taken"


@dataclasses.dataclass
class Asked:
    """A request, sent with some settings said in each place that takes them."""

    options: Options
    request: Any
    extensions: list[Item]

    def batch(self, client: Any, given: Settings, *, one_by_one: bool) -> tuple[Batch, Any]:
        batch = client.batch()
        if one_by_one:
            for name, value in said(given).items():
                setattr(batch, name, value)
        else:
            batch.set_settings(given)
        receipt = batch.add(self.request)
        batch.extensions(receipt, self.extensions)
        return batch, receipt

    async def without_waiting(self, given: Settings, *, batch: bool) -> None:
        async with await AsyncPool.connect(self.options, 1) as pool:
            if batch:
                several, receipt = self.batch(pool, given, one_by_one=False)
                (await pool.send_batch(several)).get(receipt)
            else:
                call = Call(extensions=self.extensions, **said(given))
                await pool.send(self.request, call=call)

    def places(self, given: Settings) -> dict[str, str]:
        found = {}
        plain = Call(extensions=self.extensions)
        for place, options in {
            "options": dataclasses.replace(self.options, **said(given)),
            "settings of the options": self.options.with_settings(given),
        }.items():
            with Client(options) as client:
                found[place] = came(partial(client.send, self.request, call=plain))
        with Client(self.options) as client:
            for place, call in {
                "call": Call(extensions=self.extensions, **said(given)),
                "settings of the call": plain.with_settings(given),
            }.items():
                found[place] = came(partial(client.send, self.request, call=call))
            for one_by_one in (True, False):
                batch, receipt = self.batch(client, given, one_by_one=one_by_one)
                sent = partial(client.send_batch, batch)
                found[f"batch, {one_by_one}"] = came(partial(answer_to, sent, receipt))
            client.set_settings(given)
            found["open client"] = came(partial(client.send, self.request, call=plain))
        for in_a_batch in (False, True):
            asked = partial(self.without_waiting, given, batch=in_a_batch)
            found[f"asynchronous, {in_a_batch}"] = came(partial(run, asked))
        return found


def test_common_settings_in_each_place(servers: Servers) -> None:
    create = CreateRequest(
        object_type=ObjectType.SYMMETRIC_KEY, attributes=usage().add_activation_date(7)
    )
    extra = [Item.structure(Cosmian.Tag.CERTIFICATE_ATTRIBUTES)]
    for name, _, how, wanted in rows("settings_in_each_place"):
        echo = how in ("json", "xml")
        options = to(
            servers,
            servers.echo_port if echo else watch(servers, how),
            encoding=Encoding.XML if how == "xml" else Encoding.JSON,
            vendors=["Cosmian KMS"],
        )
        attributes = GetAttributesRequest(unique_identifier="fake-1")
        asked = Asked(options, create, extra) if echo else Asked(options, attributes, [])
        for given in (Settings(**{name: VALUES[name]}), Settings()):
            for place, answer in asked.places(given).items():
                there = unhex(wanted).decode() in answer if echo else answer == wanted
                assert there == bool(said(given)), (name, how, place, answer)


def test_common_client_changed_while_open(servers: Servers) -> None:
    create = CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=usage())
    field = Call(extensions=[Item.structure(Cosmian.Tag.CERTIFICATE_ATTRIBUTES)])
    about = GetAttributesRequest(unique_identifier="fake-1")
    device = Item.structure(
        Tag.CREDENTIAL,
        Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.DEVICE),
        Item.structure(Tag.CREDENTIAL_VALUE, Item.text(Tag.DEVICE_SERIAL_NUMBER, "SN-0042")),
    )
    echo = to(
        servers,
        servers.echo_port,
        encoding=Encoding.JSON,
        extension_names=ExtensionNames.BY_NAME,
    )
    given = to(servers, watch(servers, "given"))

    def changed(open_: Any, sent: Callable[..., str]) -> None:
        assert "SN-0042" not in sent(create, field)
        open_.add_credential(device)
        assert "SN-0042" in sent(create, field)
        assert open_.remove_credential(device)
        assert not open_.remove_credential(device)
        answer = sent(create, field)
        assert "SN-0042" not in answer and "0x540001" in answer
        open_.add_vendor("Cosmian KMS")
        answer = sent(create, field)
        assert "CertificateAttributes" in answer and "0x540001" not in answer

    def reading(open_: Any, sent: Callable[..., str]) -> None:
        assert sent(about) == "refused"
        open_.set_settings(Settings(unreadable_attributes=UnreadableAttributes.KEEP))
        assert sent(about) == "taken"
        open_.set_settings(Settings(unreadable_attributes=UnreadableAttributes.FAIL))
        assert sent(about) == "refused"
        # What a program of 1.x wrote is told what to write now.
        assert not hasattr(open_, "set_unreadable_attributes")
        with pytest.raises(AttributeError, match=r"2\.0\.0 on: write set_settings"):
            open_.set_unreadable_attributes(UnreadableAttributes.KEEP)
        open_.set_settings(Settings(mask_names=MaskNames.NUMBER))
        assert open_.settings().mask_names == MaskNames.NUMBER

    for options, check in ((echo, changed), (given, reading)):
        with Client(options) as client:
            check(client, lambda *asked, c=client: came(partial(c.send, *asked)))
        loop = asyncio.new_event_loop()
        pool = loop.run_until_complete(AsyncPool.connect(options, 1))
        check(
            pool,
            lambda *asked, p=pool, now=loop.run_until_complete: came(lambda: now(p.send(*asked))),
        )
        loop.run_until_complete(pool.aclose())
        loop.close()


def test_common_batch_that_names_by_index() -> None:
    sent = []

    class InMemory:
        def exchange(self, request: bytes) -> bytes:
            sent.append(bytes(request))
            return kmipkit.respond(kmipkit.Handler(), request)[0]

    with Client.over(InMemory(), Version.V2_1) as client:
        batch = client.batch()
        batch.add(DestroyRequest(unique_identifier=Id.index(2)))
        batch.add(EncryptRequest(data=DataSource.index(1)))
        client.send_batch(batch)
    for (written,) in rows("batch_that_names_by_index"):
        assert unhex(written) in sent[0]


def test_common_naming_of_an_item() -> None:
    for name, how, ttlv, text in rows("naming_of_an_item"):
        encoding = Encoding.XML if how == "xml" else Encoding.JSON
        item, wanted = Item.decode(unhex(ttlv)), unhex(text)
        more: dict[str, Any] = {"vendors": ["Cosmian KMS"]} if name == "vendor_names" else {}
        more[name] = True
        naming = Naming(**more)
        if name == "strict_reading":
            with pytest.raises(KmipError):
                Item.decode(wanted, encoding, naming)
            assert Item.decode(wanted, encoding) == item
            continue
        written = item.encode(encoding, naming)
        assert wanted in written, (name, written)
        assert Item.decode(written, encoding, naming) == item
        assert wanted not in item.encode(encoding), name


def test_common_names_of_another_version() -> None:
    for how, ttlv, has, has_not in rows("names_of_another_version"):
        encoding = Encoding.XML if how == "xml" else Encoding.JSON
        item = Item.decode(unhex(ttlv))
        written = item.encode(encoding)
        assert unhex(has) in written, written
        assert unhex(has_not) not in written, written
        assert Item.decode(written, encoding) == item


def test_common_batch_that_may_be_answered_later() -> None:
    ((indicator,),) = rows("batch_that_may_be_answered_later")
    sent = []

    class InMemory:
        def exchange(self, request: bytes) -> bytes:
            sent.append(bytes(request))
            return kmipkit.respond(kmipkit.Handler(), request)[0]

    with Client.over(InMemory(), Version.V2_1) as client:
        for later in (AsynchronousIndicator.MANDATORY, 0):
            batch = Batch(client, asynchronous=later)
            batch.add(DestroyRequest(unique_identifier="key"))
            client.send_batch(batch)
    assert [unhex(indicator) in message for message in sent] == [True, False]


def test_common_retry_as_it_was_said(servers: Servers) -> None:
    for numbers, least in rows("retry_as_it_was_said"):
        attempts, delay, backoff, most = map(int, numbers.split(":"))
        more: dict[str, Any] = {"backoff": backoff} if backoff else {}
        if most:
            more["max_delay_ms"] = most
        retry = Retry(attempts=attempts, delay_ms=delay, **more)

        least_wait = int(least) / 1000
        with Client(to(servers, watch(servers, "loses-2"), retry=retry)) as client:
            started = time.perf_counter()
            client.locate()
            assert least_wait <= time.perf_counter() - started < 20
        closes = to(servers, watch(servers, "closes-2"), connect_retry=retry)
        started = time.perf_counter()
        with Client(closes):
            assert least_wait <= time.perf_counter() - started < 20
    create = CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=usage())
    with Client(to(servers, watch(servers, "loses-1"), retry=Retry(attempts=1))) as client:
        with pytest.raises(ConnectionFailure) as lost:
            client.send(create)
        assert not lost.value.nothing_was_sent
    also = Retry(attempts=1, also=[Operation.CREATE])
    with Client(to(servers, watch(servers, "loses-1"), retry=also)) as client:
        assert client.send(create).unique_identifier
    also = Retry(attempts=1, also=[Operation.ENCRYPT])
    for part in (None, True):
        with Client(to(servers, watch(servers, "loses-1"), retry=also)) as client:
            with pytest.raises(kmipkit.KmipError) as refused:
                client.encrypt("a-key", b"one", init_indicator=part)
            assert isinstance(refused.value, ConnectionFailure) == bool(part)


def test_common_transfer_that_cannot_begin(servers: Servers, tmp_path: Path) -> None:
    source, target = servers.transfer("import")
    keys = ("nothing", "kek-target")
    with (
        Client(to(servers, source)) as old,
        Client(to(servers, target)) as new,
        pytest.raises(kmipkit.ConfigurationError, match="`nothing`") as refused,
    ):
        journal = tmp_path / "old.journal"
        transfer.run(old, new, "old", journal, everything=True, wrapping_key=keys)
    assert not refused.value.nothing_was_sent
    assert servers.holds(target) == 1


def test_an_old_name_says_the_new_one(servers: Servers) -> None:
    with kmipkit.Pool(to(servers, servers.port), 1) as pool:
        for old, now in (("get", r"acquire\(\)"), ("try_get", r"try_acquire\(\)")):
            assert not hasattr(pool, old)
            with pytest.raises(AttributeError, match=now):
                getattr(pool, old)


def test_common_transfer_that_says_nothing(servers: Servers, tmp_path: Path) -> None:
    source, target = servers.transfer("import")
    journal = tmp_path / "old.journal"
    with Client(to(servers, source)) as old, Client(to(servers, target)) as new:
        for both in (False, True):
            with pytest.raises(kmipkit.InvalidArgument) as refused:
                only = ["aes"] if both else None
                transfer.run(old, new, "old", journal, everything=both, only=only)
            assert refused.value.nothing_was_sent
        none = transfer.run(old, new, "old", journal, only=[])
        assert (none.complete, none.objects) == (True, ())
    assert servers.holds(target) == 1


def test_common_transfer_journal_of_an_older_version(servers: Servers, tmp_path: Path) -> None:
    source, target = servers.transfer("import")
    journal = tmp_path / "old.journal"
    older = unhex(rows("transfer_journal_of_an_older_version")[0][0])
    with Client(to(servers, source)) as old, Client(to(servers, target)) as new:

        def run() -> list[TransferOutcome | int]:
            both = ["aes", "aes-old"]
            report = transfer.run(old, new, "old", journal, only=both, allow_clear_material=True)
            return [object.outcome for object in report.objects]

        assert run() == [TransferOutcome.MOVED] * 2
        journal.write_bytes(older)
        assert run() == [TransferOutcome.ALREADY_THERE] * 2
        assert journal.read_bytes() == older


def test_common_envelope_rewrapped_alone(servers: Servers, tmp_path: Path) -> None:
    names = ("plain", "sealed", "second", "opened")
    plain, sealed, second, opened = (tmp_path / name for name in names)
    plain.write_bytes(b"what is sealed")
    with Client(to(servers, servers.envelope())) as client:
        keys = []
        for _ in range(2):
            made = client.create(object_type=ObjectType.SYMMETRIC_KEY, attributes=usage())
            client.activate(unique_identifier=made.unique_identifier)
            keys.append(made.unique_identifier)
        old, new = keys
        with Envelope(old) as envelope, Envelope(new) as other:
            envelope.seal_file(client, plain, sealed, b"a file")
            for file in (second, sealed):
                envelope.rewrap_file(client, sealed, file, new)
                assert Envelope.info_file(file).key == str(new)
                other.open_file(client, file, opened, b"a file")
                assert opened.read_bytes() == b"what is sealed"


def test_a_handler_says_what_it_does_not_do() -> None:
    handler = kmipkit.serve.Handler()
    calls = (
        lambda: handler.on_put(None),  # type: ignore[arg-type]
        lambda: handler.on_notify(None),  # type: ignore[arg-type]
        lambda: handler.on_query(None, Version.V2_1, None),  # type: ignore[arg-type]
        lambda: handler.on_message(Version.V2_1),
        lambda: handler.on_message_extensions(1, [], Version.V2_1),
    )
    for call in calls:
        with pytest.raises(NotImplementedError):
            call()
    with pytest.raises(TypeError, match="Listener"):
        kmipkit.serve.Incoming()
