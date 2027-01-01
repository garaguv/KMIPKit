"""The common tests: one for each case of tests/common/cases.txt, under the same
name in every language (docs/testing.md#the-common-tests). Those that were here
before are in the other files."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import dataclasses
import socket
import threading
import time
import traceback
from collections.abc import Callable
from datetime import UTC, datetime
from functools import partial
from typing import Any

import pytest

import kmipkit
import kmipkit._library
from kmipkit import (
    AsyncPool,
    Attributes,
    Batch,
    Call,
    Client,
    ConnectionFailure,
    Envelope,
    HeaderFields,
    Id,
    InvalidArgument,
    InvalidRequest,
    InvalidResponse,
    Item,
    JwsKey,
    KeyBlock,
    KmipError,
    KmipServerError,
    Name,
    Options,
    Pool,
    ProbeOptions,
    Refuse,
    Refused,
    Retry,
    SecretData,
    Send,
    TlsDetails,
    byok,
    parameters,
    probe,
    tape,
)
from kmipkit.constants import (
    AdjustmentType,
    AlternativeNameType,
    AsynchronousIndicator,
    AttestationType,
    BatchErrorContinuationOption,
    CertificateType,
    Cloud,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    DerivationMethod,
    Encoding,
    EndpointRole,
    EnumerationNames,
    EventKind,
    ExtensionNames,
    InteropFunction,
    JsonDateTimes,
    JsonNumbers,
    KeyFormatType,
    KeyPurpose,
    LinkType,
    MaskNames,
    ObjectType,
    Operation,
    ProbeExit,
    PutFunction,
    QueryFunction,
    ResultReason,
    ResultStatus,
    RevocationReasonCode,
    SecretDataType,
    SplitKeyMethod,
    State,
    Status,
    StructureTypes,
    Tag,
    TagNames,
    TapeFormat,
    TextReading,
    TimeStamp,
    Version,
    WrappingMethod,
    XmlNamespace,
)
from kmipkit.constants import Connection as ConnectionMode
from kmipkit.operations import (
    CreateRequest,
    DestroyRequest,
    DestroyResponse,
    DiscoverVersionsRequest,
    DiscoverVersionsResponse,
    EncryptRequest,
    EncryptResponse,
    GetRequest,
    GetResponse,
    PutRequest,
    QueryRequest,
    QueryResponse,
    RegisterRequest,
    SetEndpointRoleRequest,
    SetEndpointRoleResponse,
)
from kmipkit.structures import (
    Certificate,
    CredentialDevice,
    CredentialUsernameAndPassword,
    KeyInformation,
    KeyWrappingSpecification,
    MessageExtension,
    Nonce,
    RequestBatchItem,
    RequestHeader,
    RequestMessage,
    ResponseBatchItem,
    ResponseHeader,
    ResponseMessage,
    RevocationReason,
    SymmetricKey,
)

from .cases import LIST, rows, unhex


class InMemory:
    """A transport of the program, which keeps the messages it is given."""

    def __init__(self) -> None:
        self.sent: list[Item] = []

    def exchange(self, request: bytes) -> bytes:
        self.sent.append(Item.decode(request))
        return kmipkit.respond(kmipkit.Handler(), request)[0]


def in_memory(version: Version = Version.V2_1) -> tuple[Client, list[Item]]:
    transport = InMemory()
    return Client.over(transport, version), transport.sent


def identifiers(message: Item) -> list[object]:
    """The Unique Identifier of each request of a message."""
    found: list[object] = []
    for each in message.children(Tag.BATCH_ITEM):
        payload = each.child(Tag.REQUEST_PAYLOAD)
        assert payload is not None
        identifier = payload.child(Tag.UNIQUE_IDENTIFIER)
        found.append(None if identifier is None else identifier.value)
    return found


# Items, structures and requests.


MAKE: dict[str, Callable[[str], Item]] = {
    "integer": lambda value: Item.integer(Tag.COMMENT, int(value)),
    "long": lambda value: Item.long_integer(Tag.COMMENT, int(value)),
    "big": lambda value: Item.big_integer(Tag.COMMENT, unhex(value)),
    "number": lambda value: Item.big_integer(Tag.COMMENT, int(value)),
    "enumeration": lambda value: Item.enumeration(Tag.COMMENT, int(value)),
    "boolean": lambda value: Item.boolean(Tag.COMMENT, value == "true"),
    "text": lambda value: Item.text(Tag.COMMENT, unhex(value).decode()),
    "bytes": lambda value: Item.bytes(Tag.COMMENT, unhex(value)),
    "date": lambda value: Item.date_time(Tag.COMMENT, int(value)),
    "interval": lambda value: Item.interval(Tag.COMMENT, int(value)),
    "date-micros": lambda value: Item.date_time_extended(Tag.COMMENT, int(value)),
    "identifier": lambda value: Item.identifier(Tag.COMMENT, unhex(value).decode()),
    "reference": lambda value: Item.reference(Tag.COMMENT, unhex(value).decode()),
    "name-reference": lambda value: Item.name_reference(Tag.COMMENT, unhex(value).decode()),
}


def test_common_item_written_and_read() -> None:
    for kind, value, written in rows("item_written_and_read"):
        assert MAKE[kind](value).encode() == unhex(written), (kind, value)
        read = Item.decode(unhex(written))
        said: Any = read.value
        if isinstance(said, str):
            said = said.encode()
        if isinstance(said, bytes):
            assert said == unhex(value), written
        elif isinstance(said, bool):
            assert said == (value == "true"), written
        else:
            assert said == int(value), written
        assert read.encode() == unhex(written)


def test_common_item_equal_to_another() -> None:
    for kind, value, other_kind, other, said in rows("item_equal_to_another"):
        one, two = MAKE[kind](value), MAKE[other_kind](other)
        assert (one == two) == (said == "equal"), (kind, value, other_kind, other)
        within = [Item.structure(Tag.ATTRIBUTES, each) for each in (one, two)]
        assert (within[0] == within[1]) == (said == "equal"), (kind, value, other_kind, other)


def test_common_item_read_within_limits() -> None:
    def read(data: str, size: str, depth: str, items: str) -> Item:
        return Item.decode(
            unhex(data),
            max_message_size=int(size),
            max_depth=int(depth),
            max_message_items=int(items),
        )

    for *given, said in rows("item_read_within_limits"):
        if said == "read":
            read(*given)
        else:
            with pytest.raises(KmipError, match=said.replace("_", " ")):
                read(*given)


def test_common_item_shown_to_a_person() -> None:
    lines = [unhex(data) for (data,) in rows("item_shown_to_a_person")]
    # An Attributes with 50,000 Data and the item of the first line.
    inside = bytes.fromhex("4200c20800000000") * 50_000 + lines[0]
    many = Item.decode(bytes.fromhex("42012501") + len(inside).to_bytes(4, "big") + inside)
    for item in [many, *map(Item.decode, lines)]:
        assert "hidden" in item.describe()
        for text in (item.describe(), repr(item), str(item)):
            assert "s3cr3t" not in text
    *before, last = many.describe().splitlines()
    assert last == f"... (cut at 1 MiB, {50_002 - len(before)} items not shown whole)"


def test_common_item_of_pkcs11_by_its_name() -> None:
    for name, digits, written, number in rows("item_of_pkcs11_by_its_name"):
        encoding = Encoding.XML if name == "xml" else Encoding.JSON
        text = unhex(digits)
        if number == "refused":
            with pytest.raises(KmipError, match="unknown value"):
                Item.decode(text, encoding)
            continue
        item = Item.decode(text, encoding)
        assert item.encode() == unhex(written), text
        assert number.encode() in item.encode(encoding), text


def test_common_item_text_that_is_no_text() -> None:
    with pytest.raises(ValueError):
        Item.text(Tag.COMMENT, "a\ud800").encode()
    client, sent = in_memory()
    with client, pytest.raises(ValueError):
        client.destroy("a\ud800")
    assert not sent


def test_common_payload_as_an_item() -> None:
    classes: dict[str, Any] = {
        "get-request": GetRequest,
        "encrypt-request": EncryptRequest,
        "get-response": GetResponse,
        "encrypt-response": EncryptResponse,
    }
    version = Version.V2_1
    for name, data in rows("payload_as_an_item"):
        item = Item.decode(unhex(data))
        read = classes[name].from_item(item, version)
        assert read.unique_identifier == "a-key"
        assert read.to_item(version).encode() == unhex(data)
    first = Item.decode(unhex(rows("payload_as_an_item")[0][1]))
    for other in (CreateRequest, GetResponse):
        with pytest.raises(InvalidArgument):
            other.from_item(first, version)
    with pytest.raises(InvalidRequest) as refused:
        GetRequest(unique_identifier=Id.name("a name")).to_item(version)
    assert refused.value.is_not_in_version


def test_common_names_of_the_standard() -> None:
    versions = {"2.0": Version.V2_0, "2.1": Version.V2_1, "3.0": Version.V3_0}
    for of, name, number, *has in rows("names_of_the_standard"):
        written = unhex(name).decode()
        expected = None if number == "-" else int(number, 16)
        if of == "tag":
            assert kmipkit.tag_from_name(written) == expected
            continue
        tag = int(of, 16)
        assert kmipkit.value_from_name(tag, written) == expected
        for shown, version in versions.items():
            if expected is not None:
                there = shown in has[0].split(",")
                assert kmipkit.value_in_version(tag, expected, version) == there
            assert not kmipkit.value_in_version(tag, 0x7777, version)


def test_common_names_in_json_and_xml() -> None:
    for of, number, *expected in rows("names_in_json_and_xml"):
        if of == "list":
            values = [f"{value:x}" for value in kmipkit.values_of(int(number, 16))]
            assert (",".join(values) or "-") == expected[0]
            continue
        value = int(number, 16)
        if of == "tag":
            names = [kmipkit.tag_name(value), kmipkit.tag_wire_name(value)]
        else:
            tag = int(of, 16)
            names = [kmipkit.value_name(tag, value), kmipkit.value_wire_name(tag, value)]
        assert names == [None if each == "-" else unhex(each).decode() for each in expected]
    tags = kmipkit.all_tags()
    assert tags
    assert tags == sorted(set(tags))
    for tag in tags:
        assert kmipkit.tag_from_name(kmipkit.tag_wire_name(tag) or "") == tag
        for value in kmipkit.values_of(tag):
            name = kmipkit.value_wire_name(tag, value)
            assert kmipkit.value_from_name(tag, name or "") == value


def test_common_message_with_its_header() -> None:
    [[request], [response]] = rows("message_with_its_header")
    header = RequestHeader(
        version=Version.V2_1,
        maximum_response_size=4096,
        client_correlation_value="a-call",
        server_correlation_value="a-log",
        asynchronous_indicator=AsynchronousIndicator.OPTIONAL,
        attestation_capable_indicator=True,
        attestation_types=[AttestationType.TPM_QUOTE],
        credentials=[CredentialUsernameAndPassword(username="ana", password="a-word").to_item()],
        batch_error_continuation_option=BatchErrorContinuationOption.CONTINUE,
        batch_order_option=True,
        time_stamp=1_700_000_000,
    )
    batch = RequestBatchItem(
        operation=Operation.DESTROY,
        unique_batch_item_id=b"\x01",
        payload=list(DestroyRequest(unique_identifier="a-key").to_item(Version.V2_1)),
    )
    message = RequestMessage(header=header, batch_items=[batch])
    assert message.to_item().encode() == unhex(request)
    assert "a-word" not in repr(RequestMessage.from_item(message.to_item()))

    answer = ResponseMessage.from_item(Item.decode(unhex(response)))
    said = answer.header
    assert said.version == Version.V2_1
    assert said.time_stamp == 1_700_000_000
    assert said.nonce == Nonce(id=b"\x0a", value=b"\x0b")
    assert said.server_hashed_password == b"\x0c"
    assert "server_hashed_password" not in repr(answer)
    assert list(said.attestation_types) == [AttestationType.TPM_QUOTE]
    assert said.client_correlation_value == "a-call"
    assert said.server_correlation_value == "a-log"
    [result] = answer.batch_items
    assert result.operation == Operation.DESTROY
    assert result.unique_batch_item_id == b"\x01"
    assert result.result_status == ResultStatus.SUCCESS
    assert result.payload is not None
    destroyed = DestroyResponse.from_item(result.payload, said.version)
    assert destroyed.unique_identifier == "a-key"
    assert answer.to_item().encode() == unhex(response)


def test_common_message_as_its_type() -> None:
    types: dict[str, Any] = {
        "request": RequestMessage,
        "response": ResponseMessage,
        "request_header": RequestHeader,
        "response_header": ResponseHeader,
    }
    for name, data, result in rows("message_as_its_type"):
        kind = types[name]
        item = Item.decode(unhex(data))
        if result == "read_only":
            read = ResponseMessage.from_item(item)
            assert read.batch_items[0].result_status == ResultStatus.OPERATION_FAILED
            assert read.batch_items[0].result_reason == 0
            with pytest.raises((KmipError, ValueError), match="Result Reason"):
                read.to_item()
            continue
        if result == "refused":
            with pytest.raises((KmipError, ValueError)):
                kind.from_item(item).to_item()
            continue
        made = kind.from_item(item).to_item()
        expected = unhex(data if result == "same" else result)
        assert made.encode() == expected
        for encoding in (Encoding.JSON, Encoding.XML):
            back = Item.decode(made.encode(encoding), encoding)
            assert kind.from_item(back).to_item().encode() == expected
    with pytest.raises(TypeError, match="result_status"):
        ResponseBatchItem(operation=Operation.DESTROY)  # type: ignore[call-arg]
    with pytest.raises(TypeError, match="time_stamp"):
        ResponseHeader(version=Version.V2_1)  # type: ignore[call-arg]
    wrapper = DestroyRequest(unique_identifier="a-key").to_item(Version.V2_1)
    with pytest.raises((KmipError, ValueError)):
        RequestBatchItem(operation=Operation.DESTROY, payload=[wrapper]).to_item()


def test_common_structure_missing_or_unexpected() -> None:
    for data, tag, what in rows("structure_missing_or_unexpected"):
        with pytest.raises(KmipError) as refused:
            Name.from_item(Item.decode(unhex(data)))
        values = refused.value.values
        assert values is not None
        assert values.tag == int(tag, 16)
        assert (values.missing, values.unexpected) == (what == "missing", what == "unexpected")


def test_common_vendor_attribute_by_its_name() -> None:
    name = ("example", "tier")
    make: dict[str, Callable[[str], Any]] = {
        "text": lambda value: unhex(value).decode(),
        "integer": int,
        "boolean": lambda value: value == "true",
        "date": lambda value: datetime.fromtimestamp(int(value), UTC),
        "bytes": unhex,
        "long": lambda value: Item.long_integer(Tag.ATTRIBUTE_VALUE, int(value)),
    }
    written = {}
    for kind, value, digits in rows("vendor_attribute_by_its_name"):
        written[kind] = unhex(digits)
        if kind == "reference":
            continue
        given = make[kind](value)
        attributes = Attributes().add_vendor_attribute(("other", "tier"), "x")
        no_value = Item.structure(
            Tag.ATTRIBUTE,
            Item.text(Tag.VENDOR_IDENTIFICATION, "example"),
            Item.text(Tag.ATTRIBUTE_NAME, "tier"),
        )
        attributes.add_item(no_value).add_vendor_attribute(name, given)
        assert attributes[2].encode() == unhex(digits)
        assert Item.vendor_attribute(name, given).encode() == unhex(digits)
        read = attributes.vendor_attribute(name)
        assert read is not None and unhex(digits).endswith(read.encode())
        assert attributes.vendor_attribute(("example", "other")) is None
    client, sent = in_memory()
    with client:
        with pytest.raises(KmipError):
            client.create_symmetric_key(
                CryptographicAlgorithm.AES,
                256,
                KeyPurpose.ENCRYPT,
                attributes=Attributes().add_vendor_attribute(name, 365),
            )
        with pytest.raises(KmipError):
            client.get_attributes("key", attribute_references=[name])
        with pytest.raises(KmipError):
            client.delete_attribute("key", name)
    for message, kind in zip(sent, ("integer", "reference", "reference"), strict=True):
        assert written[kind] in message.encode()
    with pytest.raises(ValueError):
        Item.vendor_attribute(name, Item.integer(Tag.COMMENT, 1))


class Canned:
    """A transport of the program that answers always the same."""

    def __init__(self, answer: bytes) -> None:
        self.answer = answer
        self.sent: list[bytes] = []

    def exchange(self, request: bytes) -> bytes:
        self.sent.append(bytes(request))
        return self.answer


def test_common_message_extensions() -> None:
    written = {row[0]: unhex(row[1]) for row in rows("message_extensions")}
    gold = MessageExtension(
        vendor_identification="example",
        criticality_indicator=False,
        vendor_extension=[Item.text(0x540001, "gold")],
    )
    seven = MessageExtension(
        vendor_identification="acme",
        criticality_indicator=True,
        vendor_extension=[Item.integer(0x540002, 7)],
    )
    request = DestroyRequest(unique_identifier="key")
    for kind in ("read", "critical"):
        transport = Canned(written[kind])
        with Client.over(transport, Version.V2_1) as client:
            call = kmipkit.Call(message_extensions=[gold, seven])
            if kind == "read":
                assert client.send(request, call=call).message_extensions == (gold,)
            else:
                with pytest.raises(KmipError):
                    client.send(request, call=call)
            batch = client.batch()
            batch.add(request)
            batch.message_extensions(batch.add(request), [gold, seven])
            # The answer has one item: only what was sent matters.
            with contextlib.suppress(KmipError):
                batch.send()
        assert len(transport.sent) == 2
        for message in transport.sent:
            assert message.endswith(written["request"])
            assert message.count(written["request"]) == 1


def test_common_structure_where_an_item_is_asked() -> None:
    expected = {row[0]: unhex(row[1]) for row in rows("structure_where_an_item_is_asked")}
    specification = KeyWrappingSpecification(
        wrapping_method=WrappingMethod.ENCRYPT,
        encryption_key_information=KeyInformation(unique_identifier="kek"),
    )
    get = GetRequest(
        unique_identifier="a-key",
        key_format_type=KeyFormatType.RAW,
        key_wrapping_specification=specification,
    )
    # What a program reads is the item, as before.
    read = get.key_wrapping_specification
    assert read is not None
    assert read.encode() == specification.to_item().encode()
    reason = RevocationReason(RevocationReasonCode.SUPERSEDED, "old")
    user = CredentialUsernameAndPassword(username="user", password="pass")
    transport = Canned(b"")
    with Client.over(transport, Version.V2_1) as client:
        with contextlib.suppress(KmipError):
            client.send(get)
        with contextlib.suppress(KmipError):
            client.revoke("a-key", reason)
        with contextlib.suppress(KmipError):
            client.retire("a-key", reason, state=State.ACTIVE)
        with contextlib.suppress(KmipError):
            client.add_attribute("a-key", Name("b-key"))
        with contextlib.suppress(KmipError):
            attributes = Attributes(Name("b-key"))
            client.create_aes_key(128, KeyPurpose.ENCRYPT, attributes=attributes)
        with contextlib.suppress(KmipError):
            client.validate(certificates=[Certificate(CertificateType.X_509, b"\1\2")])
        client.add_credential(user)
        with contextlib.suppress(KmipError):
            client.send(get)
    header = expected.pop("credential")
    assert header in transport.sent.pop()
    assert len(transport.sent) == len(expected)
    for message, end in zip(transport.sent, expected.values(), strict=True):
        assert message.endswith(end)
    # In the options too, where what is read is the item, as before.
    options = kmipkit.Options(host="kms.example", credentials=[user])
    assert [each.encode() for each in options.credentials] == [user.to_item().encode()]


def test_common_adjustment_of_each_type() -> None:
    expected = [unhex(row[1]) for row in rows("adjustment_of_each_type")]
    transport = Canned(b"")
    with Client.over(transport, Version.V2_1) as client:
        for amount in expected:
            with contextlib.suppress(KmipError):
                client.adjust_attribute(
                    unique_identifier="a-key",
                    attribute_reference=Item.attribute_reference(Tag.ACTIVATION_DATE),
                    adjustment_type=AdjustmentType.INCREMENT,
                    adjustment_value=Item.decode(amount),
                )
    assert len(transport.sent) == len(expected)
    for message, end in zip(transport.sent, expected, strict=True):
        assert message.endswith(end)


def test_common_structure_that_is_registered() -> None:
    key = SymmetricKey(
        KeyBlock(KeyFormatType.RAW, bytes(range(16)), CryptographicAlgorithm.AES, 128)
    )
    transport = Canned(b"")
    with Client.over(transport, Version.V2_1) as client, contextlib.suppress(KmipError):
        client.register(key)
    assert transport.sent[0].endswith(unhex(rows("structure_that_is_registered")[0][0]))


def test_common_refusal_in_another_version() -> None:
    request = DestroyRequest(unique_identifier="key")
    for kind, data in rows("refusal_in_another_version"):
        with Client.over(Canned(unhex(data)), Version.V2_1) as client:
            batch = client.batch()
            batch.add(request)
            for ask in (partial(client.send, request), batch.send):
                if kind == "done":
                    with pytest.raises(InvalidResponse):
                        ask()
                    continue
                with pytest.raises(kmipkit.ServerError) as refused:
                    ask()
                assert refused.value.result_reason == ResultReason.INVALID_MESSAGE
                assert refused.value.result_message == "it cannot be read"
                assert "it cannot be read" in str(refused.value)
                assert "KMIP 1.4" in str(refused.value)


def test_common_vendor_of_the_program() -> None:
    path = LIST.parents[2] / "vendors" / "example.yaml"
    acme = kmipkit.load_vendor(path)
    assert acme == "Acme KMS" and acme in kmipkit.vendor_products()
    names = kmipkit.Naming(vendors=[acme], vendor_names=True)
    for data, word in rows("vendor_of_the_program"):
        item = Item.decode(unhex(data))
        json = item.encode(Encoding.JSON, names)
        assert word.encode() in json
        assert Item.decode(json, Encoding.JSON, names).encode() == unhex(data)
    whole = path.read_text("utf-8")
    assert kmipkit.load_vendor_text(whole) == acme
    with pytest.raises(InvalidArgument, match="something else"):
        kmipkit.load_vendor_text(whole.replace("name: Rack Position", "name: Rack Place"))
    wrong = whole.replace('"54A001"', '"420001"').replace("8000A002", "00000002")
    with pytest.raises(InvalidArgument) as refused:
        kmipkit.load_vendor_text(wrong)
    assert "420001" in str(refused.value) and "00000002" in str(refused.value)


def test_common_vendor_file_that_is_checked() -> None:
    text = (LIST.parents[2] / "vendors" / "example.yaml").read_text("utf-8")
    text = text.replace("product: Acme KMS", "product: Acme KMS that is checked")
    known = kmipkit.vendor_products()
    kmipkit.validate_vendor(text)
    assert kmipkit.vendor_products() == known
    wrong = text.replace('"54A001"', '"420001"').replace("8000A002", "00000002")
    expected = rows("vendor_file_that_is_checked")
    for check in (kmipkit.validate_vendor, kmipkit.load_vendor_text):
        with pytest.raises(InvalidArgument) as refused:
            check(wrong)
        problems = refused.value.problems
        assert [each.key for each in problems] == [key for key, _ in expected]
        assert all(word in each.message for each, (_, word) in zip(problems, expected, strict=True))
        assert 0 < problems[0].line < problems[1].line
        assert all(each.column > 0 for each in problems)
    with pytest.raises(InvalidArgument) as other:
        Item.decode(b"", Encoding.JSON)
    assert other.value.problems == ()


def test_common_settings_as_a_naming() -> None:
    settings = kmipkit.Settings(
        tag_names=TagNames.HEXADECIMAL,
        enumeration_names=EnumerationNames.HEXADECIMAL,
        mask_names=MaskNames.NUMBER,
        extension_names=ExtensionNames.BY_NAME,
        json_numbers=JsonNumbers.HEXADECIMAL,
        json_date_times=JsonDateTimes.HEXADECIMAL,
        structure_types=StructureTypes.WRITTEN,
        xml_namespace=XmlNamespace.WRITTEN,
        text_reading=TextReading.STRICT,
    )
    names, plain = settings.naming(["Cosmian KMS"]), kmipkit.Settings().naming()
    for data, json, xml in rows("settings_as_a_naming"):
        item = Item.decode(unhex(data))
        assert item.encode(Encoding.JSON, names) == unhex(json)
        assert item.encode(Encoding.XML, names) == unhex(xml)
        assert item.encode(Encoding.JSON, plain) == item.encode(Encoding.JSON)
    username = b'{"tag":"username","type":"TextString","value":"x"}'
    with pytest.raises(InvalidArgument):
        Item.decode(username, Encoding.JSON, names)
    assert Item.decode(username, Encoding.JSON, plain).value == "x"


def test_common_profile_that_is_refused() -> None:
    for text, shown in rows("profile_that_is_refused"):
        with pytest.raises(InvalidArgument) as refused:
            kmipkit.Profile.load_text(unhex(text).decode())
        message = str(refused.value)
        assert shown in message
        assert not any(c in message for c in "\n\x1b\u2028")


def test_common_request_with_an_empty_identifier() -> None:
    client, sent = in_memory()
    batch = client.batch()
    batch.add(DestroyRequest(unique_identifier=""))
    batch.add(DestroyRequest())
    with client:
        batch.send()
    assert identifiers(sent[0]) == ["", None]


def test_common_request_with_an_empty_text() -> None:
    client, sent = in_memory()
    with client:
        for call in (Call(client_correlation_value=""), Call()):
            with pytest.raises(KmipServerError):
                client.destroy("a-key", call=call)
    values = []
    for message in sent:
        header = message.child(Tag.REQUEST_HEADER)
        assert header is not None
        found = header.child(Tag.CLIENT_CORRELATION_VALUE)
        values.append(None if found is None else found.value)
    assert values == ["", None]


def test_common_request_with_limits_of_zero() -> None:
    client, sent = in_memory()
    size = HeaderFields(maximum_response_size=0)
    with client:
        for call in (Call(header_fields=size), Call(exchange_timeout=0)):
            with pytest.raises(ValueError):
                client.destroy("a-key", call=call)
    assert not sent


def test_common_request_of_re_provision() -> None:
    client, sent = in_memory()
    certificate = Certificate(CertificateType.X_509, b"der").to_item()
    with client, pytest.raises(KmipServerError):
        client.re_provision(certificate=certificate)
    operation = sent[0].find(Tag.OPERATION)
    assert operation is not None and operation.value == Operation.RE_PROVISION
    assert sent[0].find(Tag.CERTIFICATE) == certificate


def test_common_helpers_take_a_reference() -> None:
    wrapping_key = unhex(rows("helpers_take_a_reference")[0][0])
    key = Id.reference("k1")
    reason = RevocationReason(RevocationReasonCode.SUPERSEDED).to_item()
    envelope = Envelope(key)
    assert envelope.key == key
    helpers: list[Callable[[Client], object]] = [
        lambda client: client.retire(key, reason),
        lambda client: byok.wrap(client, key, Cloud.AWS, wrapping_key),
        lambda client: JwsKey(client, key),
        lambda client: envelope.seal(client, b"data", b"context"),
    ]
    for helper in helpers:
        client, sent = in_memory(Version.V3_0)
        with client, pytest.raises(KmipServerError):
            helper(client)
        assert sent[0].find(Tag.UNIQUE_IDENTIFIER) == Item.reference(Tag.UNIQUE_IDENTIFIER, "k1")


def test_common_attribute_reference_of_a_tag() -> None:
    standard, vendors = (unhex(row[0]) for row in rows("attribute_reference_of_a_tag"))
    assert Item.attribute_reference(Tag.STATE).encode() == standard
    assert Item.attribute_reference(("example", "tier")).encode() == vendors
    with pytest.raises(ValueError, match="is not a tag"):
        Item.attribute_reference(0x12)


def test_common_link_to_a_name() -> None:
    kind = LinkType.REPLACEMENT_OBJECT_LINK
    named = Item.link(kind, Id.name("new-key"), Version.V3_0)
    assert named.encode() == unhex(rows("link_to_a_name")[0][0])
    assert named.linked_id() == Id.name("new-key")
    assert named.as_link() == (kind, "new-key")
    assert Item.link(kind, "new-key", Version.V2_1).linked_id() == "new-key"
    assert Item.text(Tag.NAME, "new-key").linked_id() is None
    with pytest.raises(ValueError):
        Item.link(kind, Id.name("new-key"), Version.V2_1)


def test_common_object_type_of_an_item() -> None:
    assert Item.structure(Tag.SYMMETRIC_KEY).object_type() == ObjectType.SYMMETRIC_KEY
    assert Item.text(Tag.NAME, "a-key").object_type() is None


def test_common_header_fields_over_others() -> None:
    first = HeaderFields(maximum_response_size=4096, time_stamp=TimeStamp.NOW)
    others = HeaderFields(
        maximum_response_size=512,
        attestation_capable=True,
        attestation_types=[AttestationType.TPM_QUOTE],
        server_correlation_value="srv-1",
        time_stamp=TimeStamp.AT,
        time_stamp_at=7,
    )
    assert first.or_(others) == dataclasses.replace(
        others, maximum_response_size=4096, time_stamp=TimeStamp.NOW, time_stamp_at=0
    )
    assert HeaderFields().or_(first) == first


def test_common_request_with_a_zero_in_a_text() -> None:
    client, sent = in_memory()
    text = "a\0b"
    with client:
        for send in (
            lambda: client.destroy(text),
            lambda: client.destroy("a-key", call=Call(client_correlation_value=text)),
            lambda: client.add_attribute(
                "a-key", Item.link(LinkType.REPLACEMENT_OBJECT_LINK, text, Version.V2_1)
            ),
        ):
            with pytest.raises(ValueError):
                send()
    assert not sent


def test_common_secrets_are_not_shown() -> None:
    secret = b"hunter2"
    password = CredentialUsernameAndPassword(username="ana", password="hunter2")
    block = KeyBlock(key_format_type=KeyFormatType.OPAQUE, key_material=secret)
    held = SecretData(SecretDataType.PASSWORD, block)
    request = RegisterRequest(object_type=ObjectType.SECRET_DATA, object=held.to_item())
    options = Options(host="localhost", port=1, credentials=[password.to_item()])
    client, _ = in_memory()
    with client:
        client.add_credential(password.to_item())
        texts = [client.preview_request(request)]
        shown = [
            password,
            password.to_item(),
            block,
            held,
            held.to_item(),
            request,
            options,
            client,
        ]
        texts += [form(each) for each in shown for form in (repr, str)]
    for text in texts:
        for each in ("hunter2", secret.hex(), base64.b64encode(secret).decode().rstrip("=")):
            assert each.lower() not in text.lower(), text


def _ready_to_use(name: str, args: list[str]) -> str:
    """What a line asks for: its parameters in TTLV, or the value of its algorithm."""

    def argument(at: int, text: str) -> Any:
        if text in ("true", "false"):
            return text == "true"
        if (name == "rsa_oaep" and at == 2) or (name.endswith("_dsa") and at == 1):
            return unhex(text)
        return None if text == "-" else int(text)

    given = [argument(at, text) for at, text in enumerate(args)]
    made: Any
    if name == "ml_dsa_algorithm":
        made = parameters.ml_dsa_algorithm(given[0], pre_hash=given[1])
    elif name == "slh_dsa_algorithm":
        made = parameters.slh_dsa_algorithm(
            given[0], shake=given[1], fast=given[2], pre_hash=given[3]
        )
    else:
        made = getattr(parameters, name)(*given)
    if isinstance(made, int):
        return str(int(made))
    encoded: bytes = made.to_item().encode()
    return encoded.hex()


def test_common_parameters_ready_to_use() -> None:
    for name, *args, expected in rows("parameters_ready_to_use"):
        if expected == "refused":
            with pytest.raises(kmipkit.InvalidRequest):
                _ready_to_use(name, args)
        else:
            assert _ready_to_use(name, args) == expected, (name, args)
    with pytest.raises(kmipkit.InvalidArgument):
        parameters.hmac(0)
    with pytest.raises(TypeError):
        parameters.aes_gcm(1)  # type: ignore[arg-type]


def test_common_parameters_in_a_request() -> None:
    for version, name, expected in rows("parameters_in_a_request"):
        client, sent = in_memory(Version[f"V{version.replace('.', '_')}"])
        with client, pytest.raises(kmipkit.KmipError) as failed:
            if name == "aes_gcm":
                gcm = parameters.aes_gcm(random_iv=True)
                client.encrypt("key-1", b"hello", cryptographic_parameters=gcm.to_item())
            else:
                context = b"payments" if name == "ml_dsa" else b""
                ml_dsa = parameters.ml_dsa(CryptographicAlgorithm.ML_DSA_65, context)
                client.sign("key-1", b"hello", cryptographic_parameters=ml_dsa.to_item())
        refused = expected == "refused"
        assert isinstance(failed.value, kmipkit.InvalidRequest) == refused, failed.value
        assert len(sent) == (0 if refused else 1), (version, name)
        for message in sent:
            item: Item | None = message
            for tag in (Tag.BATCH_ITEM, Tag.REQUEST_PAYLOAD, Tag.CRYPTOGRAPHIC_PARAMETERS):
                assert item is not None
                item = item.child(tag)
            assert item is not None
            assert item.encode() == unhex(expected)


def _make_the_key(client: Client, kind: str, args: list[str]) -> None:
    given = [0 if text == "-" else int(text) for text in args]
    if kind == "register":
        block = KeyBlock(KeyFormatType.RAW, bytes(16), CryptographicAlgorithm.AES, 128)
        client.register(SymmetricKey(block).to_item(), active=True)
    elif kind == "aes_key":
        client.create_aes_key(*given, active=True)
    elif kind == "symmetric_key":
        client.create_symmetric_key(*given, active=True)
    elif kind == "algorithm":
        client.create_key_pair(*given, active=True)
    elif kind == "hmac_key":
        client.create_hmac_key(*given, active=True)
    elif kind == "rsa":
        client.create_rsa_key_pair(*given, active=True)
    elif kind == "ec":
        client.create_ec_key_pair(*given, active=True)
    else:
        client.create_key_pair_of(*given, active=True)


def test_common_keys_made_for_one_thing() -> None:
    for version, kind, *args, expected in rows("keys_made_for_one_thing"):
        client, sent = in_memory(Version[f"V{version.replace('.', '_')}"])
        with client, pytest.raises(kmipkit.KmipError) as failed:
            _make_the_key(client, kind, args)
        refused = expected == "refused"
        assert isinstance(failed.value, kmipkit.InvalidRequest) == refused, (kind, args)
        assert len(sent) == (0 if refused else 1), (kind, args)
        for message in sent:
            item = message.child(Tag.BATCH_ITEM)
            payload = None if item is None else item.child(Tag.REQUEST_PAYLOAD)
            assert payload is not None
            # Its date, which has to be of one hour ago, is a 0 in the line.
            before, date, after = payload.encode().hex().partition("4200010900000008")
            assert 3599 <= time.time() - int(after[:16], 16) < 3660
            assert before + date + "0" * 16 + after[16:] == expected, (kind, args)


def _register_the_line(client: Client, row: list[str]) -> None:
    kind, algorithm, mask, secret, digits, *_ = row
    usage, data = int(mask), bytes.fromhex(digits.strip("-"))
    if kind == "symmetric_key":
        client.register_symmetric_key(int(algorithm), data, usage)
    elif kind == "private_key":
        passphrase = None if secret == "-" else bytes.fromhex(secret).decode()
        client.register_private_key(data, usage, passphrase=passphrase)
    elif kind == "public_key":
        client.register_public_key(data, usage)
    else:
        client.register_certificate(data, usage)


def test_common_keys_and_certificates_registered() -> None:
    errors = {"unreadable": kmipkit.ConfigurationError, "refused": kmipkit.InvalidRequest}
    for row in rows("keys_and_certificates_registered"):
        client, sent = in_memory()
        with client, pytest.raises(kmipkit.KmipError) as failed:
            _register_the_line(client, list(row))
        assert "another" not in str(failed.value)
        if row[5] in errors:
            assert isinstance(failed.value, errors[row[5]]), row
            assert not sent, row
            continue
        item = sent[0].child(Tag.BATCH_ITEM)
        payload = None if item is None else item.child(Tag.REQUEST_PAYLOAD)
        assert payload is not None
        assert payload.encode().hex() == row[5], row


def test_common_objects_as_files() -> None:
    for written, der, pem in rows("objects_as_files"):
        item = Item.decode(bytes.fromhex(written))
        if der == "unreadable":
            for read in (item.to_der, item.to_pem):
                with pytest.raises(kmipkit.ConfigurationError, match=pem):
                    read()
        else:
            assert item.to_der().hex() == der
            assert item.to_pem().encode().hex() == pem


def test_common_usage_and_date_said_again() -> None:
    client, sent = in_memory()
    mask = CryptographicUsageMask
    said = Attributes().add_usage(mask.ENCRYPT).add_date_time(Tag.ACTIVATION_DATE, 1000)
    signs = Attributes().add_usage(mask.SIGN | mask.CERTIFICATE_SIGN)
    dates = Attributes().add_date_time(Tag.ACTIVATION_DATE, 1000)
    dates.add_date_time(Tag.ACTIVATION_DATE, 2000)
    with client:
        with pytest.raises(kmipkit.KmipError):
            client.create_aes_key(256, KeyPurpose.ENCRYPT, active=True, attributes=said)
        with pytest.raises(kmipkit.KmipError):
            client.create_rsa_key_pair(3072, KeyPurpose.SIGN, private_key_attributes=signs)
        with pytest.raises(kmipkit.KmipError):
            client.locate(attributes=dates)
        batch = client.batch()
        both = Attributes().add_usage(mask.SIGN | mask.VERIFY)
        batch.create_rsa_key_pair(3072, KeyPurpose.SIGN, common_attributes=both)
        batch.send()

    def values(at: int, attributes: int, tag: int) -> list[Any]:
        item: Item | None = sent[at]
        for inside in (Tag.BATCH_ITEM, Tag.REQUEST_PAYLOAD, attributes):
            assert item is not None
            item = item.child(inside)
        assert item is not None
        return [each.value for each in item.children(tag)]

    assert values(0, Tag.ATTRIBUTES, Tag.CRYPTOGRAPHIC_USAGE_MASK) == [4]
    assert values(0, Tag.ATTRIBUTES, Tag.ACTIVATION_DATE) == [1000]
    assert values(1, Tag.PRIVATE_KEY_ATTRIBUTES, Tag.CRYPTOGRAPHIC_USAGE_MASK) == [4097]
    assert values(1, Tag.PUBLIC_KEY_ATTRIBUTES, Tag.CRYPTOGRAPHIC_USAGE_MASK) == [2]
    assert values(2, Tag.ATTRIBUTES, Tag.ACTIVATION_DATE) == [1000, 2000]
    assert values(3, Tag.COMMON_ATTRIBUTES, Tag.CRYPTOGRAPHIC_USAGE_MASK) == [3]
    item = sent[3].child(Tag.BATCH_ITEM)
    payload = None if item is None else item.child(Tag.REQUEST_PAYLOAD)
    assert payload is not None
    assert payload.child(Tag.PRIVATE_KEY_ATTRIBUTES) is None
    assert payload.child(Tag.PUBLIC_KEY_ATTRIBUTES) is None


# Functions of the program.


def test_common_hook_that_throws() -> None:
    def hook(message: Item) -> Any:
        raise OSError("the hook fails")

    client, sent = in_memory()
    with client:
        client.set_request_hook(hook)
        with pytest.raises(Refused):
            client.destroy("a-key")
    assert not sent


@pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")
def test_common_trace_that_throws() -> None:
    def trace(event: kmipkit.Event) -> None:
        raise OSError("the trace fails")

    client, sent = in_memory()
    with client:
        client.set_trace(trace)
        client.discover_versions()
    assert len(sent) == 1


def test_common_transport_that_throws() -> None:
    class Gone:
        def exchange(self, request: bytes) -> bytes:
            raise OSError("the tunnel is gone")

    client = Client.over(Gone(), Version.V2_1)
    with client, pytest.raises(ConnectionFailure) as failed:
        client.discover_versions()
    assert "the tunnel is gone" in "".join(traceback.format_exception(None, failed.value, None))


GONE = "the tunnel is gone"


def failure_of(kind: str) -> KmipError:
    return {
        "timeout": kmipkit.TimeoutFailure,
        "tls": kmipkit.TlsError,
        "http": kmipkit.HttpError,
        "invalid_response": InvalidResponse,
        "connection": ConnectionFailure,
    }[kind](GONE)


@pytest.mark.parametrize(
    ("kind", "error"),
    [
        (row[0], error)
        for row in rows("transport_that_says_its_error")
        for error in (
            [TimeoutError(GONE), TimeoutError(GONE)]
            if row[1:] == ["platform"]
            else [failure_of(row[0])]
        )
    ],
)
def test_common_transport_that_says_its_error(kind: str, error: Exception) -> None:
    class Gone:
        def exchange(self, request: bytes) -> bytes:
            raise error

    class AsyncGone:
        async def exchange(self, request: bytes) -> bytes:
            raise error

    async def main() -> None:
        async with await AsyncPool.over(AsyncGone(), Version.V2_1) as pool:
            await pool.discover_versions()

    with Client.over(Gone(), Version.V2_1) as client, pytest.raises(KmipError) as failed:
        client.discover_versions()
    with pytest.raises(KmipError) as failed_too:
        asyncio.run(main())
    for said in (failed.value, failed_too.value):
        assert type(said) is type(failure_of(kind))
        assert GONE in f"{said.message} {said.detail}"


def test_common_retry_without_a_wait() -> None:
    kinds: list[int] = []
    retry = Retry(attempts=3, delay=60, max_delay=0)
    started = time.monotonic()
    with pytest.raises(ConnectionFailure):
        Client(
            Options(
                host="127.0.0.1",
                port=1,
                connect_retry=retry,
                trace=lambda event: kinds.append(event.kind),
            )
        )
    assert kinds.count(EventKind.RETRYING) == 3
    assert time.monotonic() - started < 30
    never = Retry(attempts=0, delay=0, backoff=2, max_delay=30)
    with pytest.raises(ConnectionFailure):
        Client(
            Options(
                host="127.0.0.1",
                port=1,
                connect_retry=never,
                trace=lambda event: kinds.append(event.kind),
            )
        )
    assert kinds.count(EventKind.RETRYING) == 3


def test_common_tls_suite_that_openssl_does_not_have() -> None:
    good = "TLS_AES_256_GCM_SHA384"
    with pytest.raises(kmipkit.ConfigurationError, match="TLS_AES_256_GCM_SHA348") as refused:
        Options(cipher_suites=f"{good}:TLS_AES_256_GCM_SHA348").check_tls()
    assert refused.value.values is not None
    assert refused.value.values.setting == "cipher_suites"
    Options(cipher_suites=good).check_tls()


def test_common_nobody_listens() -> None:
    with pytest.raises(ConnectionFailure) as failed:
        Client(Options(host="127.0.0.1", port=1))
    assert failed.value.nothing_was_sent


def test_common_unread_answer_says_its_encoding() -> None:
    class NoKmip(Canned):
        encoding = Encoding.JSON

    with Client.over(NoKmip(b"{}"), Version.V2_1) as client:
        for kept in (None, 1):
            with pytest.raises(InvalidResponse) as unread:
                client.discover_versions(call=Call(keep_unread_answer=kept))
            assert unread.value.unread_encoding == Encoding.JSON
            assert (unread.value.unread_answer is None) == (kept is None)
        for keeps in (1, 0):
            client.set_settings(kmipkit.Settings(keep_unread_answer=keeps))
            assert client.settings().keep_unread_answer == keeps
            client.set_settings(client.settings())
    with pytest.raises(ConnectionFailure) as nobody_there:
        Client(Options(host="127.0.0.1", port=1))
    assert nobody_there.value.unread_encoding is None


def test_common_tls_details_of_one_connection() -> None:
    of = [TlsDetails("TLSv1.2", "one", "one"), TlsDetails("TLSv1.3", "two", "two")]

    class Renewed(InMemory):
        @property
        def tls_details(self) -> TlsDetails:
            return next(asked)

    asked = iter(of)
    with Client.over(Renewed(), Version.V2_1) as client:
        assert [client.tls_details, client.tls_details] == of


def test_common_refusal_says_how_it_was_sent() -> None:
    class RefusesInJson(Canned):
        encoding = Encoding.JSON

    answer = unhex(rows("refusal_says_how_it_was_sent")[0][0])
    with (
        Client.over(RefusesInJson(answer), Version.V2_1) as client,
        pytest.raises(KmipServerError) as refused,
    ):
        client.get("nothing", call=Call(mask_names=MaskNames.NUMBER))
    assert refused.value.sent == kmipkit.Sent(
        operation=Operation.GET,
        encoding=Encoding.JSON,
        settings=kmipkit.Settings(mask_names=MaskNames.NUMBER),
        profile=None,
    )
    with pytest.raises(ConnectionFailure) as nobody_there:
        Client(Options(host="127.0.0.1", port=1))
    assert nobody_there.value.sent is None


def test_common_error_with_a_long_identifier() -> None:
    for length, answer in rows("error_with_a_long_identifier"):
        with (
            Client.over(Canned(unhex(answer)), Version.V2_1) as client,
            pytest.raises(InvalidResponse) as failed,
        ):
            client.destroy("key")
        values, said = failed.value.values, failed.value.message
        assert values is not None and values.answered_identifier == "k" * int(length)
        assert "k" * 128 in said and "k" * 129 not in said
        assert ("of 300 characters" in said) == (int(length) > 128)


# Batches.


def test_common_batch_setting_taken_back() -> None:
    client, sent = in_memory()
    batch = Batch(
        client,
        error_continuation=BatchErrorContinuationOption.CONTINUE,
        client_correlation_value="first",
        any_order=True,
    )
    batch.destroy("a-key")
    with client:
        client.set_request_hook(lambda message: Refuse("not now"))
        with pytest.raises(Refused) as refused:
            batch.send()
        assert refused.value.nothing_was_sent and not sent
        client.set_request_hook(None)
        batch.error_continuation = 0
        batch.client_correlation_value = None
        batch.any_order = False
        batch.send()
    for tag in (
        Tag.CLIENT_CORRELATION_VALUE,
        Tag.BATCH_ERROR_CONTINUATION_OPTION,
        Tag.BATCH_ORDER_OPTION,
    ):
        assert sent[0].find(tag) is None


def test_common_batch_answer_that_cannot_be_read() -> None:
    def operation(kind: int) -> bytes:
        return bytes([0x42, 0, 0x5C, kind, 0, 0, 0, 4, 0, 0, 0, Operation.DISCOVER_VERSIONS])

    class Changed(InMemory):
        def exchange(self, request: bytes) -> bytes:
            # Each Operation of the answer of Query comes after the two of the batch items.
            return super().exchange(request).replace(operation(5), operation(2), 1)

    with Client.over(Changed(), Version.V2_1) as client:
        batch = client.batch()
        asked = batch.add(QueryRequest(query_functions=[QueryFunction.QUERY_OPERATIONS]))
        versions = batch.discover_versions()
        results = batch.send()
    with pytest.raises(InvalidResponse):
        results.get(asked)
    payload = results.payload(asked)
    assert payload is not None and payload.child(Tag.OPERATION) is not None
    results.get(versions)


def test_common_batch_with_the_request_as_it_was_added() -> None:
    client, sent = in_memory()
    batch = client.batch()
    request = DestroyRequest(unique_identifier="first")
    batch.add(request)
    request.unique_identifier = "second"
    batch.add(request)
    with client:
        batch.send()
    assert identifiers(sent[0]) == ["first", "second"]


def test_common_batch_with_the_receipt_of_another() -> None:
    client, _ = in_memory()
    one, other = client.batch(), client.batch()
    receipt = one.discover_versions()
    other.discover_versions()
    with client:
        one.send()
        results = other.send()
    with pytest.raises((InvalidArgument, ValueError)):
        results.get(receipt)


def test_common_batch_is_sent_once() -> None:
    client, sent = in_memory()
    batch = client.batch()
    receipt = batch.discover_versions()
    with client:
        batch.send()
        with pytest.raises(InvalidRequest):
            batch.send()
        with pytest.raises(InvalidRequest):
            batch.extensions(receipt, [])
    assert len(sent) == 1


def test_common_batch_that_is_empty() -> None:
    client, sent = in_memory()
    with client, pytest.raises((KmipError, ValueError)):
        client.batch().send()
    assert not sent


# Pools.


def nobody() -> Options:
    return Options(host="127.0.0.1", port=1, version=Version.V2_1)


def test_common_pool_of_size_zero() -> None:
    with pytest.raises(InvalidArgument):
        Pool(nobody(), 0)

    async def asynchronous() -> None:
        with pytest.raises(InvalidArgument):
            await AsyncPool.connect(nobody(), 0)

    asyncio.run(asynchronous())


def test_common_pool_counts_after_closing() -> None:
    pool = Pool(nobody(), 3)

    async def asynchronous() -> AsyncPool:
        class Unused:
            async def exchange(self, request: bytes) -> bytes:
                raise OSError("nothing is asked")

        other = await AsyncPool.over(Unused(), Version.V2_1)
        assert other.size == 1
        await other.aclose()
        return other

    assert pool.size == 3
    pool.close()
    other = asyncio.run(asynchronous())
    assert (pool.size, pool.idle, pool.in_use) == (3, 0, 0)
    assert (other.size, other.idle, other.in_use, other.in_flight) == (1, 0, 0, 0)


def test_common_credentials_in_their_order() -> None:
    device = CredentialDevice(device_serial_number="serial-1").to_item()
    options = dataclasses.replace(nobody(), username="ana", credentials=[device])
    with Pool(options, 1) as pool:
        shown = pool.preview_request(GetRequest(unique_identifier="a-key"))
    assert 0 < shown.index("UsernameAndPassword") < shown.index("Device")


def test_common_pool_checks_without_a_connection() -> None:
    with Pool(nobody(), 1) as pool:
        request = GetRequest(unique_identifier="a-key")
        pool.validate_request(request)
        assert "a-key" in pool.preview_request(request)
        assert (pool.in_use, pool.idle) == (0, 0)


def test_common_async_pool_says_its_version() -> None:
    asked: list[bytes] = []

    class Counts:
        async def exchange(self, request: bytes) -> bytes:
            asked.append(request)
            raise OSError("nothing is asked")

    async def main() -> None:
        async with await AsyncPool.over(Counts(), Version.V2_0) as pool:
            assert pool.version == Version.V2_0

    asyncio.run(main())
    assert not asked


class Told:
    """A transport of the program that answers when it is told to."""

    exchange_timeout: float = 0
    pool_wait: float | None = None

    def __init__(self) -> None:
        self.asked = asyncio.Semaphore(0)
        self.answers = asyncio.Semaphore(0)

    async def exchange(self, request: bytes) -> bytes:
        self.asked.release()
        await self.answers.acquire()
        return kmipkit.respond(kmipkit.Handler(), request)[0]


@pytest.mark.parametrize("waits", [False, True])
def test_common_async_pool_closed_at_once(waits: bool) -> None:
    async def main() -> None:
        told = Told()
        pool = await AsyncPool.over(told, Version.V2_1)
        first = asyncio.create_task(pool.discover_versions())
        await told.asked.acquire()
        second = asyncio.create_task(pool.discover_versions())
        while pool.in_flight < 2:
            await asyncio.sleep(0)
        closing = asyncio.create_task(pool.aclose()) if waits else None
        if not waits:
            pool.close_now()
        while not pool.closed:
            await asyncio.sleep(0)
        with pytest.raises(kmipkit.ClosedError):
            await pool.discover_versions()
        if not waits:
            with pytest.raises(kmipkit.ConfigurationError) as refused:
                await second
            assert refused.value.nothing_was_sent
        assert not first.done() and (closing is None or not closing.done())
        told.answers.release()
        told.answers.release()
        await first
        if closing is not None:
            await second
            await closing
        await pool.aclose()
        pool = await AsyncPool.over(Told(), Version.V2_1)
        client = await pool.acquire()
        pool.close_now()
        assert client.closed
        with pytest.raises(kmipkit.ClosedError):
            await client.discover_versions()
        await pool.aclose()

    asyncio.run(main())


def test_common_async_pool_closed_by_its_hook() -> None:
    async def main() -> None:
        pool = await AsyncPool.over(Told(), Version.V2_1)

        def closes(_: Any) -> Send:
            pool.close_now()
            return Send()

        pool.set_request_hook(closes)
        await pool.validate_request(QueryRequest())
        assert pool.closed
        await pool.aclose()

        for lent in (False, True):
            pool = await AsyncPool.over(Told(), Version.V2_1)
            on = await pool.acquire() if lent else pool
            asked, told = threading.Event(), threading.Event()

            def waits(_: Any, asked: Any = asked, told: Any = told) -> Send:
                asked.set()
                assert told.wait(30)
                return Send()

            on.set_request_hook(waits)
            request = QueryRequest()
            check = asyncio.create_task(
                asyncio.to_thread(asyncio.run, on.validate_request(request))
            )
            await asyncio.to_thread(asked.wait, 30)
            started = time.monotonic()
            pool.close_now()
            assert time.monotonic() - started < 20
            assert pool.closed and on.closed and not check.done()
            told.set()
            await check
            await pool.aclose()

    asyncio.run(main())


def test_common_async_pool_opening_that_is_ended() -> None:
    async def main(port: int) -> None:
        silent = Options(host="127.0.0.1", port=port, timeout=60, connect_timeout=60)
        opening = asyncio.create_task(AsyncPool.connect(silent, 1))
        await asyncio.sleep(0.2)
        opening.cancel()
        with pytest.raises(asyncio.CancelledError):
            await opening

    # Its end waits for the thread that was opening it.
    started = time.monotonic()
    with socket.create_server(("127.0.0.1", 0)) as listening:
        asyncio.run(main(listening.getsockname()[1]))
    assert time.monotonic() - started < 20


def test_an_encoding_that_is_not_known() -> None:
    assert kmipkit.errors._known(0xFFFFFFFF) is None
    assert kmipkit.errors._known(0) is Encoding.TTLV


def test_common_async_transport_with_a_time_of_its_own() -> None:
    async def main() -> None:
        told = Told()
        told.exchange_timeout = 0.05
        async with await AsyncPool.over(told, Version.V2_1) as pool:
            await pool.discover_versions()

    started = time.monotonic()
    with pytest.raises(kmipkit.TimeoutFailure):
        asyncio.run(main())
    assert time.monotonic() - started < 20


def test_common_async_transport_with_a_wait_of_its_own() -> None:
    async def main() -> None:
        told = Told()
        told.pool_wait = 0.05
        async with await AsyncPool.over(told, Version.V2_1) as pool:
            first = asyncio.ensure_future(pool.discover_versions())
            await told.asked.acquire()
            started = time.monotonic()
            with pytest.raises(kmipkit.PoolTimeout):
                await pool.discover_versions()
            assert time.monotonic() - started < 20
            told.answers.release()
            await first

    asyncio.run(main())


def test_refusal_in_another_version_through_the_async_pool() -> None:
    """The same as `test_common_refusal_in_another_version`, with the pool and a
    client taken from it."""
    request = DestroyRequest(unique_identifier="key")

    class Always:
        def __init__(self, answer: bytes) -> None:
            self.answer = answer

        async def exchange(self, request: bytes) -> bytes:
            return self.answer

    async def main(kind: str, answer: bytes) -> None:
        async with await AsyncPool.over(Always(answer), Version.V2_1) as pool:
            for taken in (False, True):
                # The one connection of the pool: nothing else is asked of the pool
                # while it is out.
                one = await pool.acquire() if taken else pool
                batch = one.batch()
                batch.add(request)
                for ask in (partial(one.send, request), batch.send):
                    if kind == "done":
                        with pytest.raises(InvalidResponse):
                            await ask()
                        continue
                    with pytest.raises(kmipkit.ServerError) as refused:
                        await ask()
                    assert refused.value.result_reason == ResultReason.INVALID_MESSAGE
                    assert refused.value.result_message == "it cannot be read"
                    assert "KMIP 1.4" in str(refused.value)

    for kind, data in rows("refusal_in_another_version"):
        asyncio.run(main(kind, unhex(data)))


def test_common_trace_of_a_cancelled_call() -> None:
    unsent: list[bool] = []

    def trace(event: kmipkit.Event) -> None:
        if event.kind == EventKind.CALL:
            assert event.error_kind == Status.CANCELLED
            unsent.append(event.nothing_was_sent)

    async def main() -> None:
        loop = asyncio.get_running_loop()
        told, judged = Told(), asyncio.Event()

        def hook(message: Item) -> kmipkit.Send:
            # On the thread of the pool, which waits for the task to be cancelled.
            loop.call_soon_threadsafe(judged.set)
            assert cancelled.wait(30)
            return kmipkit.Send()

        async with await AsyncPool.over(told, Version.V2_1) as pool:
            cancelled = threading.Event()
            pool.set_trace(trace)
            pool.set_request_hook(hook)
            request = asyncio.create_task(pool.discover_versions())
            await judged.wait()
            request.cancel()
            # The library is told by a function of the loop.
            loop.call_soon(lambda: loop.call_soon(cancelled.set))
            with pytest.raises(asyncio.CancelledError):
                await request
            pool.set_request_hook(None)
            request = asyncio.create_task(pool.discover_versions())
            await told.asked.acquire()
            request.cancel()
            with pytest.raises(asyncio.CancelledError):
                await request

    asyncio.run(main())
    assert unsent == [True, False]


class Answers(kmipkit.Handler):
    """The handler of `answers_of_a_handler`: what it does is its word."""

    def __init__(self, word: str) -> None:
        self.word = word
        self.calls = 0

    def asked(self) -> dict[str, Any]:
        """Refuses, or gives the answer an extension with a tag of KMIP."""
        self.calls += 1
        if self.word == "refuses" or (self.word == "once" and self.calls > 1):
            raise kmipkit.Refusal(ResultReason.PERMISSION_DENIED, "not now")
        if self.word == "kmip-tag":
            return {"extensions": (Item.text(Tag.APPLICATION_NAMESPACE, "ns"),)}
        return {}

    def on_put(self, request: PutRequest) -> None:
        del request
        self.calls += 1

    def on_query(
        self, request: QueryRequest, version: Version, response: QueryResponse
    ) -> QueryResponse | None:
        extensions = self.asked()
        changes: dict[str, dict[str, Any]] = {
            "other": {"vendor_identification": "Example"},
            "namespaces": {"application_namespaces": ("ns",)},
            "defaults": {"defaults_information": Item.structure(Tag.DEFAULTS_INFORMATION)},
            "masks": {"protection_storage_masks": (1,)},
            "credentials": {
                "credential_information": Item.structure(
                    Tag.CREDENTIAL_INFORMATION, Item.enumeration(Tag.CREDENTIAL_TYPE, 1)
                )
            },
        }
        change = changes.get(self.word, extensions)
        return dataclasses.replace(response, **change) if change else None

    def on_discover_versions(
        self,
        request: DiscoverVersionsRequest,
        version: Version,
        response: DiscoverVersionsResponse,
    ) -> DiscoverVersionsResponse | None:
        change = self.asked()
        if self.word == "other":
            assert response.protocol_versions is not None
            change = {"protocol_versions": response.protocol_versions[1:2]}
        elif self.word == "stranger":
            change = {"protocol_versions": (Item.protocol_version(Version.V3_0),)}
        return dataclasses.replace(response, **change) if change else None

    def on_set_endpoint_role(
        self,
        request: SetEndpointRoleRequest,
        version: Version,
        response: SetEndpointRoleResponse,
    ) -> SetEndpointRoleResponse | None:
        change = self.asked()
        roles: dict[str, int] = {"other": EndpointRole.SERVER, "unknown": 0x80000001}
        role = roles.get(self.word, response.endpoint_role)
        return dataclasses.replace(response, endpoint_role=role, **change)


@pytest.mark.parametrize(
    ("word", "request_", "answer", "role", "calls"), rows("answers_of_a_handler")
)
def test_common_answers_of_a_handler(
    word: str, request_: str, answer: str, role: str, calls: str
) -> None:
    handler = Answers(word)
    given, after = kmipkit.respond(handler, unhex(request_), time_stamp=1_700_000_000)
    assert given.hex() == answer
    assert after == (EndpointRole.CLIENT if role == "client" else EndpointRole.SERVER)
    assert handler.calls == int(calls)


@pytest.mark.parametrize("request_", [row[0] for row in rows("respond_to_so_many_items")])
def test_common_respond_to_so_many_items(request_: str) -> None:
    for most in (2, 0):
        answer, _ = kmipkit.respond(kmipkit.Handler(), unhex(request_), max_message_items=most)
        text = str(Item.decode(answer).describe())
        assert ("item limit" in text) == (most == 2)
        assert ("OperationFailed" in text) == (most == 2)


def test_common_probe_with_a_connection_for_each_request() -> None:
    connection = Options(host="127.0.0.1", connection=ConnectionMode.PER_REQUEST)
    probed = probe.run(ProbeOptions(connection=connection, tls_port=1, https_port=1))
    assert probed.exit == ProbeExit.FAILED
    connection = dataclasses.replace(connection, mask_names=MaskNames.NUMBER)
    with pytest.raises(InvalidArgument, match="mask_names"):
        probe.run(ProbeOptions(connection=connection, tls_port=1, https_port=1))


@pytest.mark.parametrize("row", rows("shortcut_of_each_operation"), ids=lambda row: row[0])
def test_common_shortcut_of_each_operation(row: list[str]) -> None:
    client, sent = in_memory(Version.V3_0)
    payload = Item.decode(unhex(row[1]))
    certificate, certificate_type = payload.child(Tag.CERTIFICATE), ObjectType.CERTIFICATE
    starts: dict[str, Callable[[], object]] = {
        "hash": lambda: client.hash(
            cryptographic_parameters=payload.child(Tag.CRYPTOGRAPHIC_PARAMETERS), data=b"abc"
        ),
        "check": lambda: client.check(unique_identifier="k"),
        "encapsulate": lambda: client.encapsulate(unique_identifier="k"),
        "derive_key": lambda: client.derive_key(
            object_type=ObjectType.SECRET_DATA,
            unique_identifiers=["k"],
            derivation_method=DerivationMethod.HMAC,
            derivation_parameters=payload.child(Tag.DERIVATION_PARAMETERS),
        ),
        "import": lambda: client.import_(
            unique_identifier="k", object_type=certificate_type, object=certificate
        ),
        "put": lambda: client.put(
            unique_identifier="k", put_function=PutFunction.NEW, object=certificate
        ),
        "create_split_key": lambda: client.create_split_key(
            object_type=ObjectType.SPLIT_KEY,
            split_key_parts=3,
            split_key_threshold=2,
            split_key_method=SplitKeyMethod.XOR,
        ),
        "query": lambda: client.query(query_functions=[QueryFunction.QUERY_OPERATIONS]),
        "adjust_attribute": lambda: client.adjust_attribute(
            unique_identifier="k",
            attribute_reference=Item.attribute_reference(Tag.USAGE_LIMITS_COUNT),
            adjustment_type=AdjustmentType.INCREMENT,
        ),
        "interop": lambda: client.interop(
            interop_function=InteropFunction.BEGIN, interop_identifier="m1"
        ),
        "get_usage_allocation": lambda: client.get_usage_allocation(
            unique_identifier="k", usage_limits_count=5
        ),
        "ping": client.ping,
    }
    with client, contextlib.suppress(KmipServerError):
        starts[row[0]]()
    item = sent[0].child(Tag.BATCH_ITEM)
    written = None if item is None else item.child(Tag.REQUEST_PAYLOAD)
    assert written is not None and written.encode() == unhex(row[1])


# The envelope.


def test_common_envelope_time_that_is_negative() -> None:
    with Envelope("a-key") as envelope:
        for seconds in (-1, -0.0001):
            with pytest.raises(ValueError):
                envelope.reuse_data_key(1, seconds)
            with pytest.raises(ValueError):
                envelope.cache_data_keys(1, seconds)


def test_common_envelope_limits() -> None:
    for name, value in rows("envelope_limits"):
        assert getattr(Envelope, name.upper()) == int(value), name
    with Envelope("a-key") as envelope:
        assert envelope.key == "a-key"


# The attributes of the keys of tapes.


def test_common_tape_key_attributes() -> None:
    for name, u_hex, a_hex, barcode_hex, namespace, identifier in rows("tape_key_attributes"):
        format, u, a = TapeFormat[name.upper()], unhex(u_hex), unhex(a_hex)
        barcode = unhex(barcode_hex).decode()
        text = AlternativeNameType.UNINTERPRETED_TEXT_STRING
        alternative = Item.structure(
            Tag.ALTERNATIVE_NAME,
            Item.text(Tag.ALTERNATIVE_NAME_VALUE, barcode),
            Item.enumeration(Tag.ALTERNATIVE_NAME_TYPE, text),
        )
        key = Item.structure(
            Tag.APPLICATION_SPECIFIC_INFORMATION,
            Item.text(Tag.APPLICATION_NAMESPACE, namespace),
            Item.text(Tag.APPLICATION_DATA, identifier),
        )
        assert tape.key_identifier(format, u, a) == identifier
        assert list(tape.attributes_to_locate(format, u, a)) == [key]
        assert list(tape.attributes_to_create(format, u, a, barcode)) == [alternative, key]


def test_common_tape_key_refused() -> None:
    for name, unauthenticated, authenticated, said in rows("tape_key_refused"):
        given = (
            TapeFormat[name.upper()],
            b"\xab" * int(unauthenticated),
            b"\xab" * int(authenticated),
        )
        calls: list[Callable[[], Any]] = [
            partial(tape.key_identifier, *given),
            partial(tape.attributes_to_create, *given, "XXA012A1"),
            partial(tape.attributes_to_locate, *given),
        ]
        if said.isdigit():
            assert [len(call()) for call in calls] == [int(said), 2, 1]
            continue
        for call in calls:
            with pytest.raises(InvalidArgument) as refused:
                call()
            assert said.replace("_", " ") in str(refused.value)
    with pytest.raises(InvalidArgument, match="the barcode of the tape is empty"):
        tape.attributes_to_create(TapeFormat.LTO4, b"\x01", b"\x01", "")


def test_a_handler_changed_while_it_serves_goes_on_as_it_was() -> None:
    class Changing(kmipkit.Handler):
        def on_message(self, version: Version) -> None:
            del version
            self.on_set_endpoint_role = lambda *_: None  # type: ignore[method-assign]

        def on_set_endpoint_role(
            self,
            request: SetEndpointRoleRequest,
            version: Version,
            response: SetEndpointRoleResponse,
        ) -> SetEndpointRoleResponse | None:
            raise kmipkit.Refusal(ResultReason.PERMISSION_DENIED, "not now")

    for word, request, answer, role, _ in rows("answers_of_a_handler"):
        if word == "refuses" and "42015105" in request:
            given, after = kmipkit.respond(Changing(), unhex(request), time_stamp=1_700_000_000)
            assert (given.hex(), after.name.lower()) == (answer, role)
            break
    else:
        pytest.fail("no line refuses a role")


def test_a_method_of_before_is_looked_up_for_each_request() -> None:
    class Closing(kmipkit.Handler):
        def on_message(self, version: Version) -> None:
            del version

            def refuses(request: PutRequest) -> None:
                raise kmipkit.Refusal(ResultReason.PERMISSION_DENIED, "closed")

            self.on_put = refuses  # type: ignore[method-assign]

        def on_put(self, request: PutRequest) -> None:
            del request

    # A Put that the handler of the list takes.
    lines = rows("answers_of_a_handler")
    put = next(line for line in lines if "42005c05000000040000001c" in line[1] and line[4] == "1")
    assert b"closed" in kmipkit.respond(Closing(), unhex(put[1]))[0]


def test_a_library_that_does_not_know_a_function_is_said(monkeypatch: pytest.MonkeyPatch) -> None:
    class Versions(kmipkit.Handler):
        def on_discover_versions(
            self,
            request: DiscoverVersionsRequest,
            version: Version,
            response: DiscoverVersionsResponse,
        ) -> DiscoverVersionsResponse | None:
            return None

    monkeypatch.setattr(kmipkit._library.lib(), "kmip_handler_size", lambda: 64)
    with pytest.raises(kmipkit.InvalidArgument, match="on_discover_versions: it is older"):
        kmipkit.respond(Versions(), b"")
    kmipkit.respond(kmipkit.Handler(), b"")
