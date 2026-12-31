"""Server profiles and the settings of a connection, of a call and of a
batch: what reaches the wire for each setting, in both of its forms, and
which level decides (the call, then the connection, then the profile, then
the standard). What crates/kmipkit/tests/profiles.rs does in Rust, in Python.

The server of these tests (`kmipkit-test-server --echo`) answers every JSON
or XML request with a failure whose message is the request as it arrived:
the `result_message` of the error is what the client wrote, after the whole
path of a request (the package, the C library, TLS)."""

from __future__ import annotations

import asyncio
import dataclasses
import threading
from collections.abc import Callable
from typing import Any

import pytest

import kmipkit
from kmipkit import (
    AsyncPool,
    Attributes,
    Batch,
    Call,
    Client,
    Handler,
    KmipError,
    Listener,
    ListenerOptions,
    Naming,
    Options,
    Pool,
    Profile,
    ProfileEntry,
    Settings,
    Vendor,
    operations,
)
from kmipkit.constants import (
    CryptographicAlgorithm,
    CryptographicUsageMask,
    Encoding,
    EnumerationNames,
    ExtensionNames,
    JsonDateTimes,
    JsonNumbers,
    MaskNames,
    Negotiation,
    ObjectType,
    StructureTypes,
    Tag,
    TagNames,
    TextReading,
    UnreadableAttributes,
    Version,
    XmlNamespace,
)
from kmipkit.operations import NotifyRequest

from .conftest import Servers

#: 2001-01-01T00:00:00Z.
DATE = 978_307_200

NUMBERS = '"CryptographicUsageMask","type":"Integer","value":12}'
NAMES = '"value":"Encrypt|Decrypt"}'
HEXADECIMAL = '"tag":"ObjectType","type":"Enumeration","value":"0x00000002"}'
BY_NAME = '"tag":"ObjectType","type":"Enumeration","value":"SymmetricKey"}'


def echo_options(servers: Servers, encoding: int = Encoding.JSON, **changes: Any) -> Options:
    base = Options(
        host="localhost",
        port=servers.echo_port,
        ca_file=servers.ca,
        certificate_file=servers.certificate,
        key_file=servers.key,
        encoding=encoding,
        # The echo server answers Discover Versions with a failure too.
        version=Version.V2_1,
        timeout_ms=10_000,
    )
    return dataclasses.replace(base, **changes)


def request() -> operations.CreateRequest:
    """A Create with an enumeration, a mask, a number and a date."""
    usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT
    attributes = (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .add_integer(Tag.CRYPTOGRAPHIC_USAGE_MASK, usage)
        .add_date_time(Tag.ACTIVATION_DATE, DATE)
    )
    return operations.CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)


def echoed(send: Callable[[], object]) -> str:
    """The document the server received: the message of its failure."""
    with pytest.raises(kmipkit.ServerError) as answered:
        send()
    assert answered.value.result_message is not None
    return answered.value.result_message


def create(client: Client, call: Call | None = None) -> str:
    """What a Create looks like on the wire, sent as a typed operation."""
    sent = request()
    return echoed(
        lambda: client.create(object_type=sent.object_type, attributes=sent.attributes, call=call)
    )


@dataclasses.dataclass
class Case:
    """A setting, as a call and as the options give it, and the text its
    other form and the standard form write in JSON and in XML."""

    name: str
    value: int
    json: tuple[str, str]
    xml: tuple[str, str]


CASES = [
    Case(
        "mask_names",
        MaskNames.NUMBER,
        (NUMBERS, '"tag":"CryptographicUsageMask","type":"Integer","value":"Encrypt|Decrypt"}'),
        (
            '<CryptographicUsageMask type="Integer" value="12"/>',
            '<CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>',
        ),
    ),
    Case(
        "enumeration_names",
        EnumerationNames.HEXADECIMAL,
        (HEXADECIMAL, BY_NAME),
        (
            '<ObjectType type="Enumeration" value="0x00000002"/>',
            '<ObjectType type="Enumeration" value="SymmetricKey"/>',
        ),
    ),
    Case(
        "tag_names",
        TagNames.HEXADECIMAL,
        ('{"tag":"0x420078",', '{"tag":"RequestMessage",'),
        ('<TTLV tag="0x420078">', "<RequestMessage>"),
    ),
    Case(
        "json_numbers",
        JsonNumbers.HEXADECIMAL,
        (
            '"tag":"ProtocolVersionMajor","type":"Integer","value":"0x00000002"}',
            '"tag":"ProtocolVersionMajor","type":"Integer","value":2}',
        ),
        # XML has one form.
        (
            '<ProtocolVersionMajor type="Integer" value="2"/>',
            '<ProtocolVersionMajor type="Integer" value="2"/>',
        ),
    ),
    Case(
        "json_date_times",
        JsonDateTimes.HEXADECIMAL,
        (
            '"tag":"ActivationDate","type":"DateTime","value":"0x000000003A4FC880"}',
            '"tag":"ActivationDate","type":"DateTime","value":"2001-01-01T00:00:00+00:00"}',
        ),
        (
            '<ActivationDate type="DateTime" value="2001-01-01T00:00:00+00:00"/>',
            '<ActivationDate type="DateTime" value="2001-01-01T00:00:00+00:00"/>',
        ),
    ),
    Case(
        "structure_types",
        StructureTypes.WRITTEN,
        (
            '{"tag":"RequestMessage","type":"Structure","value":[',
            '{"tag":"RequestMessage","value":[',
        ),
        ('<RequestMessage type="Structure">', "<RequestMessage>"),
    ),
    Case(
        "xml_namespace",
        XmlNamespace.WRITTEN,
        # JSON has no namespace.
        ('{"tag":"RequestMessage",', '{"tag":"RequestMessage",'),
        ('<RequestMessage xmlns="urn:oasis:tc:kmip:xmlns">', "<RequestMessage>"),
    ),
]


@pytest.mark.parametrize("encoding", [Encoding.JSON, Encoding.XML], ids=["json", "xml"])
@pytest.mark.parametrize("case", CASES, ids=[case.name for case in CASES])
def test_every_form_reaches_the_wire_for_the_connection_and_for_a_call(
    servers: Servers, case: Case, encoding: int
) -> None:
    other, default = case.xml if encoding == Encoding.XML else case.json
    setting: dict[str, Any] = {case.name: case.value}
    told_call = Call(**setting)
    with Client(echo_options(servers, encoding)) as standard:
        # The standard, unless told.
        sent = create(standard)
        assert default in sent, sent
        # Told by one call: that call only, as a typed operation and by send.
        sent = create(standard, told_call)
        assert other in sent, sent
        sent = echoed(lambda: standard.send(request(), told_call))
        assert other in sent, sent
        sent = create(standard)
        assert default in sent, sent
    # Told by the connection.
    with Client(echo_options(servers, encoding, **setting)) as told:
        sent = create(told)
        assert other in sent, sent


def test_a_call_comes_before_the_connection_which_comes_before_the_profile(
    servers: Servers,
) -> None:
    profile = Profile.find("Cosmian KMS", "5.30.0")
    # The profile alone: masks as numbers, enumerations in hexadecimal.
    with Client(echo_options(servers, profile=profile)) as client:
        sent = create(client)
        assert NUMBERS in sent and HEXADECIMAL in sent, sent

    # The connection over the profile, for what it says.
    connection = echo_options(servers, profile=profile, mask_names=MaskNames.BY_NAME)
    with Client(connection) as client:
        sent = create(client)
        assert NAMES in sent and HEXADECIMAL in sent, sent
        # A call over both.
        sent = create(client, Call(mask_names=MaskNames.NUMBER))
        assert NUMBERS in sent, sent
        sent = create(client, Call(enumeration_names=EnumerationNames.BY_NAME))
        assert BY_NAME in sent, sent
        assert NAMES in sent, f"the rest stays: {sent}"

    # The standard, with nothing said.
    with Client(echo_options(servers)) as client:
        sent = create(client)
        assert NAMES in sent and BY_NAME in sent, sent


def test_the_cosmian_profile_writes_masks_as_numbers_in_xml_too(servers: Servers) -> None:
    profile = Profile.find("cosmian_kms", "5.30.0")
    with Client(echo_options(servers, Encoding.XML, profile=profile)) as client:
        sent = create(client)
    assert '<CryptographicUsageMask type="Integer" value="12"/>' in sent, sent
    assert '<ObjectType type="Enumeration" value="0x00000002"/>' in sent, sent


def test_a_profile_knows_only_the_versions_it_was_prepared_for() -> None:
    found = Profile.find("Cosmian KMS", "5.30.0")
    assert found == Profile("Cosmian KMS", "5.30.0")
    assert str(found) == "Cosmian KMS 5.30.0"
    with pytest.raises(kmipkit.InvalidArgument) as unknown:
        Profile.find("Cosmian KMS", "5.31.0")
    assert "5.30.0" in unknown.value.message
    assert "ask for the profile of 5.30.0" in unknown.value.message
    with pytest.raises(kmipkit.InvalidArgument) as other:
        Profile.find("Other KMS", "1.0.0")
    assert "Cosmian KMS" in other.value.message
    with pytest.raises(TypeError, match=r"Profile\.version"):
        Profile.find("Cosmian KMS", 5)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("product", "version", "name"),
    [("keytend-kmip-server", "0.10.0", "keytend_kmip_server"), ("PyKMIP", "0.11.0", "pykmip")],
)
def test_common_profile_without_settings(
    servers: Servers, product: str, version: str, name: str
) -> None:
    profile = Profile.find(product, version)
    assert profile == Profile.find(name, version) and profile in Profile.all()
    assert profile.name() == name and profile.built_in
    assert profile.vendor() is None and profile.identifies is None
    assert not profile.entries()
    assert profile.settings() == Settings() and profile.negotiation() == 0
    for encoding in (Encoding.JSON, Encoding.XML):
        with (
            Client(echo_options(servers, encoding, profile=profile)) as given,
            Client(echo_options(servers, encoding)) as plain,
        ):
            assert create(given) == create(plain)
    text = f"format: 1\nproduct: {name}\nversions: [{version}]\nsource: mine\nsettings: []\n"
    Profile.load_text(text)
    assert not Profile.find(product, version).built_in
    assert [one.name() for one in Profile.all()].count(name) == 1
    with pytest.raises(kmipkit.InvalidArgument):
        Profile.load_text(text.replace("mine", "another"))


def test_every_profile_is_listed_with_what_it_sets_and_why() -> None:
    profiles = Profile.all()
    cosmian = Profile.find("cosmian_kms", "5.30.0")
    # The product's own name, however it was asked for.
    assert cosmian == Profile("Cosmian KMS", "5.30.0") == Profile.find("COSMIAN KMS", "5.30.0")
    assert cosmian in profiles
    assert cosmian.name() == "cosmian_kms"
    # One made directly, as `find` takes it: the same profile.
    for made in (Profile("cosmian_kms", "5.30.0"), Profile("COSMIAN KMS", "5.30.0")):
        assert made.name() == "cosmian_kms"
    with pytest.raises(kmipkit.InvalidArgument):
        Profile("Cosmian KMS", "5.31.0").name()
    assert cosmian.vendor() == Vendor("Cosmian KMS", (5, 30, 0))
    entries = cosmian.entries()
    masks = [entry for entry in entries if entry.setting == "mask_names"]
    assert len(masks) == 1
    mask = masks[0]
    assert isinstance(mask, ProfileEntry)
    assert mask.value is MaskNames.NUMBER
    assert (mask.since, mask.until) == ("5.30.0", None)
    assert mask.note.date and mask.note.change and mask.note.reason
    assert "§5.5.1.6.4" in mask.note.standard and mask.note.tested
    negotiation = next(entry for entry in entries if entry.setting == "negotiation")
    assert negotiation.value is Negotiation.UNREADABLE_IS_REFUSAL
    assert cosmian.settings() == Settings(
        mask_names=MaskNames.NUMBER,
        enumeration_names=EnumerationNames.HEXADECIMAL,
        extension_names=ExtensionNames.BY_NAME,
        unreadable_attributes=UnreadableAttributes.KEEP,
        text_reading=TextReading.LENIENT,
    )
    assert cosmian.negotiation() is Negotiation.UNREADABLE_IS_REFUSAL
    # One made directly is read only if the library has it.
    with pytest.raises(kmipkit.InvalidArgument):
        Profile("Cosmian KMS", "5.31.0").entries()


def test_settings_are_one_value() -> None:
    call = Settings(mask_names=MaskNames.NUMBER)
    connection = Settings(mask_names=MaskNames.BY_NAME, tag_names=TagNames.HEXADECIMAL)
    used = call.or_(connection)
    assert used.mask_names == MaskNames.NUMBER
    assert used.tag_names == TagNames.HEXADECIMAL
    assert used.json_numbers == 0  # nobody said: the standard
    with pytest.raises(TypeError):
        call.or_("connection")  # type: ignore[arg-type]
    # Over the settings of options, a call and a batch: what it leaves at 0 stays.
    options = Options(host="h", mask_names=MaskNames.BY_NAME, json_numbers=JsonNumbers.HEXADECIMAL)
    told = options.with_settings(call)
    assert (told.mask_names, told.json_numbers) == (MaskNames.NUMBER, JsonNumbers.HEXADECIMAL)
    assert options.mask_names == MaskNames.BY_NAME, "a copy"
    assert Call(text_reading=TextReading.STRICT).with_settings(call) == Call(
        text_reading=TextReading.STRICT, mask_names=MaskNames.NUMBER
    )


def test_settings_change_on_a_connected_client(servers: Servers) -> None:
    with Client(echo_options(servers)) as client:
        batch = Batch(client, tag_names=TagNames.HEXADECIMAL)
        batch.set_settings(Settings(mask_names=MaskNames.NUMBER))
        assert (batch.mask_names, batch.tag_names) == (MaskNames.NUMBER, TagNames.HEXADECIMAL)
        assert client.settings() == Settings()
        client.set_settings(Settings(mask_names=MaskNames.NUMBER))
        # A call that says nothing writes as the connection now says.
        sent = create(client)
        assert NUMBERS in sent and BY_NAME in sent, sent
        # What is 0 stays as it was.
        client.set_settings(Settings(enumeration_names=EnumerationNames.HEXADECIMAL))
        sent = create(client)
        assert NUMBERS in sent and HEXADECIMAL in sent, sent
        assert client.settings() == Settings(
            mask_names=MaskNames.NUMBER, enumeration_names=EnumerationNames.HEXADECIMAL
        )
        # A call still comes first.
        assert NAMES in create(client, Call(mask_names=MaskNames.BY_NAME))
        with pytest.raises(kmipkit.InvalidArgument):
            client.set_settings(Settings(text_reading=7))
        with pytest.raises(ValueError, match=r"Settings\.mask_names"):
            client.set_settings(Settings(mask_names=-1))
    # With a profile, the client's settings are what it was told, then the profile's.
    profile = Profile.find("Cosmian KMS", "5.30.0")
    with Client(echo_options(servers, profile=profile, mask_names=MaskNames.BY_NAME)) as client:
        told = dataclasses.replace(profile.settings(), mask_names=MaskNames.BY_NAME)
        assert client.settings() == told


def test_a_client_of_a_pool_has_its_settings_until_it_goes_back(servers: Servers) -> None:
    with Pool(echo_options(servers), 1) as pool:
        with pool.acquire() as lent:
            lent.set_settings(Settings(mask_names=MaskNames.NUMBER))
            assert NUMBERS in create(lent)
        with pool.acquire() as lent:
            assert lent.settings() == Settings()
            assert NAMES in create(lent)


def test_a_profile_made_directly_is_checked_when_it_connects(servers: Servers) -> None:
    with pytest.raises(kmipkit.InvalidArgument) as refused:
        Client(echo_options(servers, profile=Profile("Cosmian KMS", "5.31.0")))
    assert refused.value.message.startswith("KMIPKit: Options.profile: "), refused.value.message
    assert "5.30.0" in refused.value.message
    with pytest.raises(TypeError, match=r"Options\.profile"):
        Client(echo_options(servers, profile="Cosmian KMS 5.30.0"))


def test_hand_made_requests_validate_and_preview_take_a_call(servers: Servers) -> None:
    call = Call(mask_names=MaskNames.NUMBER)
    with Client(echo_options(servers)) as client:
        client.validate_request(request(), call)
        assert client.preview_request(request(), call)
        sent = echoed(lambda: client.send(request(), call))
        assert NUMBERS in sent, sent


def test_a_batch_takes_the_settings_of_a_call(servers: Servers) -> None:
    profile = Profile.find("Cosmian KMS", "5.30.0")
    with Client(echo_options(servers, profile=profile)) as client:
        batch = Batch(client, mask_names=MaskNames.BY_NAME)
        receipt = batch.add(request())
        sent = echoed(lambda: client.send_batch(batch).get(receipt))
        assert NAMES in sent and HEXADECIMAL in sent, sent
        # Set afterwards, as an attribute.
        batch = client.batch()
        batch.enumeration_names = EnumerationNames.BY_NAME
        receipt = batch.add(request())
        sent = echoed(lambda: client.send_batch(batch).get(receipt))
        assert NUMBERS in sent and BY_NAME in sent, sent
        with pytest.raises(ValueError, match=r"Batch\.mask_names"):
            client.send_batch(Batch(client, mask_names=-1))
        # A value that is not one of the constants: the library refuses it.
        wrong = Batch(client, mask_names=7)
        wrong.add(request())
        with pytest.raises(kmipkit.InvalidArgument):
            client.send_batch(wrong)


def test_a_pool_and_the_asynchronous_pool_take_the_same_settings(servers: Servers) -> None:
    profile = Profile.find("Cosmian KMS", "5.30.0")
    with Pool(echo_options(servers, profile=profile), 2) as pool, pool.acquire() as lent:
        assert NUMBERS in create(lent)
        assert NAMES in create(lent, Call(mask_names=MaskNames.BY_NAME))

    async def run() -> None:
        async with await AsyncPool.connect(echo_options(servers, profile=profile), 2) as pool:
            sent = request()

            async def typed(call: Call | None) -> str:
                with pytest.raises(kmipkit.ServerError) as answered:
                    await pool.create(
                        object_type=sent.object_type, attributes=sent.attributes, call=call
                    )
                return answered.value.result_message or ""

            assert NUMBERS in await typed(None)
            by_name = Call(mask_names=MaskNames.BY_NAME)
            assert NAMES in await typed(by_name)
            await pool.validate_request(request(), by_name)
            assert await pool.preview_request(request(), by_name)
            batch = Batch(pool, mask_names=MaskNames.BY_NAME)
            receipt = batch.add(request())
            results = await pool.send_batch(batch)
            with pytest.raises(kmipkit.ServerError) as answered:
                results.get(receipt)
            assert NAMES in (answered.value.result_message or "")

    asyncio.run(run())


def test_the_settings_that_read_are_accepted_on_the_connection_and_the_call(
    servers: Servers,
) -> None:
    strict = echo_options(
        servers,
        text_reading=TextReading.STRICT,
        negotiation=Negotiation.ONLY_REFUSALS,
        unreadable_attributes=UnreadableAttributes.KEEP,
        extension_names=ExtensionNames.HEXADECIMAL,
    )
    with Client(strict) as client:
        call = Call(
            text_reading=TextReading.LENIENT,
            unreadable_attributes=UnreadableAttributes.FAIL,
            extension_names=ExtensionNames.BY_NAME,
        )
        # The echo is read as a failure either way: the settings were taken.
        assert BY_NAME in create(client, call)
    # Wrong values are refused as any field of the options is.
    with pytest.raises(TypeError, match=r"Options\.negotiation"):
        Client(echo_options(servers, negotiation="strict"))
    with pytest.raises(ValueError, match=r"Options\.text_reading"):
        Client(echo_options(servers, text_reading=-1))
    with pytest.raises(kmipkit.InvalidArgument):
        Client(echo_options(servers, mask_names=7))
    with Client(echo_options(servers)) as client:
        with pytest.raises(TypeError, match=r"Call\.tag_names"):
            client.validate_request(request(), Call(tag_names=True))
        with pytest.raises(kmipkit.InvalidArgument):
            client.validate_request(request(), Call(json_numbers=9))


def test_a_vendor_item_is_written_in_hexadecimal_unless_told(servers: Servers) -> None:
    from kmipkit import Item
    from kmipkit.vendors import Cosmian

    # The echo server reads the names of every vendor the library has.
    field = Item.structure(Cosmian.Tag.CERTIFICATE_ATTRIBUTES)
    hexadecimal = '{"tag":"0x540001"'
    by_name = '{"tag":"CertificateAttributes"'
    with Client(echo_options(servers, vendors=[Cosmian.PRODUCT])) as client:
        sent = echoed(lambda: client.send(request(), Call(extensions=[field])))
        assert hexadecimal in sent, sent
        call = Call(extensions=[field], extension_names=ExtensionNames.BY_NAME)
        sent = echoed(lambda: client.send(request(), call))
        assert by_name in sent, sent
    told = echo_options(servers, vendors=[Cosmian.PRODUCT], extension_names=ExtensionNames.BY_NAME)
    with Client(told) as client:
        sent = echoed(lambda: client.send(request(), Call(extensions=[field])))
        assert by_name in sent, sent
        call = Call(extensions=[field], extension_names=ExtensionNames.HEXADECIMAL)
        sent = echoed(lambda: client.send(request(), call))
        assert hexadecimal in sent, sent
    # The profile of Cosmian KMS declares the product and writes by name.
    profile = kmipkit.Profile.find("Cosmian KMS", "5.30.0")
    with Client(echo_options(servers, profile=profile)) as client:
        sent = echoed(lambda: client.send(request(), Call(extensions=[field])))
        assert by_name in sent, sent


class Answers(Handler):
    def on_notify(self, request: NotifyRequest) -> None:
        del request


def test_a_listener_writes_its_answers_as_its_naming_says(servers: Servers) -> None:
    listen = ListenerOptions(
        address="127.0.0.1:0",
        certificate_file=servers.server_certificate,
        key_file=servers.server_key,
        ca_file=servers.ca,
        encoding=Encoding.JSON,
        timeout_ms=10_000,
        naming=Naming(hexadecimal_numbers=True, hexadecimal_tags=True),
    )
    with Listener(listen) as listener:

        def accept() -> None:
            with listener.accept() as connection:
                connection.serve(Answers())

        thread = threading.Thread(target=accept)
        thread.start()
        server = dataclasses.replace(
            echo_options(servers), port=listener.port, encoding=Encoding.JSON
        )
        with Client(server) as client:
            answer = client.notify(
                unique_identifier="changed-key",
                attributes=Attributes().add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
            )
        thread.join()
    assert answer.raw_json is not None
    raw = answer.raw_json.decode()
    assert raw.startswith('{"tag":"0x42007B"'), raw
    assert '"tag":"0x42006A","type":"Integer","value":"0x00000002"' in raw, raw
    with pytest.raises(TypeError, match=r"ListenerOptions\.naming"):
        Listener(dataclasses.replace(listen, naming="hexadecimal"))  # type: ignore[arg-type]


def test_the_flags_of_a_naming_reach_an_item() -> None:
    from kmipkit import Item

    item = Item.structure(Tag.ATTRIBUTE, Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 10))
    plain = item.encode(Encoding.JSON).decode()
    assert '"value":10' in plain and "Structure" not in plain
    told = item.encode(
        Encoding.JSON, Naming(hexadecimal_numbers=True, structure_types=True)
    ).decode()
    assert '"value":"0x0000000A"' in told and '"type":"Structure"' in told, told
    with pytest.raises(TypeError, match=r"Naming\.strict_reading"):
        item.encode(Encoding.JSON, Naming(strict_reading=1))  # type: ignore[arg-type]


def test_the_name_of_a_tag_is_read_in_any_case_unless_strict() -> None:
    from kmipkit import Item

    # As Cosmian KMS writes it (D35).
    item = Item.text(Tag.CERTIFICATE_SUBJECT_CN, "a")
    right = item.encode(Encoding.JSON)
    assert b'"CertificateSubjectCN"' in right
    theirs = right.replace(b"SubjectCN", b"SubjectCn")
    assert Item.decode(theirs, Encoding.JSON).encode(Encoding.JSON) == right
    assert Item.decode(right, Encoding.JSON, Naming(strict_reading=True))
    with pytest.raises(KmipError, match="CertificateSubjectCn"):
        Item.decode(theirs, Encoding.JSON, Naming(strict_reading=True))
