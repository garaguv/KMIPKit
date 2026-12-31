"""The binding against the fake server of the Rust tests, on the loopback
interface: what crates/kmipkit-ffi/tests/c/abi.c does in C, in Python."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import gc
import pathlib
import signal
import socket
import threading
import time
from collections.abc import Iterator
from typing import Any, cast

import pytest

import kmipkit
from kmipkit import (
    AsyncPool,
    Attributes,
    Batch,
    Call,
    Client,
    Event,
    Handler,
    HeaderFields,
    Id,
    Item,
    Listener,
    ListenerOptions,
    Options,
    Pool,
    Refusal,
    RevocationReason,
    Settings,
    operations,
)
from kmipkit.constants import (
    AsynchronousIndicator,
    AttestationType,
    BatchErrorContinuationOption,
    Connection,
    CryptographicAlgorithm,
    Encoding,
    EventKind,
    ItemType,
    KeyFormatType,
    ObjectType,
    Operation,
    PutFunction,
    QueryFunction,
    ResultReason,
    RevocationReasonCode,
    ServeEnd,
    State,
    Status,
    Tag,
    TimeStamp,
    TlsVersion,
    TtlvProblem,
    UnreadableAttributes,
    Version,
)
from kmipkit.operations import (
    CreateRequest,
    DestroyRequest,
    DiscoverVersionsRequest,
    EncryptRequest,
    NotifyRequest,
    PutRequest,
    QueryRequest,
    QueryResponse,
)
from kmipkit.structures import MessageExtension

from .cases import rows, unhex
from .conftest import Servers
from .test_exchange import TRICKLE, Relay


def options(servers: Servers, **changes: object) -> Options:
    base = Options(
        host="localhost",
        port=servers.tls_port,
        ca_file=servers.ca,
        certificate_file=servers.certificate,
        key_file=servers.key,
        timeout_ms=10_000,
    )
    return dataclasses.replace(base, **changes)  # type: ignore[arg-type]


def aes_attributes(name: str) -> Attributes:
    return (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .add_name(name)
    )


def create_key(client: Client, name: str) -> str:
    created = client.create(object_type=ObjectType.SYMMETRIC_KEY, attributes=aes_attributes(name))
    assert isinstance(created.unique_identifier, str)
    return created.unique_identifier


@pytest.fixture
def client(servers: Servers) -> Iterator[Client]:
    with Client(options(servers)) as client:
        yield client


def test_key_lifecycle(servers: Servers, client: Client) -> None:
    events: list[Event] = []
    client.set_trace(events.append)
    assert client.version == Version.V2_1
    key = create_key(client, "python-key")

    got = client.get(unique_identifier=key, key_format_type=KeyFormatType.RAW)
    assert got.unique_identifier == key
    assert got.object_type == ObjectType.SYMMETRIC_KEY
    assert got.raw_ttlv is not None and got.raw_json is None
    assert len(got.object.key_bytes(client.version)) == 32
    assert got.object.tag == Tag.SYMMETRIC_KEY
    kinds = {event.kind for event in events}
    assert {EventKind.REQUEST, EventKind.RESPONSE} <= kinds
    response = next(event for event in events if event.kind == EventKind.RESPONSE)
    assert response.message is not None and "ResponsePayload" in response.message

    # A server's refusal.
    with pytest.raises(kmipkit.ServerError) as refused:
        client.get(unique_identifier="no-such-object")
    assert refused.value.result_reason == ResultReason.ITEM_NOT_FOUND
    assert refused.value.kind == Status.SERVER
    assert refused.value.result_message

    # Checked and previewed without being sent.
    request = operations.GetRequest(unique_identifier=key)
    client.validate_request(request)
    assert key in client.preview_request(request)
    by_name = operations.GetRequest(unique_identifier=Id.name("python-key"))
    with pytest.raises(kmipkit.InvalidRequest) as not_in_2_1:
        client.validate_request(by_name)
    assert not_in_2_1.value.is_not_in_version
    assert not_in_2_1.value.nothing_was_sent

    # What a request is sent with besides its fields.
    call = Call(asynchronous=AsynchronousIndicator.PROHIBITED)
    assert client.send(request, call).unique_identifier == key

    # An attribute of a later version is refused, unless it is given raw.
    checked = Attributes().add_item(Item.text(Tag.CERTIFICATE_SUBJECT_DN, "x"))
    create = operations.CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=checked)
    with pytest.raises(kmipkit.InvalidRequest):
        client.validate_request(create)
    create.attributes = Attributes().add_raw(Item.text(Tag.CERTIFICATE_SUBJECT_DN, "x"))
    client.validate_request(create)

    # A value of a later version, unless the call says to send it as given.
    of_3_0 = Attributes().add_enumeration(
        Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.ML_KEM_768
    )
    create.attributes = of_3_0
    with pytest.raises(kmipkit.InvalidRequest) as newer:
        client.validate_request(create, Call())
    assert newer.value.is_not_in_version
    as_given = Call(values_as_given=True, asynchronous=AsynchronousIndicator.OPTIONAL)
    client.validate_request(create, as_given)
    assert "AsynchronousIndicator" in client.preview_request(create, as_given)

    # The payload as the server wrote it.
    payload = client.send_raw(request)
    assert payload.tag == Tag.RESPONSE_PAYLOAD
    assert payload.child(Tag.UNIQUE_IDENTIFIER) is not None

    # Nothing is set apart from what a raw send gives: the attribute the
    # server of the test writes against KMIP (a Short Unique Identifier as a
    # Text String) is there, whether nobody, the call or the connection says
    # to keep such attributes apart.
    attributes_of = operations.GetAttributesRequest(unique_identifier=key)
    keep = Call(unreadable_attributes=UnreadableAttributes.KEEP)
    for told in range(3):
        if told == 2:
            client.set_settings(Settings(unreadable_attributes=UnreadableAttributes.KEEP))
        raw = client.send_raw(attributes_of, keep if told == 1 else None)
        attributes = raw.child(Tag.ATTRIBUTES)
        assert attributes is not None
        short_id = attributes.child(Tag.SHORT_UNIQUE_IDENTIFIER)
        assert short_id is not None and short_id.type == ItemType.TEXT_STRING
    # A typed answer does set it apart.
    unread = client.get_attributes(unique_identifier=key).unread_attributes
    assert [item.tag for item in unread] == [Tag.SHORT_UNIQUE_IDENTIFIER]
    client.set_settings(Settings(unreadable_attributes=UnreadableAttributes.FAIL))

    assert client.destroy(unique_identifier=key).unique_identifier == key
    assert servers.stored() == 0


def test_a_list_can_be_used_after_an_attribute_was_refused(client: Client) -> None:
    """The program was told by the exception, and the list stays as it was."""
    attributes = aes_attributes("refused")
    with pytest.raises(ValueError, match="not a tag"):
        attributes.add_text(0x12, "a")
    attributes.add_text(Tag.OBJECT_GROUP, "payments")
    created = client.create(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)
    client.destroy(unique_identifier=created.unique_identifier)


def test_kmip_3_0_over_https_in_json(servers: Servers) -> None:
    settings = options(servers, port=servers.https_port, https=True, encoding=Encoding.JSON)
    with Client(settings) as client:
        assert client.version == Version.V3_0
        key = create_key(client, "python-3-0-key")
        got = client.get(unique_identifier=key)
        assert got.unique_identifier == key and got.raw_json is not None
        by_name = operations.GetRequest(unique_identifier=Id.name("python-3-0-key"))
        client.validate_request(by_name)
        assert "python-3-0-key" in client.preview_request(by_name)
        payload = client.send_raw(operations.GetRequest(unique_identifier=key))
        identifier = payload.child(Tag.UNIQUE_IDENTIFIER)
        assert identifier is not None and identifier.type == ItemType.IDENTIFIER
        client.destroy(unique_identifier=key)


def test_batch(servers: Servers, client: Client) -> None:
    key = create_key(client, "python-batch-key")
    batch = Batch(client, error_continuation=BatchErrorContinuationOption.CONTINUE)
    first = batch.get(unique_identifier=key)
    second = batch.get(unique_identifier="no-such-object")
    third = batch.add(operations.DestroyRequest(unique_identifier=key))
    assert (first.index, second.index, third.index) == (0, 1, 2)
    results = batch.send()
    assert len(results) == 3
    assert results.raw_ttlv is not None and results.raw_json is None
    assert results.get(first).object is not None
    with pytest.raises(kmipkit.ServerError):
        results.get(second)
    assert results.error(second) is not None and results.error(first) is None
    assert results.get(third).unique_identifier == key

    # A placeholder: the object of the previous operation of the batch.
    batch = client.batch()
    created = batch.create(object_type=ObjectType.SYMMETRIC_KEY, attributes=aes_attributes("p"))
    destroyed = batch.destroy(unique_identifier=Id.placeholder())
    results = batch.send()
    assert results.get(created).unique_identifier == results.get(destroyed).unique_identifier
    assert servers.stored() == 0


def test_an_ephemeral_request_keeps_its_data_on_the_server(
    servers: Servers, client: Client
) -> None:
    old = create_key(client, "python-ephemeral-old")
    new = create_key(client, "python-ephemeral-new")
    for key in (old, new):
        client.activate(key)
    ciphertext = client.encrypt(old, b"secret").data
    assert ciphertext is not None

    batch = client.batch()
    decrypted = batch.decrypt(old, ciphertext)
    encrypted = batch.encrypt(new, kmipkit.DataSource.output_of(kmipkit.constants.Data.DECRYPT))
    batch.ephemeral(decrypted)
    assert batch.ephemeral_requests == {decrypted.index}
    results = batch.send()
    assert results.get(decrypted).data is None
    rewrapped = results.get(encrypted).data
    assert rewrapped is not None
    assert client.decrypt(new, rewrapped).data == b"secret"

    # A receipt is of the batch that gave it.
    other = client.batch()
    other.decrypt(old, ciphertext)
    with pytest.raises(ValueError):
        other.ephemeral(encrypted)
    reason = RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION).to_item()
    for key in (old, new):
        client.retire(key, reason)
    assert servers.stored() == 0


def test_pool_timeout_hint_names_the_option(servers: Servers) -> None:
    with Pool(options(servers, pool_wait_ms=1), 1) as pool, pool.acquire():
        with pytest.raises(kmipkit.PoolTimeout) as waited:
            pool.acquire()
        assert waited.value.hint is not None
        assert "`Options.pool_wait_ms`" in waited.value.hint
        assert "kmip_" not in waited.value.hint


def test_pool(servers: Servers) -> None:
    with Pool(options(servers, pool_wait_ms=10_000), 2) as pool:
        assert pool.size == 2

        def work(name: str) -> None:
            for _ in range(3):
                with pool.acquire() as client:
                    client.destroy(unique_identifier=create_key(client, name))

        names = [f"python-pool-key-{number}" for number in range(4)]
        workers = [threading.Thread(target=work, args=[name]) for name in names]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join()
        assert 1 <= pool.idle <= 2
        one, two, three = pool.try_acquire(), pool.try_acquire(), pool.try_acquire()
        assert one is not None and two is not None and three is None
        one.close()
        # The pool gives back what it lent when it closes.
    assert two.closed
    assert servers.stored() == 0


def test_connection_errors(servers: Servers) -> None:
    with pytest.raises(kmipkit.TlsError) as untrusted:
        Client(options(servers, ca_file=None))
    assert untrusted.value.nothing_was_sent and untrusted.value.hint
    # It may be in any of several files.
    client = Client(options(servers, ca_file=None, ca_files=[servers.certificate, servers.ca]))
    client.close()
    with pytest.raises(TypeError, match="ca_files"):
        Client(options(servers, ca_files=servers.ca))
    with pytest.raises(kmipkit.ConnectionFailure) as closed:
        Client(options(servers, port=1))
    assert closed.value.is_connection_failure
    # Nothing listened: the request never left.
    assert closed.value.nothing_was_sent
    client = Client(options(servers))
    client.close()
    client.close()
    with pytest.raises(ValueError):
        client.discover_versions()


def test_the_client_says_which_group_tls_agreed_on(servers: Servers) -> None:
    with Client(options(servers, groups="secp384r1")) as client:
        details = client.tls_details
        assert details is not None
        assert details.version == "TLSv1.3"
        assert details.cipher_suite and details.group == "secp384r1"

    async def of_a_pool() -> kmipkit.TlsDetails | None:
        async with AsyncPool(options(servers, groups="secp384r1"), 1) as pool:
            return pool.tls_details

    assert asyncio.run(of_a_pool()) == details
    with pytest.raises(kmipkit.ConfigurationError):
        Client(options(servers, groups="NO-SUCH-GROUP"))


def test_the_signatures_accepted_and_the_revocation_lists(servers: Servers) -> None:
    lists = servers.ca.parent
    # The key of the server is on P-256.
    good = options(
        servers, signature_algorithms="ecdsa_secp256r1_sha256", crl_file=lists / "ca.crl"
    )
    Client(good).close()

    async def of_a_pool() -> kmipkit.TlsDetails | None:
        async with AsyncPool(good, 1) as pool:
            return pool.tls_details

    assert asyncio.run(of_a_pool()) is not None
    with pytest.raises(kmipkit.TlsError):
        Client(options(servers, signature_algorithms="rsa_pss_rsae_sha256"))
    with pytest.raises(kmipkit.ConfigurationError, match="NO-SUCH-NAME"):
        Client(options(servers, signature_algorithms="ed25519:NO-SUCH-NAME"))
    with pytest.raises(kmipkit.TlsError, match="certificate revoked"):
        Client(options(servers, crl_file=lists / "revoked.crl"))
    with pytest.raises(kmipkit.ConfigurationError):
        Client(options(servers, crl_file=lists / "no-such.crl"))


def test_common_message_of_too_many_items(servers: Servers) -> None:
    with pytest.raises(kmipkit.InvalidResponse) as refused:
        Client(options(servers, max_message_items=2))
    assert refused.value.values is not None
    assert refused.value.values.ttlv_problem == TtlvProblem.TOO_MANY_ITEMS

    class Asking:
        """A server that asks once, and what it is answered."""

        def __init__(self, most: int) -> None:
            self.max_message_items = most
            self.requests = [unhex(rows("message_of_too_many_items")[0][0])]
            self.answer = b""

        def exchange(self, request: bytes) -> bytes:
            return kmipkit.respond(Handler(), request)[0]

        def receive(self) -> bytes | None:
            return self.requests.pop() if self.requests else None

        def reply(self, response: bytes) -> None:
            self.answer = response

    for most in (0, 2):
        asking = Asking(most)
        with Client.over(asking, Version.V2_1) as client:
            assert client.serve(Handler()) == ServeEnd.CLOSED
        assert (b"item limit" in asking.answer) == (most == 2)


def test_common_revocation_lists_from_text(servers: Servers) -> None:
    lists = servers.ca.parent
    nothing = (lists / "ca.crl").read_bytes()
    Client(options(servers, crl_pem=nothing)).close()
    Client(options(servers, crl_pem=nothing, crl_file=lists / "ca.crl")).close()
    with pytest.raises(kmipkit.TlsError, match="certificate revoked"):
        Client(options(servers, crl_pem=(lists / "revoked.crl").read_bytes()))
    Client(options(servers, crl_files=[lists / "ca.crl"])).close()
    with pytest.raises(kmipkit.TlsError, match="certificate revoked"):
        Client(options(servers, crl_files=[lists / "revoked.crl"]))


def test_common_tls_session_reused(servers: Servers) -> None:
    port = servers.another("resumes")
    each = options(servers, port=port, connection=Connection.PER_REQUEST)

    def resumed(using: Options, requests: int) -> int:
        with Client(using) as client:
            for _ in range(requests):
                client.discover_versions()
        return servers.another(f"resumed {port}")

    reused = resumed(each, 3)
    assert reused > 0
    whole = dataclasses.replace(each, disable_tls_session_reuse=True)
    assert resumed(whole, 3) == reused
    files = servers.ca.parent
    other = {"certificate_file": files / "other.pem", "key_file": files / "other.key"}
    alone = options(servers, port=port, version=Version.V2_1, **other)
    assert resumed(alone, 1) == reused


def test_common_server_named_by_its_common_name(servers: Servers) -> None:
    named = {
        "host": "127.0.0.1",
        "port": servers.another("common-name"),
        "server_name": "kms.example.com",
    }
    with pytest.raises(kmipkit.TlsError, match="Subject Alternative Name"):
        Client(options(servers, **named))
    Client(options(servers, **named, allow_common_name=True)).close()
    with pytest.raises(TypeError, match=r"is gone from 2\.0\.0 on: .* allow_common_name=True"):
        options(servers, **named, require_subject_alt_name=True)


ENCRYPTED_KEY_PASSPHRASE = "kmipkit test passphrase"


def test_common_tls_checked_without_connecting(servers: Servers) -> None:
    files = servers.ca.parent
    none = files / "no-such-file"
    encrypted = files / "client-encrypted.key"
    versions = {
        "minimum_tls_version": TlsVersion.TLS_1_3,
        "maximum_tls_version": TlsVersion.TLS_1_2,
    }
    for setting, wrong in (
        ("ca_file", {"ca_file": none}),
        ("certificate_file", {"certificate_file": none}),
        ("key_file", {"key_file": files / "server.key"}),
        ("key_passphrase", {"key_file": encrypted}),
        ("key_passphrase", {"key_file": encrypted, "key_passphrase": "hunter2"}),
        ("cipher_list", {"cipher_list": "NO-SUCH-CIPHER"}),
        ("groups", {"groups": "NO-SUCH-GROUP"}),
        ("maximum_tls_version", versions),
        ("crl_file", {"crl_file": none}),
        ("crl_pem", {"crl_pem": b""}),
    ):
        given = options(servers, **wrong)
        with pytest.raises(kmipkit.ConfigurationError) as found:
            given.check_tls()
        assert found.value.values is not None
        assert found.value.values.setting == setting
        assert "hunter2" not in str(found.value)
        # And so does connecting.
        with pytest.raises(kmipkit.ConfigurationError) as refused:
            Client(given)
        assert str(refused.value) == str(found.value)
        assert refused.value.values == found.value.values
    # It needs no server, and what only the server can say is not an error.
    kmipkit.Options(
        host="no-such-host.invalid",
        certificate_file=files / "client.pem",
        key_file=encrypted,
        key_passphrase=ENCRYPTED_KEY_PASSPHRASE,
        crl_file=files / "revoked.crl",
    ).check_tls()


def test_an_encrypted_key_needs_its_passphrase(servers: Servers) -> None:
    encrypted = servers.key.parent / "client-encrypted.key"
    with pytest.raises(kmipkit.ConfigurationError) as missing:
        Client(options(servers, key_file=encrypted))
    assert "no passphrase" in missing.value.message
    assert "Options.key_passphrase" in (missing.value.hint or "")
    assert missing.value.nothing_was_sent
    with pytest.raises(kmipkit.ConfigurationError) as wrong:
        Client(options(servers, key_file=encrypted, key_passphrase="not it"))
    assert "cannot decrypt" in wrong.value.message
    settings = options(servers, key_file=encrypted, key_passphrase=ENCRYPTED_KEY_PASSPHRASE)
    assert ENCRYPTED_KEY_PASSPHRASE not in repr(settings)
    with Client(settings) as client:
        assert client.discover_versions()


def test_a_newest_tls_older_than_the_oldest_is_an_error(servers: Servers) -> None:
    backwards = options(
        servers, minimum_tls_version=TlsVersion.TLS_1_3, maximum_tls_version=TlsVersion.TLS_1_2
    )
    with pytest.raises(kmipkit.ConfigurationError) as refused:
        Client(backwards)
    assert "maximum TLS version" in refused.value.message


def test_a_listener_can_give_up_waiting(servers: Servers) -> None:
    listen = ListenerOptions(
        address="127.0.0.1:0",
        certificate_file=servers.certificate,
        key_file=servers.key.parent / "client-encrypted.key",
        ca_file=servers.ca,
    )
    with pytest.raises(kmipkit.ConfigurationError) as missing:
        Listener(listen)
    assert "ListenerOptions.key_passphrase" in (missing.value.hint or "")
    listen = dataclasses.replace(
        listen, key_passphrase=ENCRYPTED_KEY_PASSPHRASE, accept_timeout_ms=50
    )
    assert ENCRYPTED_KEY_PASSPHRASE not in repr(listen)
    with Listener(listen) as listener:
        for _ in range(2):  # the listener is still usable after a timeout
            with pytest.raises(kmipkit.TimeoutFailure) as waited:
                listener.accept()
            assert "accept again" in (waited.value.hint or "")
            assert "ListenerOptions.accept_timeout_ms" in (waited.value.hint or "")


def test_a_forgotten_client_is_closed(servers: Servers) -> None:
    client = Client(options(servers))
    finalizer = client._finalizer
    del client
    gc.collect()
    assert not finalizer.alive


class Received(Handler):
    def __init__(self) -> None:
        self.puts: list[PutRequest] = []
        self.notifications = 0
        self.queries = 0
        self.messages: list[int] = []

    def on_put(self, request: PutRequest) -> None:
        if request.unique_identifier == "refuse-me":
            raise Refusal(ResultReason.PERMISSION_DENIED, "not this one")
        assert request.put_function == PutFunction.NEW
        self.puts.append(request)

    def on_notify(self, request: NotifyRequest) -> None:
        assert request.unique_identifier == "changed-key"
        assert request.attributes is not None and len(request.attributes) == 1
        self.notifications += 1

    def on_query(
        self, request: QueryRequest, version: int, response: QueryResponse
    ) -> QueryResponse | None:
        assert version == Version.V2_1
        assert request.query_functions is not None and len(request.query_functions) == 1
        self.queries += 1
        return dataclasses.replace(response, vendor_identification="test_server.py")

    def on_message(self, version: Version) -> None:
        self.messages.append(version)


def symmetric_key() -> Item:
    return Item.structure(
        Tag.SYMMETRIC_KEY,
        Item.structure(
            Tag.KEY_BLOCK,
            Item.enumeration(Tag.KEY_FORMAT_TYPE, KeyFormatType.RAW),
            Item.structure(Tag.KEY_VALUE, Item.bytes(Tag.KEY_MATERIAL, bytes(range(16)))),
            Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
            Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 128),
        ),
    )


def send_as_server(server: Client, received: Received) -> None:
    server.put(unique_identifier="pushed-key", put_function=PutFunction.NEW, object=symmetric_key())
    assert [put.unique_identifier for put in received.puts] == ["pushed-key"]
    assert received.puts[0].object is not None
    assert received.puts[0].object.tag == Tag.SYMMETRIC_KEY
    with pytest.raises(kmipkit.ServerError) as refused:
        server.put(
            unique_identifier="refuse-me", put_function=PutFunction.NEW, object=symmetric_key()
        )
    assert refused.value.result_reason == ResultReason.PERMISSION_DENIED
    assert refused.value.result_message == "not this one"
    changed = Attributes().add_enumeration(Tag.STATE, State.ACTIVE)
    server.notify(unique_identifier="changed-key", attributes=changed)
    assert received.notifications == 1
    answer = server.query(query_functions=[QueryFunction.QUERY_SERVER_INFORMATION])
    assert answer.vendor_identification == "test_server.py"
    assert received.queries == 1
    # Told of each message first, with its version.
    assert len(received.messages) >= 4 and set(received.messages) == {Version.V2_1}


class LoopBack:
    """A transport of the caller: straight into a handler."""

    def __init__(self, handler: Handler) -> None:
        self.handler = handler
        self.closed = 0

    def exchange(self, request: bytes) -> bytes:
        response, _role = kmipkit.respond(self.handler, request)
        return response

    def close(self) -> None:
        self.closed += 1


class Written(LoopBack):
    """The same in an encoding, with what it says of itself."""

    tls_details = kmipkit.TlsDetails("TLSv1.3", None, "X25519MLKEM768")

    def __init__(self, encoding: Encoding) -> None:
        super().__init__(Handler())
        self.encoding = encoding
        self.last = b""

    def to_ttlv(self, message: bytes) -> bytes:
        return Item.decode(message, self.encoding).encode()

    def exchange(self, request: bytes) -> bytes:
        self.last = request
        return Item.decode(super().exchange(self.to_ttlv(request))).encode(self.encoding)


class Whole(Written):
    """The same, which can do the rest too."""

    def __init__(self, encoding: Encoding, to_come: int, broken: str = "") -> None:
        super().__init__(encoding)
        self.to_come = to_come
        self.broken = broken
        self.limits: list[int] = []
        self.replies: list[bytes] = []

    def limit_next_exchange(self, timeout_ms: int) -> bool:
        self.limits.append(timeout_ms)
        return True

    def receive(self) -> bytes | None:
        # What the client sent last, as if the server sent it; then, the end.
        self.to_come -= 1
        return self.last if self.to_come >= 0 else None

    def reply(self, response: bytes) -> None:
        if self.broken:
            raise OSError(self.broken)
        self.replies.append(self.to_ttlv(response))


class Tunnel(LoopBack):
    """One that sends nothing while it is down, and says so."""

    tls_details: kmipkit.TlsDetails | None = None
    down = True

    def exchange(self, request: bytes) -> bytes:
        if self.down:
            raise kmipkit.ConfigurationError("the tunnel is not up yet")
        return super().exchange(request)


class AsyncTunnel:
    def __init__(self) -> None:
        self.tunnel = Tunnel(Handler())
        self.limits: list[int] = []

    @property
    def tls_details(self) -> kmipkit.TlsDetails | None:
        return self.tunnel.tls_details

    async def exchange(self, request: bytes) -> bytes:
        return self.tunnel.exchange(request)

    def limit_next_exchange(self, timeout_ms: int) -> None:
        self.limits.append(timeout_ms)

    def close(self) -> None:
        self.tunnel.close()


def test_a_transport_that_sent_nothing_is_kept() -> None:
    query = QueryRequest(query_functions=[QueryFunction.QUERY_OPERATIONS])
    tunnel = Tunnel(Handler())
    with Client.over(tunnel, Version.V2_1) as client:
        with pytest.raises(kmipkit.ConfigurationError, match="the tunnel is not up yet") as unsent:
            client.send(query)
        assert unsent.value.nothing_was_sent and not tunnel.closed
        tunnel.down = False
        client.send(query)
        # Asked each time what TLS agreed on.
        assert client.tls_details is None
        tunnel.tls_details = Written.tls_details
        assert client.tls_details == Written.tls_details

    async def ask() -> None:
        carried = AsyncTunnel()
        async with await kmipkit.AsyncPool.over(carried, Version.V2_1) as pool:
            with pytest.raises(kmipkit.ConfigurationError, match="not up yet") as unsent:
                await pool.send(query)
            assert unsent.value.nothing_was_sent and not carried.tunnel.closed
            carried.tunnel.down = False
            await pool.send(query)
            assert pool.tls_details is None
            carried.tunnel.tls_details = Written.tls_details
            assert pool.tls_details == Written.tls_details
            assert not carried.limits
            await pool.send(query, Call(exchange_timeout_ms=1500))
            assert carried.limits == [1500]

    asyncio.run(ask())


def test_a_transport_says_the_largest_message_it_receives() -> None:
    small = Whole(Encoding.TTLV, 1)
    small.max_message_size = 40  # type: ignore[attr-defined]
    with Client.over(small, Version.V2_1) as client:
        client.send(QueryRequest(query_functions=[QueryFunction.QUERY_OPERATIONS]))
        with pytest.raises(kmipkit.KmipError):
            client.serve(Handler())
        assert not small.replies


@pytest.mark.parametrize(
    ("encoding", "first"),
    [(Encoding.TTLV, b"B"), (Encoding.JSON, b"{"), (Encoding.XML, b"<")],
)
def test_a_transport_in_each_encoding(encoding: Encoding, first: bytes) -> None:
    written = Written(encoding)
    query = QueryRequest(query_functions=[QueryFunction.QUERY_OPERATIONS])
    with Client.over(written, Version.V2_1) as client:
        client.send(query)
        assert written.last.startswith(first)
        assert client.tls_details == Written.tls_details
        # One that says no more can do neither.
        with pytest.raises(kmipkit.ConfigurationError):
            client.send(query, Call(exchange_timeout_ms=1000))
        with pytest.raises(kmipkit.ConfigurationError):
            client.serve(Handler())
    whole = Whole(encoding, 2)
    with Client.over(whole, Version.V2_1) as client:
        client.send(query, Call(exchange_timeout_ms=1500))
        client.send(query, Call(exchange_timeout_ms=-1))
        assert whole.limits == [1500, -1]
        assert client.serve(Handler()) == ServeEnd.CLOSED
        assert len(whole.replies) == 2
    broken = Whole(encoding, 1, "the tunnel is down")
    with (
        Client.over(broken, Version.V2_1) as client,
        pytest.raises(kmipkit.ConnectionFailure, match="the tunnel is down"),
    ):
        client.serve(Handler())


def test_an_asynchronous_transport_in_json() -> None:
    written = Written(Encoding.JSON)

    class Carried:
        encoding = written.encoding
        tls_details = written.tls_details

        async def exchange(self, request: bytes) -> bytes:
            return written.exchange(request)

    async def ask() -> None:
        async with await kmipkit.AsyncPool.over(Carried(), Version.V2_1) as pool:
            await pool.send(QueryRequest(query_functions=[QueryFunction.QUERY_OPERATIONS]))
            assert pool.tls_details == Written.tls_details

    asyncio.run(ask())
    assert written.last.startswith(b"{")


class Broken:
    def exchange(self, request: bytes) -> bytes:
        raise ConnectionResetError("the tunnel is down")


def test_transport_and_handler() -> None:
    received = Received()
    transport = LoopBack(received)
    with Client.over(transport, Version.V2_1) as server:
        send_as_server(server, received)
        # A transport of the program cannot limit the time of one exchange:
        # a call that asks for it fails before anything is sent.
        before = len(received.messages)
        with pytest.raises(kmipkit.KmipError, match="cannot limit"):
            server.query(call=kmipkit.Call(exchange_timeout_ms=1000))
        assert len(received.messages) == before
        # A credential is removed once; a second time there is none.
        credential = Item.structure(
            Tag.CREDENTIAL,
            Item.enumeration(
                Tag.CREDENTIAL_TYPE, kmipkit.constants.CredentialType.USERNAME_AND_PASSWORD
            ),
            Item.structure(Tag.CREDENTIAL_VALUE, Item.text(Tag.USERNAME, "alice")),
        )
        assert not server.remove_credential(credential)
        server.add_credential(credential)
        assert server.remove_credential(credential)
        assert not server.remove_credential(credential)
    assert transport.closed == 1
    with Client.over(Broken(), Version.V2_1) as broken, pytest.raises(kmipkit.KmipError) as error:
        broken.discover_versions()
    assert "the tunnel is down" in error.value.message
    assert isinstance(error.value, kmipkit.ConnectionFailure)


def test_listener(servers: Servers) -> None:
    received = Received()
    listen = ListenerOptions(
        address="127.0.0.1:0",
        certificate_file=servers.server_certificate,
        key_file=servers.server_key,
        ca_files=(servers.ca,),
        timeout_ms=10_000,
    )
    ended: list[ServeEnd] = []
    with Listener(listen) as listener:
        assert listener.port != 0

        def accept() -> None:
            with listener.accept() as connection:
                assert (connection.peer or "").startswith("127.0.0.1:")
                assert len(connection.peer_certificate or b"") > 100
                ended.append(connection.serve(received))

        thread = threading.Thread(target=accept)
        thread.start()
        settings = options(servers, port=listener.port, version=Version.V2_1)
        with Client(settings) as server:
            send_as_server(server, received)
        thread.join()
    assert ended == [ServeEnd.CLOSED]


def listening(servers: Servers, **changes: object) -> ListenerOptions:
    base = ListenerOptions(
        address="127.0.0.1:0",
        certificate_file=servers.server_certificate,
        key_file=servers.server_key,
        ca_file=servers.ca,
        timeout_ms=10_000,
    )
    return dataclasses.replace(base, **changes)  # type: ignore[arg-type]


def test_a_closed_listener_says_where_it_was(servers: Servers) -> None:
    with Listener(listening(servers)) as listener:
        port, address = listener.port, listener.address
    assert port != 0 and (listener.port, listener.address) == (port, address)
    with pytest.raises(ValueError, match=r"ListenerOptions\.timeout_ms"):
        Listener(dataclasses.replace(listening(servers), timeout_ms=0))


def test_a_silent_server_holds_no_other(servers: Servers) -> None:
    """The handshakes are apart: the first to connect says nothing."""
    connected: list[Client] = []
    with Listener(listening(servers)) as listener:
        assert listener.address == f"127.0.0.1:{listener.port}"
        with socket.create_connection(("127.0.0.1", listener.port)) as silent:
            first = listener.incoming()
            assert first.peer == "{}:{}".format(*silent.getsockname())
            settings = options(servers, port=listener.port, version=Version.V2_1)
            thread = threading.Thread(target=lambda: connected.append(Client(settings)))
            thread.start()
            with listener.incoming() as second, second.handshake() as connection:
                thread.join(30)
                assert connected and connection.peer == second.peer
                connected[0].close()
            first.close()
        for used in first, second:
            assert used.closed
            with pytest.raises(ValueError, match="closed"):
                used.handshake()
    with pytest.raises(kmipkit.ListenerClosed):
        listener.incoming()


GOOD = "200:application/octet-stream"


def posted(servers: Servers, listener: Listener, what: str = "once") -> tuple[str, str | None]:
    """What a client that posts to `listener` is answered, and the error of accepting it."""
    said: list[str] = []
    port = listener.port
    posting = threading.Thread(target=lambda: said.append(servers.posts(port, what)))
    posting.start()
    refused = None
    try:
        with listener.accept() as connection:
            assert connection.serve(Handler()) == ServeEnd.CLOSED
    except kmipkit.TlsError as error:
        refused = str(error)
    posting.join(30)
    return said[0], refused


def test_common_listener_that_knows_its_servers(servers: Servers) -> None:
    """The client of the tests has the Common Name `client`, and no host name."""
    for names in (["client"], ("kms.example.com", "client")):
        its = listening(servers, https=True, server_names=names, allow_common_name=True)
        with Listener(its) as listener:
            assert posted(servers, listener) == (GOOD, None)
    for name, allowed, why in (
        ("kms.example.com", True, "ostname mismatch"),
        ("client", False, "Subject Alternative Name"),
    ):
        its = listening(servers, https=True, server_names=[name], allow_common_name=allowed)
        with Listener(its) as listener:
            answer, refused = posted(servers, listener)
            assert answer == "closed"
            assert refused is not None and why in refused
    for wrong in ("client", [None], [b"client"]):
        with pytest.raises(TypeError):
            Listener(listening(servers, server_names=wrong))


def test_common_listener_that_looks_for_what_was_revoked(
    servers: Servers, tmp_path: pathlib.Path
) -> None:
    folder = pathlib.Path(servers.ca).parent
    none, revoked = ((folder / name).read_bytes() for name in ("ca.crl", "revoked.crl"))
    lists = tmp_path / "lists.crl"
    lists.write_bytes(none)
    with Listener(listening(servers, https=True, crl_file=lists)) as listener:
        for content, good in ((none, True), (revoked, False), (none, True)):
            lists.write_bytes(content)
            answer, refused = posted(servers, listener)
            assert answer == (GOOD if good else "closed")
            assert good or (refused is not None and "certificate revoked" in refused)
    for content, good in ((none, True), (revoked, False)):
        lists.write_bytes(content)
        for given in ({"crl_pem": content}, {"crl_files": [lists]}):
            with Listener(listening(servers, https=True, **given)) as listener:
                assert (posted(servers, listener)[0] == GOOD) == good
    both = pathlib.Path(servers.ca).read_bytes() + none
    with pytest.raises(kmipkit.ConfigurationError) as wrong:
        Listener(listening(servers, ca_file=None, ca_pem=both))
    assert wrong.value.values is not None and wrong.value.values.setting == "ca_pem"


def test_the_options_of_a_listener_show_no_secret() -> None:
    shown = repr(ListenerOptions(address="a:1", https_path="/kmip?token=hunter2", key_pem=b"key"))
    assert "address='a:1'" in shown and "https_path='/kmip'" in shown
    assert "hunter2" not in shown and "key_pem" not in shown


def test_a_signal_before_the_handler_begins_refuses_the_request(
    servers: Servers, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Python raises it as the function that C called is about to start."""

    class Interrupted(Exception):
        pass

    def interrupt(*_: object) -> None:
        raise Interrupted

    seen: list[object] = []
    raised: list[object] = []
    answers: list[object] = []

    class Puts(Handler):
        def on_put(self, request: PutRequest) -> None:
            seen.append(request.unique_identifier)

    def push(port: int) -> None:
        with Client(options(servers, port=port, version=Version.V2_1)) as server:
            for name in ("lost", "kept"):
                if name == "lost":
                    time.sleep(0.3)  # `serve` waits in C meanwhile
                    signal.raise_signal(signal.SIGINT)
                try:
                    server.put(
                        unique_identifier=name,
                        put_function=PutFunction.NEW,
                        object=symmetric_key(),
                    )
                    answers.append("accepted")
                except kmipkit.ServerError as error:
                    answers.append(error.result_reason)

    monkeypatch.setattr("sys.unraisablehook", lambda lost: raised.append(lost.exc_type))
    before = signal.signal(signal.SIGINT, interrupt)
    try:
        with Listener(listening(servers)) as listener:
            pushing = threading.Thread(target=push, args=(listener.port,))
            pushing.start()
            with listener.accept() as connection:
                assert connection.serve(Puts()) == ServeEnd.CLOSED
            pushing.join(30)
    finally:
        signal.signal(signal.SIGINT, before)
    assert raised == [Interrupted]
    assert answers == [ResultReason.GENERAL_FAILURE, "accepted"] and seen == ["kept"]


@pytest.mark.parametrize("left", [0, 16])
def test_what_is_left_of_a_function_that_did_not_run_is_no_answer(
    servers: Servers, monkeypatch: pytest.MonkeyPatch, left: int
) -> None:
    """C receives what was in the place of its result: a 0, at times, or a reason."""
    monkeypatch.setattr("kmipkit.serve._Functions._put", lambda *_: left)
    with Listener(listening(servers)) as listener:
        port = listener.port

        def serve() -> None:
            with listener.accept() as connection:
                connection.serve(Received())

        serving = threading.Thread(target=serve)
        serving.start()
        with Client(options(servers, port=port, version=Version.V2_1)) as server:
            with pytest.raises(kmipkit.ServerError) as refused:
                server.put(
                    unique_identifier="lost", put_function=PutFunction.NEW, object=symmetric_key()
                )
            assert refused.value.result_reason == ResultReason.GENERAL_FAILURE
        serving.join(30)


def test_common_listener_that_nobody_holds(servers: Servers) -> None:
    """A connection that says nothing, and one that posts beside it."""
    with Listener(listening(servers, https=True)) as listener:
        assert posted(servers, listener, "silent") == (GOOD, None)
    one = listening(servers, https=True, max_handshakes_per_address=1, accept_timeout_ms=300)
    with Listener(one) as listener:
        said: list[str] = []
        port = listener.port
        posting = threading.Thread(target=lambda: said.append(servers.posts(port, "silent")))
        posting.start()
        while posting.is_alive():
            # Its time ends, or the handshake of the one that says nothing.
            with pytest.raises((kmipkit.TimeoutFailure, kmipkit.TlsError)):
                listener.accept()
        assert said == ["closed"]
    with pytest.raises(ValueError, match="max_handshakes"):
        Listener(listening(servers, max_handshakes=-1))


def test_common_listener_that_takes_so_many_items(servers: Servers) -> None:
    """A request of more items than the listener takes, and the same with no such limit."""
    for most in (2, 0):
        heard: list[Version] = []

        class Hears(Handler):
            def on_message(self, version: Version) -> None:
                heard.append(version)  # noqa: B023 - it is called in this turn

        said: list[str] = []
        with Listener(listening(servers, https=True, max_message_items=most)) as listener:
            port = listener.port

            def ask() -> None:
                said.append(servers.posts(port, "once"))  # noqa: B023 - as above

            posting = threading.Thread(target=ask)
            posting.start()
            with listener.accept() as connection:
                assert connection.serve(Hears()) == ServeEnd.CLOSED
            posting.join(30)
        assert said == [GOOD]
        assert len(heard) == (0 if most else 1)
    with pytest.raises(ValueError, match="max_message_items"):
        Listener(listening(servers, max_message_items=-1))


def handshake(servers: Servers, listen: ListenerOptions, **client: object) -> bool:
    """One connection from a client to a listener: whether TLS agreed. If
    not, both sides say so with a `TlsError`."""
    accepted: list[BaseException | None] = []
    with Listener(listen) as listener:

        def accept() -> None:
            try:
                listener.accept().close()
                accepted.append(None)
            except kmipkit.TlsError as error:
                accepted.append(error)

        thread = threading.Thread(target=accept)
        thread.start()
        server = None
        # One version of KMIP: connecting is the TLS handshake and no more.
        with contextlib.suppress(kmipkit.TlsError):
            server = Client(options(servers, port=listener.port, version=Version.V2_1, **client))
        # The client stays until the listener has accepted. In TLS 1.3 its
        # handshake ends first, and a listener whose peer hangs up before it
        # has written its session tickets says, on Windows, that the
        # handshake failed.
        thread.join(30)
        connected = server is not None
        if server is not None:
            server.close()
    assert len(accepted) == 1 and (accepted[0] is None) == connected
    return connected


def test_a_listener_chooses_its_minimum_tls_version_and_its_ciphers(servers: Servers) -> None:
    """The certificates of the tests have elliptic curve keys."""
    at_most_1_2 = {"maximum_tls_version": TlsVersion.TLS_1_2}
    only_1_3 = {"minimum_tls_version": TlsVersion.TLS_1_3}
    assert handshake(servers, listening(servers), **at_most_1_2)
    listen = listening(servers, minimum_tls_version=TlsVersion.TLS_1_3)
    assert not handshake(servers, listen, **at_most_1_2)
    assert handshake(servers, listen)

    listen = listening(servers, cipher_list="ECDHE-ECDSA-AES256-GCM-SHA384")
    assert not handshake(
        servers, listen, cipher_list="ECDHE-ECDSA-AES128-GCM-SHA256", **at_most_1_2
    )
    assert handshake(servers, listen, cipher_list="ECDHE-ECDSA-AES256-GCM-SHA384", **at_most_1_2)

    listen = listening(servers, cipher_suites="TLS_AES_256_GCM_SHA384")
    assert not handshake(servers, listen, cipher_suites="TLS_AES_128_GCM_SHA256", **only_1_3)
    assert handshake(servers, listen, cipher_suites="TLS_AES_256_GCM_SHA384", **only_1_3)

    # A list OpenSSL does not have is said when the listener is made.
    with pytest.raises(kmipkit.ConfigurationError):
        Listener(listening(servers, cipher_list="NO-SUCH-CIPHER"))


@pytest.mark.parametrize("accept_timeout_ms", [None, -1])
def test_closing_interrupts_an_accept_that_waits(
    servers: Servers, accept_timeout_ms: int | None
) -> None:
    """With the default accept timeout (5 minutes) and with none."""
    listener = Listener(listening(servers, accept_timeout_ms=accept_timeout_ms))
    raised: list[BaseException] = []
    returned: list[float] = []

    def accept() -> None:
        try:
            listener.accept()
        except BaseException as error:  # noqa: BLE001
            raised.append(error)
        returned.append(time.monotonic())

    thread = threading.Thread(target=accept)
    thread.start()
    time.sleep(0.1)
    assert not listener.closed
    closing = time.monotonic()
    listener.close()
    assert listener.closed
    thread.join(5)
    assert not thread.is_alive()
    assert returned and returned[0] - closing < 1.0
    assert len(raised) == 1 and isinstance(raised[0], kmipkit.ListenerClosed)
    closed = raised[0]
    assert closed.kind == Status.LISTENER_CLOSED and closed.nothing_was_sent
    assert "stop accepting" in (closed.hint or "")
    assert "Listener.close" in (closed.hint or "")
    with pytest.raises(kmipkit.ListenerClosed) as after:
        listener.accept()
    assert after.value.kind == Status.LISTENER_CLOSED
    assert "stop accepting" in (after.value.hint or "")
    listener.close()


@contextlib.contextmanager
def connected(
    servers: Servers, listener: Listener, port: int
) -> Iterator[tuple[Client, kmipkit.Connection]]:
    """A connection to `listener`, and the client that made it at `port`."""
    accepted: list[kmipkit.Connection] = []
    thread = threading.Thread(target=lambda: accepted.append(listener.accept()))
    thread.start()
    client = options(servers, port=port, version=Version.V2_1, retry=kmipkit.Retry())
    with Client(client) as server:
        thread.join(30)
        with accepted[0] as connection:
            yield server, connection


@pytest.mark.parametrize("honest", [False, True])
def test_a_message_has_a_deadline_however_its_bytes_are_spread(
    servers: Servers, honest: bool
) -> None:
    """A client whose bytes trickle, each well within the timeout, is cut at
    the message timeout; one that is only slow is served."""
    received = Received()
    ended: list[object] = []
    changed = Attributes()
    changed.add_enumeration(Tag.STATE, State.ACTIVE)
    notify = NotifyRequest(unique_identifier="changed-key", attributes=changed)
    listen = listening(servers, timeout_ms=60_000, message_timeout_ms=60_000 if honest else 1_000)
    with Listener(listen) as listener:
        relay = Relay(listener.port, 0.001 if honest else 0.1, of_client=True)
        try:
            with connected(servers, listener, relay.port) as (client, connection):
                relay.mode = TRICKLE

                def serve() -> None:
                    try:
                        ended.append(connection.serve(received))
                    except kmipkit.KmipError as error:
                        ended.append(error)

                thread = threading.Thread(target=serve)
                started = time.monotonic()
                thread.start()
                if honest:
                    client.send(notify)
                    client.close()
                    thread.join(30)
                    assert ended == [ServeEnd.CLOSED]
                    assert received.notifications == 1
                else:
                    with pytest.raises(kmipkit.ConnectionFailure):
                        client.send(notify)
                    thread.join(30)
                    assert time.monotonic() - started < 15
                    assert len(ended) == 1 and isinstance(ended[0], kmipkit.TimeoutFailure)
                    assert "ListenerOptions.message_timeout_ms" in (ended[0].hint or "")
                    assert not received.notifications
        finally:
            relay.close()


def test_closing_a_connection_ends_a_serve_that_waits(servers: Servers) -> None:
    raised: list[BaseException] = []
    inside: list[tuple[str | None, bytes | None]] = []
    with (
        Listener(listening(servers, timeout_ms=-1, message_timeout_ms=-1)) as listener,
        connected(servers, listener, listener.port) as (client, connection),
    ):

        class Asks(Received):
            def on_message(self, version: int) -> None:
                inside.append((connection.peer, connection.peer_certificate))

        def serve() -> None:
            try:
                connection.serve(Asks())
            except BaseException as error:  # noqa: BLE001
                raised.append(error)

        thread = threading.Thread(target=serve)
        thread.start()
        # Answered: it serves, and waits for the next one.
        client.query(query_functions=[QueryFunction.QUERY_OPERATIONS])
        closing = time.monotonic()
        connection.close()
        thread.join(15)
        assert not thread.is_alive() and time.monotonic() - closing < 15
        assert len(raised) == 1 and isinstance(raised[0], kmipkit.ConnectionFailure)
        assert "closed by this program" in str(raised[0])
        assert "Connection.close" in (raised[0].hint or "")
        assert raised[0].closed_here
        connection.close()
        # Who asks is known in the handler, and once it is closed.
        ((peer, certificate),) = inside
        assert (peer or "").startswith("127.0.0.1:")
        assert len(certificate or b"") > 100
        assert connection.closed
        assert (connection.peer, connection.peer_certificate) == (peer, certificate)


def test_an_accept_that_does_not_wait(servers: Servers) -> None:
    with Listener(listening(servers, accept_timeout_ms=0)) as listener:
        started = time.monotonic()
        with pytest.raises(kmipkit.TimeoutFailure):
            listener.accept()
        assert time.monotonic() - started < 5


def test_receive_and_reply_one_by_one(servers: Servers) -> None:
    answered: list[int] = []
    with (
        Listener(listening(servers)) as listener,
        connected(servers, listener, listener.port) as (client, connection),
    ):

        def serve() -> None:
            while (request := connection.receive()) is not None:
                connection.reply(kmipkit.respond(Handler(), request)[0])
                answered.append(len(request))

        thread = threading.Thread(target=serve)
        thread.start()
        for _ in range(2):
            client.query(query_functions=[QueryFunction.QUERY_OPERATIONS])
        client.close()
        thread.join(30)
        assert not thread.is_alive() and len(answered) == 2


@pytest.mark.parametrize(
    ("what", "answers", "hand_over"),
    [
        (
            "unreadable",
            "200:application/json 200:text/xml 200:application/octet-stream",
            True,
        ),
        ("unreadable", "400:text/plain 400:text/plain 200:application/octet-stream", False),
        ("head", "400:text/plain", False),
        ("large", "413:text/plain", False),
    ],
)
def test_common_listener_that_reads_what_it_cannot(
    servers: Servers, what: str, answers: str, hand_over: bool
) -> None:
    """What a listener over HTTPS answers, and what the program is told."""
    options = listening(servers, https=True, hand_over_unreadable=hand_over)
    said: list[str] = []
    with Listener(options) as listener:
        port = listener.port
        posting = threading.Thread(target=lambda: said.append(servers.posts(port, what)))
        posting.start()
        connection = listener.accept()

        def encoding() -> Encoding:
            return connection.encoding

        assert encoding() is Encoding.TTLV
        inside: list[Encoding] = []

        class Asks(Handler):
            def on_message(self, version: Version) -> None:
                inside.append(connection.encoding)

        if hand_over:
            # What cannot be read is answered as what is not KMIP.
            failure = kmipkit.respond(Handler(), b"\0")[0]
            with pytest.raises(kmipkit.InvalidResponse) as json:
                connection.serve(Asks())
            assert '"secret"' not in str(json.value)
            assert encoding() is Encoding.JSON
            connection.reply(failure)
            with pytest.raises(kmipkit.InvalidResponse):
                connection.receive()
            assert encoding() is Encoding.XML
            connection.reply(failure)
        if what == "unreadable":
            assert connection.serve(Asks()) == ServeEnd.CLOSED
            assert inside == [Encoding.TTLV]
        else:
            with pytest.raises(kmipkit.HttpError):
                connection.receive()
            assert connection.receive() is None
        posting.join(30)
        assert said == [answers]
        connection.close()
        with pytest.raises(kmipkit.ClosedError):
            _ = connection.encoding


@pytest.mark.parametrize(
    ("what", "answers", "failure"),
    [
        ("balanced", "200:application/octet-stream", None),
        ("cut", "closed", kmipkit.ConnectionFailure),
        ("slow", "closed", kmipkit.TimeoutFailure),
    ],
)
def test_common_listener_behind_a_balancer(
    servers: Servers, what: str, answers: str, failure: type[Exception] | None
) -> None:
    """The header of a balancer, before the TLS handshake."""
    options = listening(servers, https=True, handshake_timeout_ms=300 if what == "slow" else None)
    said: list[str] = []
    with Listener(options) as listener:
        port = listener.port
        posting = threading.Thread(target=lambda: said.append(servers.posts(port, what)))
        posting.start()
        incoming = listener.incoming()
        with socket.socket(fileno=socket.dup(incoming.fileno())) as tcp:
            assert tcp.getsockname()[1] == port
        assert incoming.read_exactly(0) == b""
        with pytest.raises((ValueError, OverflowError)):
            incoming.read_exactly(-1)
        if failure is None:
            start = incoming.read_exactly(16)
            assert start == b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c"
            rest = incoming.read_exactly(int.from_bytes(start[14:], "big"))
            assert rest == bytes([192, 0, 2, 7, 192, 0, 2, 1, 0x9D, 0x78, 0x16, 0x40])
            with incoming.handshake() as connection:
                assert connection.serve(Handler()) == ServeEnd.CLOSED
        else:
            with pytest.raises(failure):
                incoming.read_exactly(16)
            incoming.close()
        with pytest.raises(kmipkit.ClosedError):
            incoming.read_exactly(1)
        with pytest.raises(kmipkit.ClosedError):
            incoming.fileno()
        posting.join(30)
        assert said == [answers]


@pytest.mark.parametrize("waits", [False, True])
def test_common_pool_closed_at_once(servers: Servers, waits: bool) -> None:
    asked, goes_on = threading.Event(), threading.Event()

    def hook(message: Item) -> kmipkit.Send:
        asked.set()
        assert goes_on.wait(30)
        return kmipkit.Send()

    pool = Pool(options(servers, request_hook=hook), 1)
    answers: list[object] = []
    client = pool.acquire()
    sending = threading.Thread(target=lambda: answers.append(client.discover_versions()))
    sending.start()
    assert asked.wait(30)
    if waits:
        threading.Timer(0.2, goes_on.set).start()
        pool.close()
        assert goes_on.is_set()
    else:
        pool.close_now()
        assert sending.is_alive() and not answers
    assert pool.closed
    for refused in (pool.acquire, client.discover_versions):
        with pytest.raises(kmipkit.ClosedError):
            refused()
    goes_on.set()
    sending.join(30)
    assert len(answers) == 1
    pool.close()


@pytest.mark.parametrize("session", ["ticket-1.3", "ticket-1.2", "id-1.2"])
def test_common_listener_whose_client_comes_back(servers: Servers, session: str) -> None:
    """It has a TLS session of another server to offer."""
    said: list[str] = []
    certificates: list[bytes | None] = []
    with Listener(listening(servers, https=True)) as listener:
        port = listener.port
        coming = threading.Thread(target=lambda: said.append(servers.posts(port, session)))
        coming.start()
        for _ in range(2):
            with listener.accept() as connection:
                certificates.append(connection.peer_certificate)
                assert connection.serve(Handler()) == ServeEnd.CLOSED
        coming.join(30)
    assert said == ["200:application/octet-stream 200:application/octet-stream"]
    assert certificates[0] and certificates[0] == certificates[1]


def test_a_handler_closes_its_connection(servers: Servers) -> None:
    raised: list[BaseException] = []
    with (
        Listener(listening(servers)) as listener,
        connected(servers, listener, listener.port) as (client, connection),
    ):

        class Closes(Handler):
            closed = False

            def on_message(self, version: Version) -> None:
                with pytest.raises(RuntimeError):
                    connection.receive()
                connection.close()
                self.closed = connection.closed

        handler = Closes()

        def serve() -> None:
            try:
                connection.serve(handler)
            except BaseException as error:  # noqa: BLE001
                raised.append(error)

        thread = threading.Thread(target=serve)
        thread.start()
        with pytest.raises(kmipkit.KmipError):
            client.query(query_functions=[QueryFunction.QUERY_OPERATIONS])
        thread.join(30)
        assert not thread.is_alive() and handler.closed
        assert len(raised) == 1 and isinstance(raised[0], kmipkit.ConnectionFailure)
        assert raised[0].closed_here and connection._life.freed
        with pytest.raises(kmipkit.ClosedError):
            connection.receive()
        connection.close()


def test_the_client_correlation_value_arrives() -> None:
    sent: list[bytes] = []

    class Keeping(LoopBack):
        def exchange(self, request: bytes) -> bytes:
            sent.append(request)
            return super().exchange(request)

    query = QueryRequest(query_functions=[QueryFunction.QUERY_OPERATIONS])
    with Client.over(Keeping(Handler()), Version.V2_1) as client:
        client.send(query)
        client.send(query, call=Call(client_correlation_value="order-1234"))
        batch = Batch(client, client_correlation_value="order-5678")
        batch.add(query)
        batch.send()
    assert b"order-" not in sent[0]
    assert b"order-1234" in sent[1]
    assert b"order-5678" in sent[2]


def value_of(structure: Item, tag: int) -> object:
    child = structure.child(tag)
    return None if child is None else child.value


def test_a_batch_sends_the_values_of_a_later_version_as_given_when_asked() -> None:
    sent: list[bytes] = []

    class Keeping(LoopBack):
        def exchange(self, request: bytes) -> bytes:
            sent.append(request)
            return super().exchange(request)

    # ML-KEM is of KMIP 3.0.
    later = operations.LocateRequest(
        attributes=Attributes().add_enumeration(
            Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.ML_KEM_768
        )
    )
    with Client.over(Keeping(Handler()), Version.V2_1) as client:
        batch = client.batch()
        with pytest.raises(kmipkit.InvalidRequest) as refused:
            batch.add(later)
        assert refused.value.is_not_in_version and not sent
        batch.values_as_given = True
        batch.add(later)
        batch.send()
    assert len(sent) == 1


def test_the_fields_of_the_header_a_program_says_arrive() -> None:
    sent: list[Item] = []

    class Keeping(LoopBack):
        def exchange(self, request: bytes) -> bytes:
            header = Item.decode(request).child(Tag.REQUEST_HEADER)
            assert header is not None
            sent.append(header)
            return super().exchange(request)

    query = QueryRequest(query_functions=[QueryFunction.QUERY_OPERATIONS])
    fields = HeaderFields(
        maximum_response_size=4096,
        attestation_capable=False,
        attestation_types=[AttestationType.TPM_QUOTE, AttestationType.SAML_ASSERTION],
        server_correlation_value="answer-1",
        time_stamp=TimeStamp.AT,
        time_stamp_at=7,
    )
    with Client.over(Keeping(Handler()), Version.V2_1) as client:
        batch = Batch(client, header_fields=fields, any_order=True)
        batch.add(query)
        client.send(query)
        client.send(query, call=Call(header_fields=fields))
        batch.send()
    for tag in (Tag.MAXIMUM_RESPONSE_SIZE, Tag.TIME_STAMP, Tag.BATCH_ORDER_OPTION):
        assert sent[0].child(tag) is None
    for header in sent[1:]:
        assert value_of(header, Tag.MAXIMUM_RESPONSE_SIZE) == 4096
        assert value_of(header, Tag.ATTESTATION_CAPABLE_INDICATOR) is False
        types = [each.value for each in header if each.tag == Tag.ATTESTATION_TYPE]
        assert types == [AttestationType.TPM_QUOTE, AttestationType.SAML_ASSERTION]
        assert value_of(header, Tag.SERVER_CORRELATION_VALUE) == "answer-1"
        time_stamp = header.child(Tag.TIME_STAMP)
        assert time_stamp is not None
        assert time_stamp.type == ItemType.DATE_TIME
    assert sent[1].child(Tag.BATCH_ORDER_OPTION) is None
    assert value_of(sent[2], Tag.BATCH_ORDER_OPTION) is False

    with Client.over(LoopBack(Handler()), Version.V3_0) as client:
        with pytest.raises(kmipkit.InvalidRequest):
            batch = Batch(client, any_order=True)
            batch.add(query)
            batch.send()  # 3.0 has no Batch Order Option
        for size in (0, -1):
            with pytest.raises(ValueError, match="maximum_response_size must be above 0"):
                fields = HeaderFields(maximum_response_size=size)
                client.send(query, call=Call(header_fields=fields))
        with pytest.raises(TypeError, match=r"Call\.header_fields"):
            client.send(query, call=Call(header_fields=cast(Any, {"time_stamp": 1})))


VENDOR_OPERATION = 0x8000_0001
"""The one of a vendor the server of the tests has: it answers its payload."""


def test_the_fields_of_a_vendor_go_in_one_request_of_a_batch() -> None:
    sent: list[Item] = []

    def field(value: int) -> Item:
        return Item.integer(0x54FFFF, value)

    class Keeping(LoopBack):
        def exchange(self, request: bytes) -> bytes:
            sent.append(Item.decode(request))
            return super().exchange(request)

    class Extended(Handler):
        def on_query(
            self, request: QueryRequest, version: int, response: QueryResponse
        ) -> QueryResponse | None:
            return dataclasses.replace(response, extensions=(field(9),))

    query = QueryRequest(query_functions=[QueryFunction.QUERY_OPERATIONS])
    with Client.over(Keeping(Extended()), Version.V2_1) as client:
        batch = client.batch()
        first = batch.add(query)
        second = batch.add(query)
        asked = batch.add_operation(VENDOR_OPERATION, [Item.text(Tag.COMMENT, "hello")])
        batch.extensions(second, [field(1), field(2)])
        batch.extensions(second, [field(3)])  # Added after those of before.
        batch.extensions(asked, [field(4)])
        batch.ephemeral(asked)
        with pytest.raises(ValueError, match="receipt"):
            batch.extensions(client.batch().add(query), [field(5)])
        with pytest.raises(TypeError, match="extensions"):
            batch.extensions(first, cast(Any, None))
        with pytest.raises(TypeError, match="extensions"):
            batch.extensions(first, cast(Any, [None]))
        results = batch.send()
    # Those of a response are read there too.
    assert [each.value for each in results.get(first).extensions] == [9]
    items = [each for each in sent[0] if each.tag == Tag.BATCH_ITEM]
    payloads = [each.child(Tag.REQUEST_PAYLOAD) for each in items]
    fields = [
        [each.value for each in payload or () if each.tag == 0x54FFFF] for payload in payloads
    ]
    assert fields == [[], [1, 2, 3], [4]]
    assert [each.tag for each in payloads[2] or ()] == [Tag.COMMENT, 0x54FFFF]
    assert items[2].child(Tag.EPHEMERAL) is not None


def test_a_batch_has_what_was_in_the_request_when_it_was_added() -> None:
    """What is changed after `add` is not sent."""
    sent: list[Item] = []

    class Recorder(LoopBack):
        def exchange(self, request: bytes) -> bytes:
            sent.append(Item.decode(request))
            return super().exchange(request)

    attributes = Attributes().add_name("first")
    secret = bytearray(b"secret")
    field = Item.structure(0x54FFFF, Item.integer(0x54FFFE, 1))
    client = Client.over(Recorder(Handler()), Version.V2_1)
    batch = client.batch()
    destroy = DestroyRequest(unique_identifier="k1")
    create = CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)
    query = QueryRequest(query_functions=[QueryFunction.QUERY_OPERATIONS])
    encrypt = EncryptRequest(unique_identifier="k1", data=secret)
    receipts = [batch.add(each) for each in (destroy, create, query, encrypt)]
    batch.extensions(receipts[0], [field])
    batch.add_operation(VENDOR_OPERATION, [field])
    destroy.unique_identifier = None
    attributes.add_contact_information("later")
    cast(list[int], query.query_functions).append(QueryFunction.QUERY_OBJECTS)
    field.add(Item.integer(0x54FFFE, 2))
    secret[:] = bytes(len(secret))  # A buffer can be erased at once.
    with client:
        batch.send()
    payloads: list[Any] = [
        each.child(Tag.REQUEST_PAYLOAD) for each in sent[0].children(Tag.BATCH_ITEM)
    ]
    assert value_of(payloads[0], Tag.UNIQUE_IDENTIFIER) == "k1"
    assert len(payloads[0].child(0x54FFFF)) == 1
    assert len(payloads[1].child(Tag.ATTRIBUTES)) == 1
    assert len(payloads[2]) == 1
    assert len(payloads[4].child(0x54FFFF)) == 1
    assert value_of(payloads[3], Tag.DATA) == b"secret"


def test_the_payload_of_a_response_that_cannot_be_read() -> None:
    class Wrong(LoopBack):
        """An Operation in the answer of a Query is an Integer."""

        def exchange(self, request: bytes) -> bytes:
            operation = b"\x42\x00\x5c%c\x00\x00\x00\x04\x00\x00\x00\x1e"
            return super().exchange(request).replace(operation % 5, operation % 2, 1)

    with Client.over(Wrong(Handler()), Version.V2_1) as client:
        batch = client.batch()
        query = batch.query(query_functions=[QueryFunction.QUERY_OPERATIONS])
        read = batch.discover_versions()
        results = batch.send()
    with pytest.raises(kmipkit.InvalidResponse):
        results.get(query)
    assert any(each.type == ItemType.INTEGER for each in results.payload(query))
    with pytest.raises(ValueError, match="get gives it"):
        results.payload(read)


def test_an_operation_of_a_vendor(servers: Servers) -> None:
    hello = Item.text(Tag.COMMENT, "hello")
    small = HeaderFields(maximum_response_size=64)
    with Client(options(servers)) as client:
        answer = client.send_operation(VENDOR_OPERATION, [hello])
        assert answer.tag == Tag.RESPONSE_PAYLOAD
        assert value_of(answer, Tag.COMMENT) == "hello"
        assert len(client.send_operation(VENDOR_OPERATION)) == 0
        with pytest.raises(kmipkit.InvalidRequest):
            client.send_operation(0x7FFF_FFFF)
        with pytest.raises(TypeError, match="payload"):
            client.send_operation(VENDOR_OPERATION, cast(Any, ["hello"]))
        with pytest.raises(TypeError, match="payload"):
            client.send_operation(VENDOR_OPERATION, cast(Any, None))
        with pytest.raises(kmipkit.ServerError) as refused:
            client.send_operation(0x8000_0002)
        assert refused.value.result_reason == ResultReason.OPERATION_NOT_SUPPORTED
        with pytest.raises(kmipkit.ServerError) as refused:
            client.send_operation(VENDOR_OPERATION, [hello], Call(header_fields=small))
        assert refused.value.result_reason == ResultReason.RESPONSE_TOO_LARGE

        batch = Batch(client, error_continuation=BatchErrorContinuationOption.CONTINUE)
        first = batch.add_operation(VENDOR_OPERATION, [hello])
        unknown = batch.add_operation(0x8000_0002)
        found = batch.query(query_functions=[QueryFunction.QUERY_OPERATIONS])
        results = batch.send()
        assert value_of(results.get(first), Tag.COMMENT) == "hello"
        assert isinstance(results.error(unknown), kmipkit.ServerError)
        operations = results.get(found).operations
        assert operations
        with pytest.raises(ValueError, match="get gives it"):
            results.payload(found)
        assert value_of(results.payload(first), Tag.COMMENT) == "hello"
        with pytest.raises(kmipkit.ServerError):
            results.payload(unknown)
        with pytest.raises(ValueError, match="not of a request of this batch"):
            results.payload(client.batch().add_operation(VENDOR_OPERATION))
        for number in (0x7FFF_FFFF, 0x9000_0000):
            with pytest.raises(kmipkit.InvalidRequest, match="nor of a vendor") as wrong:
                batch.add_operation(number)
            assert wrong.value.nothing_was_sent
        assert len(batch) == 3

    # What the connection says, a call says over it.
    large = Call(header_fields=HeaderFields(maximum_response_size=100_000))
    with Client(options(servers, header_fields=small)) as client:
        with pytest.raises(kmipkit.ServerError):
            client.send_operation(VENDOR_OPERATION, [hello])
        client.send_operation(VENDOR_OPERATION, [hello], large)

    async def run() -> None:
        async with await AsyncPool.connect(options(servers), 2) as pool:
            answer = await pool.send_operation(VENDOR_OPERATION, [hello])
            assert value_of(answer, Tag.COMMENT) == "hello"
            with pytest.raises(kmipkit.InvalidRequest):
                await pool.send_operation(0x7FFF_FFFF)
            batch = pool.batch()
            asked = batch.add_operation(VENDOR_OPERATION, [hello])
            assert value_of((await batch.send()).get(asked), Tag.COMMENT) == "hello"

    asyncio.run(run())


def test_a_serving_loop_survives_timeouts_and_ends_when_closed(servers: Servers) -> None:
    received = Received()
    timeouts: list[int] = []
    served: list[ServeEnd] = []
    ended: list[BaseException] = []
    with Listener(listening(servers, accept_timeout_ms=50)) as listener:

        def serve() -> None:
            while True:
                try:
                    connection = listener.accept()
                except kmipkit.TimeoutFailure as timeout:
                    assert "accept again" in (timeout.hint or "")
                    timeouts.append(1)
                    continue
                except kmipkit.ListenerClosed as closed:
                    ended.append(closed)
                    return
                with connection:
                    served.append(connection.serve(received))

        thread = threading.Thread(target=serve)
        thread.start()
        deadline = time.monotonic() + 10
        while len(timeouts) < 3 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert len(timeouts) >= 3
        with Client(options(servers, port=listener.port, version=Version.V2_1)) as server:
            send_as_server(server, received)
        before = len(timeouts)
        while len(timeouts) <= before and time.monotonic() < deadline:
            time.sleep(0.01)
        listener.close()
        thread.join(5)
        assert not thread.is_alive()
    assert served == [ServeEnd.CLOSED]
    assert len(timeouts) > before
    assert len(ended) == 1


def test_async_raw_send_gives_the_payload_whole(servers: Servers) -> None:
    """The attribute the server of the test writes against KMIP (a Short
    Unique Identifier as a Text String) is there, whether nobody, the call or
    the pool's settings say to keep such attributes apart."""
    with Client(options(servers)) as client:
        key = create_key(client, "python-async-raw")
    attributes_of = operations.GetAttributesRequest(unique_identifier=key)
    keep = Call(unreadable_attributes=UnreadableAttributes.KEEP)

    async def run() -> None:
        kept_options = options(servers, unreadable_attributes=UnreadableAttributes.KEEP)
        async with (
            await AsyncPool.connect(options(servers), 2) as pool,
            await AsyncPool.connect(kept_options, 1) as kept,
        ):
            payloads = await asyncio.gather(
                pool.send_raw(attributes_of),
                pool.send_raw(attributes_of, keep),
                kept.send_raw(attributes_of),
            )
            for payload in payloads:
                assert payload.tag == Tag.RESPONSE_PAYLOAD
                attributes = payload.child(Tag.ATTRIBUTES)
                assert attributes is not None
                short_id = attributes.child(Tag.SHORT_UNIQUE_IDENTIFIER)
                assert short_id is not None and short_id.type == ItemType.TEXT_STRING
            # A typed answer does set it apart.
            typed = await kept.get_attributes(unique_identifier=key)
            assert len(typed.unread_attributes) == 1
            with pytest.raises(kmipkit.ServerError):
                await pool.send_raw(operations.GetRequest(unique_identifier="no-such-object"))
            got = await pool.send_raw(operations.GetRequest(unique_identifier=key))
            object_type = got.child(Tag.OBJECT_TYPE)
            assert object_type is not None and object_type.value == ObjectType.SYMMETRIC_KEY
            await pool.destroy(unique_identifier=key)

    asyncio.run(run())
    assert servers.stored() == 0


def test_async_pool(servers: Servers) -> None:
    async def run() -> None:
        async with await AsyncPool.connect(options(servers), 3) as pool:
            assert pool.version == Version.V2_1
            assert pool.size == 3 and pool.idle == 1
            ask = operations.GetRequest(unique_identifier="a-key")
            await pool.validate_request(ask)
            assert "a-key" in await pool.preview_request(ask)
            with pytest.raises(kmipkit.InvalidRequest) as not_in_version:
                await pool.validate_request(
                    operations.GetRequest(unique_identifier=Id.name("a-key"))
                )
            assert not_in_version.value.is_not_in_version

            async def create_and_destroy(name: str) -> str:
                created = await pool.create(
                    object_type=ObjectType.SYMMETRIC_KEY, attributes=aes_attributes(name)
                )
                destroyed = await pool.destroy(unique_identifier=created.unique_identifier)
                assert isinstance(destroyed.unique_identifier, str)
                return destroyed.unique_identifier

            keys = await asyncio.gather(
                *(create_and_destroy(f"python-async-{n}") for n in range(6))
            )
            assert len(set(keys)) == 6

            with pytest.raises(kmipkit.ServerError) as refused:
                await pool.get(unique_identifier="no-such-object")
            assert refused.value.result_reason != 0

            # A request the library cannot read fails at once.
            with pytest.raises(kmipkit.InvalidArgument):
                await pool.send(
                    operations.GetRequest(unique_identifier=Id(77, None, 0))  # type: ignore[arg-type]
                )

            batch = pool.batch()
            created = batch.create(
                object_type=ObjectType.SYMMETRIC_KEY, attributes=aes_attributes("python-batch")
            )
            destroyed = batch.destroy(unique_identifier=Id.placeholder())
            results = await batch.send()
            assert (
                results.get(created).unique_identifier == results.get(destroyed).unique_identifier
            )
            # The answer is handed over before the pool counts the request
            # as finished: the count reaches 0 a moment after the await.
            for _ in range(500):
                if pool.in_flight == 0:
                    break
                await asyncio.sleep(0.01)
            assert pool.in_flight == 0

    asyncio.run(run())
    assert servers.stored() == 0


def test_async_conversion_failure_settles_the_future(
    servers: Servers, monkeypatch: pytest.MonkeyPatch
) -> None:
    from kmipkit import _convert, aio

    def broken(*_: object) -> object:
        raise RuntimeError("conversion failed")

    async def run() -> None:
        async with await AsyncPool.connect(options(servers), 1) as pool:
            monkeypatch.setattr(_convert, "payload_from_c", broken)
            # The answer cannot be read: the awaiting coroutine gets the error.
            with pytest.raises(RuntimeError, match="conversion failed"):
                await asyncio.wait_for(pool.discover_versions(), 10)
            monkeypatch.undo()
            # A refusal is not converted: it still arrives.
            with pytest.raises(kmipkit.ServerError):
                await pool.get(unique_identifier="no-such-object")

    asyncio.run(run())
    assert not aio._pending


def test_async_loop_closed_with_requests_in_flight(servers: Servers) -> None:
    from kmipkit import aio

    pool = AsyncPool(options(servers), 2)
    loop = asyncio.new_event_loop()

    async def start() -> list[asyncio.Task[object]]:
        tasks: list[asyncio.Task[object]] = [
            asyncio.ensure_future(pool.get(unique_identifier=f"missing-{i}")) for i in range(8)
        ]
        await asyncio.sleep(0)  # every request is handed to the pool
        return tasks

    tasks = loop.run_until_complete(start())
    assert len(tasks) == 8
    # What asyncio says of the tasks the closed loop can no longer finish.
    reported: list[str] = []
    loop.set_exception_handler(lambda _, context: reported.append(context["message"]))
    # The loop goes away while the answers are on their way: they are dropped.
    loop.close()
    pool.close()  # waits for every answer; none may crash or stay registered
    assert not aio._pending
    assert not any(task.done() for task in tasks)
    del tasks
    gc.collect()
    # Nothing else went wrong: the unfinished tasks are reported, once each,
    # and with them the answers that arrived before the loop was closed and
    # that no task was left to read.
    assert reported.count("Task was destroyed but it is pending!") == 8
    assert set(reported) <= {
        "Task was destroyed but it is pending!",
        "_Answer exception was never retrieved",
    }, reported


def test_https_path_alone_turns_https_on(servers: Servers) -> None:
    """The path of HTTPS requests turns HTTPS on, as in Rust."""
    with Client(options(servers, port=servers.https_port, https_path="/kmip")) as client:
        assert client.discover_versions().protocol_versions


def test_connecting_is_tried_again_only_when_told(servers: Servers) -> None:
    events: list[kmipkit.Event] = []
    nowhere = options(
        servers, host="127.0.0.1", port=1, connect_timeout_ms=2_000, trace=events.append
    )
    with pytest.raises(kmipkit.KmipError):
        Client(nowhere)
    assert not [event for event in events if event.kind == EventKind.RETRYING]
    retried = dataclasses.replace(nowhere, connect_retry=kmipkit.Retry(attempts=2, delay_ms=1))
    with pytest.raises(kmipkit.KmipError):
        Client(retried)
    assert len([event for event in events if event.kind == EventKind.RETRYING]) == 2
    assert "connect_retry=Retry(attempts=2" in repr(retried)


def test_trace_events_name_what_python_has(servers: Servers) -> None:
    """A failure told to the trace function says the Python names, as errors do."""
    events: list[kmipkit.Event] = []
    # TTLV over TLS to the HTTPS port: the server waits for an HTTP request.
    wrong = options(
        servers,
        port=servers.https_port,
        version=Version.V2_1,
        trace=events.append,
        timeout_ms=500,
        retry=kmipkit.Retry(),
    )
    with pytest.raises(kmipkit.KmipError) as failed:
        Client(wrong).discover_versions()
    failures = [event for event in events if event.kind == EventKind.FAILED]
    assert failures
    for event in failures:
        said = " ".join(filter(None, (event.text, event.error, event.hint)))
        assert "kmip_" not in said and "ClientBuilder" not in said, said
    assert any(event.hint and "`Options." in event.hint for event in failures)
    assert failed.value.hint is not None and "ClientBuilder" not in failed.value.hint


@pytest.mark.parametrize("nothing", [None, ()])
def test_what_an_answer_to_query_leaves_out_is_not_sent(nothing: tuple[int, ...] | None) -> None:
    class Short(Handler):
        def on_query(
            self, request: QueryRequest, version: int, response: QueryResponse
        ) -> QueryResponse | None:
            assert response.operations
            return dataclasses.replace(
                response, operations=nothing, vendor_identification="test_server.py"
            )

    with Client.over(LoopBack(Short()), Version.V2_1) as client:
        answer = client.query(query_functions=[QueryFunction.QUERY_OPERATIONS])
    assert not answer.operations
    assert answer.vendor_identification == "test_server.py"


def test_the_extensions_of_an_answer_to_query_are_sent() -> None:
    class Ours(Handler):
        def on_query(
            self, request: QueryRequest, version: int, response: QueryResponse
        ) -> QueryResponse | None:
            return dataclasses.replace(response, extensions=(Item.text(0x540001, "ours"),))

    with Client.over(LoopBack(Ours()), Version.V2_1) as client:
        answer = client.query(query_functions=[QueryFunction.QUERY_OPERATIONS])
    assert [(item.tag, item.get_text()) for item in answer.extensions] == [(0x540001, "ours")]


def test_a_credential_of_any_type_in_the_options(servers: Servers) -> None:
    """It is in every connection of a pool, and nothing shows its secret."""
    device = Item.structure(
        Tag.CREDENTIAL,
        Item.enumeration(Tag.CREDENTIAL_TYPE, kmipkit.constants.CredentialType.DEVICE),
        Item.structure(
            Tag.CREDENTIAL_VALUE,
            Item.text(Tag.DEVICE_SERIAL_NUMBER, "SN-0042"),
            Item.text(Tag.PASSWORD, "hunter2"),
        ),
    )
    given = options(servers, username="someone", credentials=[device])
    assert "hunter2" not in repr(given)
    with Pool(given, 2) as pool, pool.acquire() as one, pool.acquire() as two:
        for client in (one, two):
            preview = client.preview_request(DiscoverVersionsRequest())
            assert "SN-0042" in preview
            assert "someone" in preview
            assert "hunter2" not in preview
            client.discover_versions()

    async def of_an_asynchronous_pool() -> bool:
        async with AsyncPool(given, 1) as pool:
            return pool.remove_credential(device)

    assert asyncio.run(of_an_asynchronous_pool())
    wrong = options(servers, credentials=[Item.text(Tag.USERNAME, "not a credential")])
    with pytest.raises(kmipkit.InvalidArgument, match="expected Credential"):
        Client(wrong)
    with pytest.raises(TypeError, match=r"Options\.credentials"):
        Client(options(servers, credentials=["alice"]))


def test_message_length() -> None:
    header = bytes.fromhex("42007b0100000010") + b"B"
    assert kmipkit.message_length(header) == kmipkit.message_length(header, 24) == 24
    for wrong, limit in ((header, 23), (header[:7], 0), (bytes.fromhex("42007b0200000004"), 0)):
        with pytest.raises(kmipkit.KmipError):
            kmipkit.message_length(wrong, limit)


def test_message_length_erases_its_copy(monkeypatch: pytest.MonkeyPatch) -> None:
    from kmipkit import _convert

    given: list[Any] = []

    class Watched(_convert.Keep):
        def wipe(self) -> None:
            given.extend(self.secrets)
            super().wipe()

    monkeypatch.setattr(_convert, "Keep", Watched)
    message = bytes.fromhex("42007b0100000010") + b"a password"
    assert kmipkit.message_length(message) == 24
    with pytest.raises(kmipkit.KmipError):
        kmipkit.message_length(message, 8)
    assert [bytes(copy) for copy in given] == [bytes(len(copy)) for copy in given]
    assert [len(copy) >= len(message) for copy in given] == [True, True]


def extended(vendor: str, critical: bool) -> bytes:
    """A *Discover Versions* of a server with two extensions: one of "acme"
    and one of `vendor`."""

    def extension(name: str, critical: bool) -> Item:
        return Item.structure(
            Tag.MESSAGE_EXTENSION,
            Item.text(Tag.VENDOR_IDENTIFICATION, name),
            Item.boolean(Tag.CRITICALITY_INDICATOR, critical),
            Item.structure(Tag.VENDOR_EXTENSION, Item.text(Tag.COMMENT, "ticket")),
        )

    return Item.structure(
        Tag.REQUEST_MESSAGE,
        Item.structure(
            Tag.REQUEST_HEADER,
            Item.protocol_version(Version.V2_1),
            Item.integer(Tag.BATCH_COUNT, 1),
        ),
        Item.structure(
            Tag.BATCH_ITEM,
            Item.enumeration(Tag.OPERATION, Operation.DISCOVER_VERSIONS),
            Item.structure(Tag.REQUEST_PAYLOAD),
            extension("acme", True),
            extension(vendor, critical),
        ),
    ).encode()


def test_respond_with_a_time_and_limits() -> None:
    request = extended("acme", False)
    answer = Item.decode(kmipkit.respond(Handler(), request, time_stamp=1_700_000_000)[0])
    stamp = answer.find(Tag.TIME_STAMP)
    assert stamp is not None and stamp.get_date_time() == 1_700_000_000
    for limits in ({"max_message_size": 40}, {"max_depth": 1}):
        reason = Item.decode(kmipkit.respond(Handler(), request, **limits)[0]).find(
            Tag.RESULT_REASON
        )
        assert reason is not None and reason.get_enumeration() == ResultReason.INVALID_MESSAGE


def test_message_extensions_of_the_server() -> None:
    class Acme(Handler):
        def __init__(self) -> None:
            self.asked: list[tuple[int, Version]] = []

        def on_message_extensions(
            self, operation: int, extensions: list[MessageExtension], version: Version
        ) -> list[MessageExtension]:
            self.asked.append((operation, version))
            acme, other = extensions
            if other.vendor_identification == "broken":
                raise RuntimeError("a secret of the program")
            if other.criticality_indicator:
                raise Refusal(ResultReason.UNKNOWN_MESSAGE_EXTENSION)
            return [acme]

    def answered(handler: Handler, vendor: str, critical: bool) -> tuple[int | None, list[Item]]:
        response, _role = kmipkit.respond(handler, extended(vendor, critical))
        item = Item.decode(response).child(Tag.BATCH_ITEM)
        assert item is not None
        reason = item.child(Tag.RESULT_REASON)
        extensions = item.children(Tag.MESSAGE_EXTENSION)
        return (None if reason is None else reason.get_enumeration()), extensions

    acme = Acme()
    reason, extensions = answered(acme, "other", False)
    assert reason is None
    # Once for the request, with both.
    assert acme.asked == [(Operation.DISCOVER_VERSIONS, Version.V2_1)]
    assert [text and text.get_text() for text in (e.find(Tag.COMMENT) for e in extensions)] == [
        "ticket"
    ]
    # One it does not understand and is critical refuses the message; so does a failure.
    assert answered(acme, "other", True) == (ResultReason.UNKNOWN_MESSAGE_EXTENSION, [])
    # Without words of its own, the refusal has those of the library.
    said = Item.decode(kmipkit.respond(acme, extended("other", True))[0]).find(Tag.RESULT_MESSAGE)
    assert said is not None and "critical Message Extension" in (said.get_text() or "")
    assert answered(acme, "broken", False) == (ResultReason.GENERAL_FAILURE, [])
    # Without the method none is understood, and that of "acme" is critical.
    assert answered(Handler(), "other", False) == (ResultReason.UNKNOWN_MESSAGE_EXTENSION, [])
