"""The package against the fake server, as the C tests of
kmipkit-agility-ffi and the Java ones do."""

from __future__ import annotations

import contextlib
import ctypes
import dataclasses
import gc
import os
import pickle
import queue
import shutil
import socket
import subprocess
import threading
import time
import weakref
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from kmipkit import (
    Attributes,
    Client,
    ConnectionFailure,
    Fill,
    Item,
    KmipError,
    Options,
    Refused,
    Retry,
    TlsError,
)
from kmipkit.constants import (
    CredentialType,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    Encoding,
    ObjectType,
    Operation,
    Tag,
    TlsVersion,
    Version,
)
from kmipkit.operations import (
    CreateKeyPairRequest,
    CreateRequest,
    GetAttributesRequest,
    RegisterRequest,
)

import kmipkit_agility as agility
from kmipkit_agility import (
    AgilityError,
    CentralServer,
    ChangeKind,
    ClientReport,
    Connection,
    Delivery,
    DeliveryAnswer,
    FindingKind,
    Guard,
    Mode,
    Policy,
    PolicyTag,
    PublishedPolicy,
    SigningKey,
    Source,
    Store,
    TrustedKey,
    Unavailable,
    _ffi,
)

from .conftest import Server

POLICY = """\
format: 1
name: payments
serial: 7
recipes:
  payments-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
  payments-signing:
    object_type: Key Pair
    attributes:
      Cryptographic Algorithm: RSA
      Cryptographic Length: 3072
rules:
  - rule: no-short-aes
    field: Cryptographic Length
    deny: [128]
"""

INVALID = (
    "format: 1\nname: payments\nserial: 3\nrules:\n  - rule: x\n    field: Nothing\n    deny: [1]\n"
)


def version(serial: int, denied: str) -> str:
    return (
        f"format: 1\nname: payments\nserial: {serial}\n"
        f"rules:\n  - rule: no-des\n    field: Cryptographic Algorithm\n    deny: [{denied}]\n"
    )


def aes(length: int) -> CreateRequest:
    return CreateRequest(
        object_type=ObjectType.SYMMETRIC_KEY,
        attributes=Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, length),
    )


def options(server: Server, **changes: object) -> Options:
    base = Options(
        host="localhost",
        port=server.port,
        ca_file=server.file("ca.pem"),
        certificate_file=server.file("client.pem"),
        key_file=server.file("client.key"),
        timeout_ms=10_000,
    )
    return dataclasses.replace(base, **changes)  # type: ignore[arg-type]


def test_policies(tmp_path: Path) -> None:
    with Policy.from_yaml(POLICY) as policy:
        assert policy.name == "payments"
        assert policy.serial == 7
        assert len(policy.version) == 16
        assert not policy.deprecated
        assert policy.recipes == ["payments-dek", "payments-signing"]
    with pytest.raises(AgilityError) as invalid:
        Policy.from_yaml(INVALID)
    assert invalid.value.status == agility.INVALID_POLICY
    assert invalid.value.line > 0, invalid.value
    assert invalid.value.key, invalid.value
    with pytest.raises(AgilityError) as missing:
        Policy.from_file(tmp_path / "nothing.yaml")
    assert missing.value.status == agility.IO
    (tmp_path / "payments.yaml").write_text(POLICY)
    assert Policy.from_file(tmp_path / "payments.yaml").name == "payments"
    closed = Policy.from_yaml(POLICY)
    closed.close()
    closed.close()
    with pytest.raises(ValueError, match="closed"):
        Guard(closed, Mode.ENFORCE)


def keys(folder: Path, name: str) -> tuple[bytes, bytes]:
    """A new EC key pair, made by openssl: the private and public keys in PEM."""
    private = folder / f"{name}.key"
    subprocess.run(
        [
            "openssl",
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-out",
            str(private),
        ],
        check=True,
        capture_output=True,
    )
    public = subprocess.run(
        ["openssl", "pkey", "-in", str(private), "-pubout"], check=True, capture_output=True
    ).stdout
    return private.read_bytes(), public


def test_the_library_a_wheel_carries_is_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """In `_lib/`, when the program names none, before the system's loader."""
    bundled = tmp_path / "_lib" / _ffi._file_names()[0]
    bundled.parent.mkdir()
    shutil.copy(os.environ[_ffi.ENVIRONMENT], bundled)
    monkeypatch.delenv(_ffi.ENVIRONMENT)
    monkeypatch.setattr(_ffi, "__file__", str(tmp_path / "_ffi.py"))
    monkeypatch.setattr(_ffi, "_library", None)
    assert _ffi.load_library()._name == str(bundled)
    # One of another ABI is refused, with its file and both numbers.
    monkeypatch.setattr(_ffi, "_library", None)
    monkeypatch.setattr(_ffi, "ABI", 99)
    with pytest.raises(OSError, match=r"_agility_c\S* has ABI 1 .* needs ABI 99"):
        _ffi.load_library(bundled)


def test_what_is_inside_a_recipe() -> None:
    text = POLICY.replace(
        "      Cryptographic Length: 256\n",
        "      Cryptographic Length: 256\n    rotate_every: 90 days\n",
    ).replace(
        "      Cryptographic Length: 3072\n",
        "      Cryptographic Length: 3072\n"
        "    private_key_attributes:\n      Cryptographic Usage Mask: Sign\n"
        "    public_key_attributes:\n      Cryptographic Usage Mask: Verify\n",
    )
    with Policy.from_yaml(text) as policy:
        key = policy.recipe("payments-dek")
        pair = policy.recipe("payments-signing")
        assert policy.recipe("other") is None
    with pytest.raises(ValueError, match="closed"):  # Not None: closed, it has none to say.
        policy.recipe("other")
    assert key is not None and pair is not None
    assert key.name == "payments-dek" and key.rotate_every == timedelta(days=90)
    assert isinstance(key.makes, CreateRequest)
    assert key.makes.object_type == ObjectType.SYMMETRIC_KEY
    assert key.makes.attributes is not None
    assert [item.tag for item in key.makes.attributes] == [
        Tag.CRYPTOGRAPHIC_ALGORITHM,
        Tag.CRYPTOGRAPHIC_LENGTH,
    ]
    assert key.makes.attributes[1].value == 256
    assert pair.rotate_every is None
    # A time that a timedelta cannot hold is not said as another, nor an OverflowError.
    with (
        Policy.from_yaml(text.replace("90 days", "4000000000 days")) as slow,
        pytest.raises(AgilityError, match="does not fit") as longest,
    ):
        slow.recipe("payments-dek")
    assert longest.value.status == agility.INVALID_POLICY
    assert isinstance(pair.makes, CreateKeyPairRequest)
    for attributes, mask in (
        (pair.makes.private_key_attributes, CryptographicUsageMask.SIGN),
        (pair.makes.public_key_attributes, CryptographicUsageMask.VERIFY),
    ):
        assert attributes is not None
        assert [item.value for item in attributes] == [mask]


def test_a_policy_under_another(server: Server) -> None:
    floor_text = (
        "format: 1\nname: rsa-only\nrules:\n  - rule: rsa\n"
        "    field: Cryptographic Algorithm\n    allow: RSA\n"
    )
    with (
        Policy.from_yaml("format: 1\nname: open\n") as policy,
        Policy.from_yaml(floor_text) as floor,
        policy.under(floor) as limited,
        Guard(limited, Mode.ENFORCE) as guard,
        Policy.from_yaml(POLICY) as low,
    ):
        assert limited.name == "open"
        rules: list[str] = []
        guard.on_finding(lambda finding: rules.append(finding.rule))
        with (
            Client(options(server, request_hook=guard.hook)) as client,
            pytest.raises(Refused),
        ):
            client.send(aes(256))
        assert rules == ["floor/rsa"]
        with pytest.raises(AgilityError) as broken:
            low.under(floor)
        assert broken.value.status == agility.INVALID_POLICY
        with pytest.raises(TypeError):
            policy.under("floor")


def test_signatures(tmp_path: Path) -> None:
    private, public = keys(tmp_path, "ours")
    _, other = keys(tmp_path, "theirs")
    with (
        SigningKey(private) as signing,
        TrustedKey(public) as trusted,
        TrustedKey(other) as stranger,
    ):
        signed = signing.sign(POLICY)
        assert Policy.from_signed_yaml(signed, [trusted]).name == "payments"
        other_digest = signing.sign_with(POLICY, "sha384")
        assert "# kmipkit-signature: sha384:" in other_digest
        assert Policy.from_signed_yaml(other_digest, [trusted]).name == "payments"
        with pytest.raises(AgilityError) as unsigned:
            signing.sign_with(POLICY, "sha1")
        assert unsigned.value.status == agility.SIGNATURE
        for text, by in ((signed, stranger), (POLICY, trusted)):
            with pytest.raises(AgilityError) as refused:
                Policy.from_signed_yaml(text, [by])
            assert refused.value.status == agility.INVALID_POLICY, refused.value
    with pytest.raises(AgilityError) as unreadable:
        SigningKey(b"not a key")
    assert unreadable.value.status == agility.SIGNATURE


def marked(client: Client, identifier: str) -> bool:
    """Whether the object `identifier` has the mark of the policies."""
    payload = client.send_raw(
        GetAttributesRequest(
            unique_identifier=identifier,
            attribute_references=[
                Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.APPLICATION_SPECIFIC_INFORMATION)
            ],
        )
    )
    attributes = payload.child(Tag.ATTRIBUTES)
    assert attributes is not None
    for information in attributes.children(Tag.APPLICATION_SPECIFIC_INFORMATION):
        namespace = information.child(Tag.APPLICATION_NAMESPACE)
        if namespace is not None and namespace.get_text() == agility.TAG_NAMESPACE:
            return True
    return False


def test_the_guard(server: Server) -> None:
    findings: list[agility.Finding] = []
    with (
        Policy.from_yaml(POLICY) as policy,
        Guard(policy, Mode.ENFORCE) as guard,
        Client(options(server, request_hook=guard.hook)) as client,
    ):
        guard.on_finding(findings.append)
        assert guard.mode == Mode.ENFORCE
        assert guard.tag == PolicyTag.APPLICATION_SPECIFIC_INFORMATION

        # Allowed, and marked.
        allowed = client.send(aes(256)).unique_identifier
        assert marked(client, str(allowed))

        # Refused by the rule: nothing is sent.
        with pytest.raises(Refused, match="no-short-aes") as refused:
            client.send(aes(128))
        assert refused.value.nothing_was_sent
        [finding] = findings
        assert finding.kind == FindingKind.REFUSED
        assert finding.policy == "payments"
        assert finding.rule == "no-short-aes"
        assert finding.operation == Operation.CREATE
        assert finding.enforced

        # Warn mode: sent as written, and reported.
        guard.mode = Mode.WARN
        client.send(aes(128))
        assert len(findings) == 2
        assert not findings[1].enforced

        # Without a listener, nothing is told.
        guard.on_finding(None)
        client.send(aes(128))
        assert len(findings) == 2
        guard.mode = Mode.ENFORCE

        # A key by recipe, with the recipe in its mark.
        created = guard.create_key(client, "payments-dek", "orders")
        assert created.public_key is None
        assert marked(client, created.unique_identifier)

        # A recipe no policy has: refused before anything is sent.
        with pytest.raises(AgilityError) as unknown:
            guard.create_key(client, "nothing", "x")
        assert unknown.value.status == agility.REFUSED

        # A pair, to send another way.
        pair = guard.key_request("payments-signing", "signer", Version.V2_1)
        assert isinstance(pair, CreateKeyPairRequest)
        assert pair.common_attributes is not None

        # The policy in force, and another one.
        assert [held.name for held in guard.policies()] == ["payments"]
        with Policy.from_yaml(version(1, "DES")) as other:
            guard.set_policy(other)
        client.send(aes(128))

        # The mark nowhere.
        guard.tag = PolicyTag.OFF
        assert guard.tag == PolicyTag.OFF
        assert not marked(client, str(client.send(aes(256)).unique_identifier))


def write(folder: Path, text: str) -> None:
    temporary = folder / ".payments.yaml.new"
    # As written: on Windows, text mode would turn each newline into \r\n,
    # and a signed policy changed after it was signed is refused.
    temporary.write_text(text, newline="")
    # Windows refuses to replace a file while the store reads it.
    for _ in range(100):
        with contextlib.suppress(PermissionError):
            temporary.replace(folder / "payments.yaml")
            return
        time.sleep(0.01)
    temporary.replace(folder / "payments.yaml")


def serial(guard: Guard) -> int:
    policies = guard.policies()
    return policies[0].serial if policies else 0


def test_the_store(tmp_path: Path, server: Server) -> None:
    write(tmp_path, version(1, "DES"))
    told: list[agility.Change] = []
    with Store(Source.folder(tmp_path)) as store:
        store.on_change(told.append)
        with store.guard(Mode.ENFORCE) as guard:
            assert [change.kind for change in told] == [ChangeKind.APPLIED]
            [stored] = store.policies()
            assert stored.policy.name == "payments"
            assert len(stored.fingerprint) == 64

            assert store.refresh() == []
            write(tmp_path, version(2, "DES, 3DES"))
            [change] = store.refresh()
            assert change.kind == ChangeKind.APPLIED
            assert change.policy == "payments"
            assert serial(guard) == 2

            write(tmp_path, INVALID)
            assert store.refresh()[0].kind == ChangeKind.INVALID
            assert serial(guard) == 2
            store.on_change(None)
            write(tmp_path, version(4, "DES"))
            store.refresh()
            assert len(told) == 3

    # A folder that does not exist: the first guard says so.
    with Store(Source.folder(tmp_path / "nothing"), when_unavailable=Unavailable.REFUSE) as store:
        with pytest.raises(AgilityError) as unavailable:
            store.guard(Mode.ENFORCE)
        assert unavailable.value.status == agility.UNAVAILABLE

    # A source given to a store cannot be used again.
    source = Source.folder(tmp_path)
    Store(source).close()
    with pytest.raises(ValueError, match="closed"):
        Store(source)

    # A profile that does not exist.
    nowhere = Connection(
        "localhost",
        certificate_file=server.file("client.pem"),
        key_file=server.file("client.key"),
        profile=("Nothing", "1"),
    )
    with pytest.raises(AgilityError) as profile:
        Source.central(nowhere)
    assert profile.value.status == agility.CONFIGURATION


def connection(server: Server, port: int) -> Connection:
    """A connection of a store to `port`, as the program "client"."""
    return Connection(
        "localhost",
        port=port,
        ca_file=server.file("ca.pem"),
        certificate_file=server.file("client.pem"),
        key_file=server.file("client.key"),
    )


@contextlib.contextmanager
def central_and_store(folder: Path, server: Server) -> Iterator[tuple[CentralServer, Store]]:
    """A central server of `folder`, with the policy payments given to the
    program "client", and a store of that program."""
    write(folder, version(1, "DES"))
    (folder / "clients.yaml").write_text(
        "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n"
    )
    with (
        CentralServer(
            folder,
            server.file("server.pem"),
            server.file("server.key"),
            server.file("ca.pem"),
            address="127.0.0.1:0",
            every=timedelta(hours=1),  # what changes is seen by refresh(), and not before
        ) as central,
        Store(Source.central(connection(server, central.port))) as store,
    ):
        yield central, store


def client_of(central: CentralServer, which: Callable[[ClientReport], bool]) -> ClientReport:
    """The connection `which` says, once there is one: a store listens on a
    thread of its own."""
    for _ in range(200):
        for client in central.clients():
            if which(client):
                return client
        time.sleep(0.05)
    raise AssertionError(central.clients())


def test_the_central_server(tmp_path: Path, server: Server) -> None:
    with (
        central_and_store(tmp_path, server) as (central, store),
        store.guard(Mode.ENFORCE) as guard,
    ):
        assert agility.validate(tmp_path) == []
        assert agility.validate(tmp_path / "nothing") != []
        assert central.address.startswith("127.0.0.1:"), central.address
        assert serial(guard) == 1
        listening = client_of(central, lambda client: client.listening)
        assert "client" in listening.identity
        assert listening.address and listening.address.startswith("127.0.0.1:")
        assert listening.connected and listening.number > 0
        assert listening.policies == ["payments"]

        # Deprecated: no longer applied.
        written = agility.deprecate(tmp_path, "payments")
        assert written.name == "payments.yaml"
        assert central.refresh() == ["payments"]
        store.refresh()
        assert serial(guard) == 0

        # Restored: applied again, a later serial.
        agility.restore(tmp_path, "payments")
        assert central.refresh() == ["payments"]
        store.refresh()
        assert serial(guard) == 3
        # The answer to the version in force, which may come after the store has it.
        version = agility.CentralStatus.of(central.status()).policies[0].version
        applied = Delivery("payments", version, DeliveryAnswer.APPLIED, None)
        assert client_of(central, lambda client: applied in client.deliveries).listening
        assert central.policies() == [PublishedPolicy("payments", version)]

        with pytest.raises(AgilityError) as failed:
            agility.deprecate(tmp_path, "nothing")
        assert failed.value.status == agility.FAILED
        status = agility.CentralStatus.of(central.status())
        assert [policy.name for policy in status.policies] == ["payments"]
        assert status.clients[0].cn == "client" and status.clients[0].policies


def test_listeners_are_replaced_and_a_closed_guard_refuses(server: Server) -> None:
    first: list[agility.Finding] = []
    second: list[agility.Finding] = []
    with Policy.from_yaml(POLICY) as policy:
        guard = Guard(policy, Mode.ENFORCE)
    with Client(options(server, request_hook=guard.hook)) as client:
        guard.on_finding(first.append)
        guard.on_finding(second.append)
        with pytest.raises(Refused):
            client.send(aes(128))
        assert (len(first), len(second)) == (0, 1)

        # Closed, it refuses everything: the policies are always followed.
        guard.close()
        with pytest.raises(Refused, match="closed"):
            client.send(aes(256))


def test_a_store_reads_on_its_own_and_its_guards_keep_it(tmp_path: Path) -> None:
    private, public = keys(tmp_path, "ours")
    folder = tmp_path / "policies"
    folder.mkdir()
    serials = tmp_path / "serials.json"
    with SigningKey(private) as signing, TrustedKey(public) as trusted:
        write(folder, signing.sign(version(1, "DES")))
        with Policy.from_yaml(version(1, "DES")) as floor:
            # Nothing but the guard holds the store: it still reads every 20 ms.
            guard = Store(
                Source.folder(folder),
                every=timedelta(milliseconds=20),
                floor=floor,
                signed_by=[trusted],
                remember_serials=serials,
            ).guard(Mode.ENFORCE)
        gc.collect()
        write(folder, signing.sign(version(2, "DES")))
    deadline = time.monotonic() + 10
    while serial(guard) != 2 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert serial(guard) == 2
    assert "payments" in serials.read_text()
    guard.close()


def test_the_options_of_a_central_server_arrive(tmp_path: Path, server: Server) -> None:
    folder, elsewhere = tmp_path / "policies", tmp_path / "elsewhere"
    folder.mkdir()
    elsewhere.mkdir()
    write(folder, version(1, "DES"))
    clients = elsewhere / "who.yaml"
    clients.write_text("format: 1\nclients:\n  - cn: client\n    policies: [payments]\n")
    with CentralServer(
        folder,
        server.file("server.pem"),
        server.file("server.key"),
        server.file("ca.pem"),
        address="127.0.0.1:0",
        every=timedelta(seconds=30),
        ping_every=timedelta(seconds=30),
        clients=clients,
        state=elsewhere / "state",
        handshakes=(4, 2),
        handshake_timeout=timedelta(seconds=2),
        max_connections=8,
        message_timeout=timedelta(seconds=-1),
        timeout=timedelta(seconds=-1),
        accept_timeout=timedelta(seconds=-1),
        max_message_size=1 << 20,
        max_depth=32,
    ) as central:
        status = agility.CentralStatus.of(central.status())
        assert not status.has_trouble and status.problems == [] and status.clients == []
        assert [(one.name, one.serial, one.deprecated) for one in status.policies] == [
            ("payments", 1, False)
        ]
        assert datetime.now(timezone.utc) - status.policies[0].since < timedelta(hours=1)
        with Client(options(server, port=central.port)):
            pass
        address, port = central.address, central.port
    # Of a server that is closed, those it had.
    assert (central.address, central.port) == (address, port)
    refused = agility.CentralStatus.of(
        '{"policies": [{"name": "p", "version": "v", "serial": 18446744073709551615,'
        ' "state": "deprecated", "since": 10}], "problems": ["left out"], "clients": [{"number": 1,'
        ' "identity": "CN=a", "cn": "a", "line": null, "connected": true, "since": 10, "policies":'
        ' [{"policy": "p", "state": "refused", "why": "old"}, {"policy": "q", "state": "new",'
        ' "why": null}]}]}'
    )
    then = datetime.fromtimestamp(10, timezone.utc)
    assert refused == agility.CentralStatus(
        [agility.PolicyStatus("p", "v", 2**64 - 1, True, then)],
        [
            agility.ClientStatus(
                1,
                "CN=a",
                "a",
                None,
                True,
                then,
                [
                    agility.PolicyStanding("p", agility.StandingState.REFUSED, "old"),
                    agility.PolicyStanding("q", agility.StandingState.OTHER, None),
                ],
            )
        ],
        ["left out"],
        True,
    )
    with pytest.raises(AgilityError, match="not a status"):
        agility.CentralStatus.of("{}")
    # A message too large for it: the limits are the listener's.
    files = (server.file("server.pem"), server.file("server.key"), server.file("ca.pem"))
    with (
        CentralServer(
            folder, *files, address="127.0.0.1:0", clients=clients, max_message_size=32
        ) as small,
        pytest.raises(KmipError),
    ):
        Client(options(server, port=small.port))
    assert (elsewhere / "state" / "status.json").is_file()


def test_a_central_server_takes_its_certificate_from_memory(tmp_path: Path, server: Server) -> None:
    write(tmp_path, version(1, "DES"))
    (tmp_path / "clients.yaml").write_text(
        "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n"
    )
    passphrase = "kmipkit test passphrase"
    archive, encrypted, certificate, authority = (
        Path(server.file(name)).read_bytes()
        for name in ("server.p12", "server-encrypted.key", "server.pem", "ca.pem")
    )

    def started(**given: Any) -> CentralServer:
        return CentralServer(tmp_path, address="127.0.0.1:0", **given)

    serves: list[dict[str, Any]] = [
        {"ca_pem": authority, "pkcs12": archive, "pkcs12_password": passphrase},
        {
            "ca_pem": authority,
            "certificate_pem": certificate,
            "key_pem": encrypted,
            "key_passphrase": passphrase,
        },
        {
            "ca_file": server.file("ca.pem"),
            "certificate_file": server.file("server.pem"),
            "key_file": server.file("server-encrypted.key"),
            "key_passphrase": passphrase,
        },
    ]
    for given in serves:
        # The client agrees on a version of KMIP, which the server answers.
        with started(**given) as central, Client(options(server, port=central.port)):
            pass
    refused: list[dict[str, Any]] = [
        {"ca_pem": authority, "pkcs12": archive, "pkcs12_password": "wrong"},
        {"ca_pem": authority, "certificate_pem": certificate, "key_pem": encrypted},
        # No certificate; half of one; nobody to accept.
        {"ca_pem": authority},
        {"ca_pem": authority, "certificate_pem": certificate},
        {"pkcs12": archive, "pkcs12_password": passphrase},
    ]
    for given in refused:
        with pytest.raises(AgilityError):
            started(**given)


def test_a_negative_duration_is_not_the_default() -> None:
    before = timedelta(seconds=-1)
    for name in ("every", "ping_every", "handshake_timeout"):
        given: dict[str, Any] = {name: before}
        with pytest.raises(ValueError, match="negative"):
            CentralServer("policies", "cert.pem", "key.pem", "ca.pem", **given)
    reaches = Connection("kms", certificate_file="c", key_file="k", timeout=before)
    with pytest.raises(ValueError, match="negative"):
        agility.Source.central(reaches)


def test_a_library_that_lacks_a_function_of_1_0_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    functions = _ffi.FUNCTIONS | {"kmip_agility_of_nobody": (None, ())}
    monkeypatch.setattr(_ffi, "FUNCTIONS", functions)
    monkeypatch.setattr(_ffi, "_library", None)
    with pytest.raises(OSError, match="no function kmip_agility_of_nobody"):
        _ffi.load_library()
    # One that came later is missed when it is called.
    monkeypatch.setattr(_ffi, "LATER", _ffi.LATER | {"kmip_agility_of_nobody"})
    _ffi.load_library()


def test_a_library_older_than_the_certificates_loads_and_only_they_fail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Library(ctypes.CDLL):
        """One of 1.1.0."""

        def __getattr__(self, name: str) -> Any:
            if name in (
                "kmip_agility_certificates_start",
                "kmip_agility_renewal_start",
                "kmip_agility_inventory_start",
            ):
                raise AttributeError(name)
            return super().__getattr__(name)

    monkeypatch.setattr(_ffi, "_library", None)
    monkeypatch.setattr(ctypes, "CDLL", Library)
    Policy.from_yaml(version(1, "DES")).close()
    nobody: Any = None
    for call in (
        lambda: agility.certificates(nobody, timedelta(days=30)),
        lambda: agility.renew_certificate(nobody, "certificate"),
    ):
        with pytest.raises(NotImplementedError, match=r"older than 1\.2\.0"):
            call()
    with pytest.raises(NotImplementedError, match=r"older than 1\.3\.0"):
        agility.inventory(nobody)


def test_a_library_older_than_the_tls_of_a_central_server_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("kmipkit_agility.central.lib", object)
    for given in (
        {"message_timeout": timedelta(seconds=1)},
        {"minimum_tls_version": TlsVersion.TLS_1_3},
        {"cipher_list": "AES256-SHA256"},
        {"cipher_suites": "TLS_AES_256_GCM_SHA384"},
        {"cipher_list": ""},
        {"cipher_suites": ""},
    ):
        with pytest.raises(NotImplementedError, match="would ignore them"):
            CentralServer("policies", "cert.pem", "key.pem", "ca.pem", **given)


def test_a_central_server_chooses_its_minimum_tls_version_and_its_ciphers(
    tmp_path: Path, server: Server
) -> None:
    """The certificates of the tests have elliptic curve keys."""
    write(tmp_path, version(1, "DES"))
    (tmp_path / "clients.yaml").write_text(
        "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n"
    )

    def central(**tls: Any) -> CentralServer:
        files = [server.file(name) for name in ("server.pem", "server.key", "ca.pem")]
        return CentralServer(tmp_path, *files, address="127.0.0.1:0", **tls)

    def agrees(listening: CentralServer, **tls: Any) -> bool:
        """Whether a client and the server agree on TLS. The client agrees on
        a version of KMIP too, which the server answers once it has accepted
        the connection."""
        with listening:
            try:
                Client(options(server, port=listening.port, **tls)).close()
            except TlsError:
                return False
            return True

    at_most_1_2 = {"maximum_tls_version": TlsVersion.TLS_1_2}
    only_1_3 = {"minimum_tls_version": TlsVersion.TLS_1_3}
    assert agrees(central(), **at_most_1_2)
    assert not agrees(central(minimum_tls_version=TlsVersion.TLS_1_3), **at_most_1_2)
    assert agrees(central(minimum_tls_version=TlsVersion.TLS_1_3))

    cipher, other = "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-ECDSA-AES128-GCM-SHA256"
    assert not agrees(central(cipher_list=cipher), cipher_list=other, **at_most_1_2)
    assert agrees(central(cipher_list=cipher), cipher_list=cipher, **at_most_1_2)

    suite, other = "TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"
    assert not agrees(central(cipher_suites=suite), cipher_suites=other, **only_1_3)
    assert agrees(central(cipher_suites=suite), cipher_suites=suite, **only_1_3)

    # A list OpenSSL does not have is said when the server starts.
    with pytest.raises(AgilityError) as unknown:
        central(cipher_list="NO-SUCH-CIPHER")
    assert unknown.value.status == agility.CONFIGURATION


def trickling(port: int, pause: list[float]) -> socket.socket:
    """Listens for one connection and relays it to `port`; after each byte
    the client sends it waits `pause[0]` seconds, unless that is 0."""
    listening = socket.create_server(("127.0.0.1", 0))

    def relay(source: socket.socket, target: socket.socket, slowed: bool) -> None:
        with contextlib.suppress(OSError):
            while data := source.recv(65536):
                while data:
                    length = 1 if slowed and pause[0] else len(data)
                    target.sendall(data[:length])
                    data = data[length:]
                    time.sleep(pause[0] if slowed else 0)
        for end in (source, target):
            with contextlib.suppress(OSError):
                end.shutdown(socket.SHUT_RDWR)

    def accept() -> None:
        client, _ = listening.accept()
        with client, socket.create_connection(("127.0.0.1", port)) as server:
            back = threading.Thread(target=relay, args=(server, client, False), daemon=True)
            back.start()
            relay(client, server, True)
            back.join()

    threading.Thread(target=accept, daemon=True).start()
    return listening


@pytest.mark.parametrize("honest", [False, True])
def test_a_central_server_gives_a_whole_message_a_deadline(
    tmp_path: Path, server: Server, honest: bool
) -> None:
    """A client whose bytes trickle is cut at the message timeout, however
    soon after each other they come; one that is only slow is answered."""
    write(tmp_path, version(1, "DES"))
    (tmp_path / "clients.yaml").write_text(
        "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n"
    )
    files = [server.file(name) for name in ("server.pem", "server.key", "ca.pem")]
    limit = None if honest else timedelta(seconds=1)
    pause = [0.0]
    with (
        CentralServer(tmp_path, *files, address="127.0.0.1:0", message_timeout=limit) as central,
        trickling(central.port, pause) as relay,
        Client(options(server, port=relay.getsockname()[1], retry=Retry())) as client,
    ):
        pause[0] = 0.001 if honest else 0.2
        if honest:
            client.discover_versions()
            return
        started = time.monotonic()
        with pytest.raises(ConnectionFailure):
            client.discover_versions()
        assert time.monotonic() - started < 15


def test_what_cannot_cross_is_refused(tmp_path: Path, server: Server) -> None:
    # A zero byte, which C would cut the text short at.
    with pytest.raises(ValueError, match="zero byte"):
        Policy.from_yaml(POLICY + "\0# more")
    with pytest.raises(ValueError, match="zero byte"):
        Source.folder(str(tmp_path) + "\0/elsewhere")
    with pytest.raises(ValueError, match="zero byte"):
        agility.deprecate(tmp_path, "payments\0-staging")
    # Every connection is mutual TLS; a port is a port.
    with pytest.raises(ValueError, match="mutual TLS"):
        Connection("localhost", certificate_file=server.file("client.pem"), key_file=None)  # type: ignore[arg-type]
    for port in (-1, 65536, 70000):
        with pytest.raises(ValueError, match="port"):
            Connection(
                "localhost",
                certificate_file=server.file("client.pem"),
                key_file=server.file("client.key"),
                port=port,
            )
    # A store takes its source also if an option is refused.
    closed = Policy.from_yaml(POLICY)
    closed.close()
    source = Source.folder(tmp_path)
    with pytest.raises(ValueError, match="the Policy is closed"):
        Store(source, floor=closed)
    with pytest.raises(ValueError, match="the Source is closed"):
        Store(source)
    # A negative cap is not a huge one.
    for caps in ({"max_connections": -1}, {"handshakes": (-1, 8)}):
        with pytest.raises(ValueError, match="negative"):
            CentralServer(
                tmp_path,
                server.file("server.pem"),
                server.file("server.key"),
                server.file("ca.pem"),
                address="127.0.0.1:0",
                **caps,
            )


def test_a_signing_key_is_read_from_a_buffer_the_program_wipes(tmp_path: Path) -> None:
    private, _ = keys(tmp_path, "ours")
    pem = bytearray(private)
    with SigningKey(pem) as signing:
        pem[:] = bytes(len(pem))
        assert signing.sign(POLICY).startswith(POLICY)
    with SigningKey(memoryview(private)):
        pass
    # The copy C was given is wiped, when it fails too.
    from kmipkit_agility.policy import _from_pem

    given: list[Any] = []

    def refuses(array: Any, length: int, *_: Any) -> int:
        assert bytes(array) == private and length == len(private)
        given.append(array)
        raise RuntimeError("refused")

    with pytest.raises(RuntimeError, match="refused"):
        _from_pem(refuses, private)
    assert not any(given[0])


def test_what_a_newer_library_says_is_not_lost() -> None:
    from kmipkit import Refuse, Send

    from kmipkit_agility import _ffi
    from kmipkit_agility._owned import known
    from kmipkit_agility.guard import _made, _verdict, fits
    from kmipkit_agility.policy import _is_key

    def no_message() -> Item:
        raise AssertionError("no message to read")

    # A verdict this package does not know refuses.
    refused = _verdict(3, None, no_message)
    assert isinstance(refused, Refuse) and "(3)" in refused.reason, refused
    assert _verdict(3, b"why", no_message) == Refuse("why")
    assert isinstance(_verdict(0, None, no_message), Send)
    # Neither a key nor a pair is not made as a pair.
    assert _is_key(1) and not _is_key(2)
    with pytest.raises(AgilityError, match=r"\(3\)") as unknown:
        _is_key(3)
    assert unknown.value.status == agility.INTERNAL
    # Only the fields within the size the library gave are read.
    older = _ffi.Finding(size=_ffi.Finding.kind.offset)
    assert fits(older, "rule") and not fits(older, "kind")
    # A kind it does not know is its number, not an exception.
    assert known(FindingKind, 5) is FindingKind.NOT_MARKED
    assert known(FindingKind, 0) == 0
    assert known(ChangeKind, 8) == 8
    assert known(Mode, 7) == 7
    # An identifier is as the server wrote it.
    from kmipkit import Id

    assert _made("k2") == "k2"
    assert _made(Id.reference("k1")) == Id.reference("k1")
    for none in (Id.reference(""), Id.placeholder(), Id.index(1), "", None):
        with pytest.raises(AgilityError, match="no identifier") as unnamed:
            _made(none)
        assert unnamed.value.status == agility.INTERNAL


def test_an_object_the_program_marked_itself_is_found_not_marked(server: Server) -> None:
    findings: list[agility.Finding] = []
    with (
        Policy.from_yaml(POLICY) as policy,
        Guard(policy, Mode.ENFORCE) as guard,
        Client(options(server, request_hook=guard.hook)) as client,
    ):
        guard.on_finding(findings.append)
        request = aes(256)
        assert request.attributes is not None
        request.attributes.add_item(
            Item.structure(
                Tag.APPLICATION_SPECIFIC_INFORMATION,
                Item.text(Tag.APPLICATION_NAMESPACE, "billing"),
                Item.text(Tag.APPLICATION_DATA, "acct-42"),
            )
        )
        client.send(request)
        assert [finding.kind for finding in findings] == [FindingKind.NOT_MARKED]


def test_a_profile_is_loaded_into_the_agility_library(server: Server) -> None:
    from .conftest import ROOT

    file = ROOT / "crates" / "kmipkit" / "tests" / "profile-files" / "example-kms.yaml"
    connection = Connection(
        "localhost",
        certificate_file=server.file("client.pem"),
        key_file=server.file("client.key"),
        profile=("Example KMS", "1.2.0"),
    )
    with pytest.raises(AgilityError) as missing:
        Source.central(connection)
    assert missing.value.status == agility.CONFIGURATION
    agility.load_profile(file)
    Source.central(connection).close()
    agility.load_profile_text(file.read_text(encoding="utf-8"))
    with pytest.raises(AgilityError) as refused:
        agility.load_profile_text("format: 1\nnothing: here\n")
    assert refused.value.status == agility.INVALID_ARGUMENT


def test_what_a_listener_raises_is_logged(
    server: Server, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(told: object) -> None:
        raise OSError("of the listener")

    guard = Guard(Policy.from_yaml(POLICY), Mode.WARN)
    guard.on_finding(broken)
    with Client(options(server, request_hook=guard.hook)) as client:
        client.send(aes(128))  # It goes on.
    guard.close()
    (tmp_path / "payments.yaml").write_text(POLICY, encoding="utf-8")
    with Store(Source.folder(tmp_path)) as store:
        store.on_change(broken)
        store.guard(Mode.WARN).close()
    said = [each.message for each in caplog.records if each.name == "kmipkit_agility"]
    assert said == [
        "a listener of findings failed; the request goes on",
        "a listener of changes failed; the store goes on",
    ]
    assert all(each.exc_info for each in caplog.records if each.name == "kmipkit_agility")


def test_a_listener_that_is_being_changed_is_still_refused(server: Server) -> None:
    """One thread changes the listener, and waits for it to end; the listener
    asks for a change too."""
    said: queue.Queue[int] = queue.Queue()
    entered = threading.Event()
    policy = Policy.from_yaml(POLICY)
    guard = Guard(policy, Mode.WARN)
    client = Client(options(server, request_hook=guard.hook))

    def found(finding: agility.Finding) -> None:
        entered.set()
        time.sleep(0.3)  # The other thread gets to wait for this one.
        try:
            guard.on_finding(None)
            said.put(0)
        except AgilityError as error:
            said.put(error.status)

    guard.on_finding(found)
    sends = threading.Thread(target=lambda: client.send(aes(128)), daemon=True)
    sends.start()
    assert entered.wait(10)
    changes = threading.Thread(target=lambda: guard.on_finding(None), daemon=True)
    changes.start()
    assert said.get(timeout=10) == agility.INVALID_ARGUMENT
    changes.join(10)
    sends.join(10)
    client.close()
    guard.close()
    policy.close()


def test_a_listener_uses_its_own_guard_or_store_but_does_not_change_itself(
    tmp_path: Path, server: Server
) -> None:
    said: list[object] = []
    with (
        Policy.from_yaml(POLICY) as policy,
        Guard(policy, Mode.WARN) as guard,
        Client(options(server, request_hook=guard.hook)) as client,
    ):

        def found(finding: agility.Finding) -> None:
            said.append([held.name for held in guard.policies()])
            for change in (lambda: guard.on_finding(None), guard.close):
                try:
                    change()
                except AgilityError as error:
                    said.append(error.status)

        guard.on_finding(found)
        client.send(aes(128))
        client.send(aes(128))
    assert said == [["payments"], agility.INVALID_ARGUMENT, agility.INVALID_ARGUMENT] * 2

    said.clear()
    write(tmp_path, version(1, "DES"))
    with Store(Source.folder(tmp_path)) as store:

        def changed(change: agility.Change) -> None:
            said.append(store.refresh())
            with pytest.raises(AgilityError) as refused:
                store.on_change(None)
            said.append(refused.value.status)
            store.close()
            with pytest.raises(ValueError, match="the Store is closed"):
                store.refresh()
            said.append("closed")

        store.on_change(changed)
        store.guard(Mode.ENFORCE).close()
    assert said == [[], agility.INVALID_ARGUMENT, "closed"]


def test_a_store_is_closed_by_its_own_listener(tmp_path: Path) -> None:
    """On the thread of the store too, where no call of the program is under way."""
    closed = threading.Event()
    write(tmp_path, version(1, "DES"))
    store = Store(Source.folder(tmp_path), every=timedelta(milliseconds=20))

    def changed(change: agility.Change) -> None:
        store.close()
        closed.set()

    with store.guard(Mode.ENFORCE) as guard:
        store.on_change(changed)
        write(tmp_path, version(2, "DES"))
        assert closed.wait(10)
        assert len(guard.policies()) == 1


@pytest.mark.skipif(os.name == "nt", reason="Windows does not replace a link to a folder")
def test_a_store_let_go_by_its_own_listener_calls_nothing_freed(tmp_path: Path) -> None:
    def put(serial: int) -> None:
        """Every policy at once: one refresh finds several changes."""
        folder = tmp_path / str(serial)
        folder.mkdir()
        for name in "abc":
            text = version(serial, "DES").replace("name: payments", f"name: {name}")
            (folder / f"{name}.yaml").write_text(text)
        (tmp_path / "next").symlink_to(folder)
        (tmp_path / "next").replace(tmp_path / "now")

    told: list[str] = []
    others: list[object] = []
    wrong: list[object] = []

    def changed(change: agility.Change) -> None:
        told.append(change.policy)
        held.clear()
        # These would take the memory of the function of the store, if it were free.
        others.extend(_ffi.ChangeListener(lambda *given: wrong.append(given)) for _ in range(20))

    put(1)
    held = [Store(Source.folder(tmp_path / "now"), every=timedelta(milliseconds=20))]
    held[0].guard(Mode.ENFORCE).close()
    gone = weakref.ref(changed)
    held[0].on_change(changed)
    del changed
    put(2)
    deadline = time.monotonic() + 10
    while gone() is not None and time.monotonic() < deadline:
        gc.collect()
        time.sleep(0.01)
    assert gone() is None, "kept for ever"
    time.sleep(0.1)  # The changes left of that refresh.
    assert (len(told), wrong) == (1, [])


def test_closing_waits_for_the_calls_in_progress() -> None:
    policy = Policy.from_yaml(POLICY)
    with policy._use(), policy._use():  # As a listener that uses its own store.
        closing = threading.Thread(target=policy.close, daemon=True)
        closing.start()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                with policy._use():
                    time.sleep(0.001)
            except ValueError:
                break
        closing.join(0.05)
        assert closing.is_alive(), "freed under a call"
    closing.join(10)
    assert not closing.is_alive()
    policy.close()


def test_two_that_close_free_it_once_and_both_wait() -> None:
    policy = Policy.from_yaml(POLICY)
    taken: list[bool] = []

    def close() -> None:
        policy.close()
        taken.append(policy._held._pointer is None)

    closers = [threading.Thread(target=close, daemon=True) for _ in range(2)]
    with policy._use():
        for closer in closers:
            closer.start()
        time.sleep(0.1)
        assert taken == []
        # One that uses it would wait for itself.
        with pytest.raises(AgilityError, match="in use on this thread") as refused:
            policy.close()
        assert refused.value.status == agility.INVALID_ARGUMENT
    for closer in closers:
        closer.join(10)
    assert taken == [True, True]


def test_an_interrupted_change_of_listener_keeps_the_one_given(
    server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    from kmipkit_agility import guard as module

    real = module.lib()  # type: ignore[attr-defined]

    class Interrupted:
        def __getattr__(self, name: str) -> Any:
            return getattr(real, name)

        def kmip_agility_guard_on_finding(self, *arguments: Any) -> int:
            real.kmip_agility_guard_on_finding(*arguments)
            raise KeyboardInterrupt

    told: list[str] = []
    with (
        Policy.from_yaml(POLICY) as policy,
        Guard(policy, Mode.WARN) as guard,
        Client(options(server, request_hook=guard.hook)) as client,
    ):
        monkeypatch.setattr(module, "lib", Interrupted)
        with pytest.raises(KeyboardInterrupt):
            guard.on_finding(lambda finding: told.append(finding.rule))
        monkeypatch.setattr(module, "lib", lambda: real)
        gc.collect()
        client.send(aes(128))
        assert told == ["no-short-aes"]


def test_what_is_not_of_its_class_is_refused(tmp_path: Path, server: Server) -> None:
    """Before the library reads a pointer as that of something else, or a
    number cut short as another."""
    wrong: Any
    with Policy.from_yaml(POLICY) as policy, Guard(policy, Mode.ENFORCE) as guard:
        with Source.folder(tmp_path) as source:
            for wrong in (
                lambda: Guard(source, Mode.ENFORCE),
                lambda: guard.set_policy(source),
                lambda: Store(policy),
                lambda: agility.validate(tmp_path, keys=[policy]),
                lambda: agility.deprecate(tmp_path, "payments", policy),
                lambda: Policy(POLICY),  # type: ignore[call-arg]
                lambda: Source(str(tmp_path)),  # type: ignore[call-arg]
                lambda: pickle.dumps(guard),
            ):
                with pytest.raises(TypeError):
                    wrong()
        with pytest.raises(TypeError, match="floor is a Policy"):
            Store(source := Source.folder(tmp_path), floor=source)  # type: ignore[arg-type]
        for wrong, error in ((1 << 32, ValueError), (-1, ValueError), (True, TypeError)):
            with pytest.raises(error):
                guard.mode = wrong
            with pytest.raises(error):
                Guard(policy, wrong)
        assert guard.mode is Mode.ENFORCE
        with pytest.raises(ValueError, match="when_unavailable"):
            Store(Source.folder(tmp_path), when_unavailable=1 << 32)  # type: ignore[arg-type]
        data = agility.KeySignature("k", b"s")
        for flag in ("one_is_enough", "accept_denied", "without_private_key"):
            with Client(options(server)) as client, pytest.raises(TypeError, match=flag):
                guard.verify_dual(client, b"", (data, data), **{flag: "false"})


def test_the_keys_are_read_once(tmp_path: Path) -> None:
    """Nor does a path that uses what the call uses wait for itself."""
    private, public = keys(tmp_path, "one")
    del private
    folder = tmp_path / "policies"
    folder.mkdir()
    write(folder, version(1, "DES"))
    (folder / "clients.yaml").write_text("format: 1\nclients: []\n")
    with TrustedKey(public) as key:
        given = [key]

        class Growing:
            def __fspath__(self) -> str:
                given.append(given[0])
                return str(folder)

        # The policy is not signed, and only that is wrong.
        assert len(agility.validate(Growing(), keys=given)) == 1
        assert len(given) == 2


def test_a_mistake_says_its_whole_place() -> None:
    with pytest.raises(AgilityError) as invalid:
        Policy.from_yaml(INVALID)
    error = invalid.value
    assert (error.line, error.column, error.key) == (6, 12, "rules[0].field")
    assert "Nothing" in str(error)
    with pytest.raises(AgilityError) as missing:
        Policy.from_file("/nonexistent/policy.yaml")
    assert (missing.value.line, missing.value.column, missing.value.key) == (0, 0, "")


EACH = """\
format: 1
name: each
rules:
  - {rule: warns, field: Cryptographic Length, warn: 256}
  - {rule: fills, field: Object Group, fill: payments}
"""


def texts(item: Item) -> list[str]:
    """Every text in `item`, at any depth."""
    own = item.get_text()
    return [own] if own is not None else [text for child in item for text in texts(child)]


def test_each_place_of_the_mark_and_each_finding(server: Server) -> None:
    findings: list[agility.Finding] = []
    sent: list[list[str]] = []
    with Policy.from_yaml(EACH) as policy, Guard(policy, Mode.ENFORCE) as guard:
        guard.on_finding(findings.append)

        def hook(message: Item) -> Any:
            verdict = guard.decide(message)
            sent.append(texts(verdict.message) if isinstance(verdict, Fill) else [])
            return verdict

        with Client(options(server, request_hook=hook)) as client:
            for tag, others in (
                (PolicyTag.APPLICATION_SPECIFIC_INFORMATION, [agility.TAG_NAMESPACE]),
                (PolicyTag.VENDOR_ATTRIBUTE, [agility.TAG_VENDOR, agility.TAG_ATTRIBUTE]),
                (PolicyTag.DESCRIPTION, []),
            ):
                guard.tag = tag
                assert guard.tag is tag
                sent.clear()
                client.send(aes(256))
                [written] = sent
                [mark] = [text for text in written if '"name":"each"' in text]
                assert sorted(written) == sorted([mark, "payments", *others]), tag
            kinds = [(finding.kind, finding.rule) for finding in findings]
            assert kinds == [(FindingKind.FILLED, "fills"), (FindingKind.WARNED, "warns")] * 3
            assert findings[1].message == "Cryptographic Length 256 is discouraged"

            # Off: sent as written, and nothing is told.
            guard.mode = Mode.OFF
            assert guard.mode is Mode.OFF
            findings.clear()
            sent.clear()
            client.send(aes(256))
            assert (sent, findings) == ([[]], [])


def test_the_request_of_each_kind_of_key() -> None:
    recipes = """\
format: 1
name: kinds
recipes:
  pair:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 3072}
    private_key_attributes: {Cryptographic Usage Mask: Sign}
    public_key_attributes: {Cryptographic Usage Mask: Verify}
  secret:
    object_type: Secret Data
    attributes: {Cryptographic Length: 256}
  rotates:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Rotate Automatic: true}
"""
    with Policy.from_yaml(recipes) as policy, Guard(policy, Mode.ENFORCE) as guard:
        pair = guard.key_request("pair", "signer", Version.V2_1)
        assert isinstance(pair, CreateKeyPairRequest)
        for attributes, usage, name in (
            (pair.private_key_attributes, 1, "signer"),
            (pair.public_key_attributes, 2, "signer" + agility.PUBLIC_SUFFIX),
        ):
            assert attributes is not None
            items = Item.structure(Tag.ATTRIBUTES, *attributes)
            mask = items.child(Tag.CRYPTOGRAPHIC_USAGE_MASK)
            assert mask is not None and mask.get_integer() == usage
            assert name in texts(items)
        secret = guard.key_request("secret", "token", Version.V2_1)
        assert isinstance(secret, CreateRequest)
        assert secret.object_type == ObjectType.SECRET_DATA
        # Rotate Automatic is not in KMIP 2.0.
        with pytest.raises(AgilityError, match="Rotate Automatic") as not_there:
            guard.key_request("rotates", "k", Version.V2_0)
        assert not_there.value.status == agility.INVALID_REQUEST


def test_a_policy_kept_in_a_kms(server: Server) -> None:
    text = version(5, "DES").replace("name: payments", "name: kept-in-the-kms")
    # Any other connection: here JSON over HTTPS, with the certificate from memory.
    https = Options(
        host="localhost",
        port=server.https,
        https=True,
        encoding=Encoding.JSON,
        ca_file=server.file("ca.pem"),
        certificate_pem=server.file("client.pem").read_bytes(),
        key_pem=server.file("client.key").read_bytes(),
        username="alice",
        password="secret",
        credentials=[
            Item.structure(
                Tag.CREDENTIAL,
                Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.DEVICE),
                Item.structure(
                    Tag.CREDENTIAL_VALUE, Item.text(Tag.DEVICE_SERIAL_NUMBER, "SN-0042")
                ),
            )
        ],
        versions=[Version.V2_1],
    )
    kms = dataclasses.replace(
        connection(server, server.port), version=Version.V2_1, timeout=timedelta(seconds=10)
    )
    for admin, reached in ((options(server), kms), (https, https)):
        with Client(admin) as client:
            client.send(
                RegisterRequest(
                    object_type=ObjectType.OPAQUE_OBJECT,
                    attributes=Attributes().add_name("kept-in-the-kms"),
                    object=Item.structure(
                        Tag.OPAQUE_OBJECT,
                        Item.enumeration(Tag.OPAQUE_DATA_TYPE, 0x80000001),
                        Item.bytes(Tag.OPAQUE_DATA_VALUE, text.encode()),
                    ),
                )
            )
        with (
            Store(Source.kmip(reached, ["kept-in-the-kms"])) as store,
            store.guard(Mode.ENFORCE) as guard,
        ):
            assert [held.name for held in guard.policies()] == ["kept-in-the-kms"]
            assert serial(guard) == 5
    with pytest.raises(ValueError, match="trace"):
        Source.central(dataclasses.replace(https, trace=lambda event: None))
    wrong = [Item.text(Tag.USERNAME, "not a credential")]
    with pytest.raises(AgilityError, match=r"connection\.credentials"):
        Source.central(dataclasses.replace(https, credentials=wrong))
    nobody: Any = "kms.example.com"
    with pytest.raises(TypeError, match="Options"):
        Source.central(nobody)


def test_a_function_gives_each_connection(tmp_path: Path, server: Server) -> None:
    text = version(5, "DES").replace("name: payments", "name: asked-each-time")
    with Client(options(server)) as client:
        client.send(
            RegisterRequest(
                object_type=ObjectType.OPAQUE_OBJECT,
                attributes=Attributes().add_name("asked-each-time"),
                object=Item.structure(
                    Tag.OPAQUE_OBJECT,
                    Item.enumeration(Tag.OPAQUE_DATA_TYPE, 0x80000001),
                    Item.bytes(Tag.OPAQUE_DATA_VALUE, text.encode()),
                ),
            )
        )
    good = Options(
        host="localhost",
        port=server.port,
        ca_file=server.file("ca.pem"),
        certificate_pem=server.file("client.pem").read_bytes(),
        key_pem=server.file("client-encrypted.key").read_bytes(),
        key_passphrase="kmipkit test passphrase",
    )
    nobody: Any = "kms.example.com"

    def closed_vault() -> Options:
        raise RuntimeError("the vault\0is closed")

    def misuses() -> Options:
        # It would wait for itself.
        for use in (
            store.refresh,
            lambda: store.guard(Mode.ENFORCE),
            store.close,
            lambda: store.check_with("x", good),
            lambda: store.on_change(None),
        ):
            with pytest.raises(AgilityError) as refused:
                use()
            assert refused.value.status == agility.INVALID_ARGUMENT
        return good

    # What the program has each time: the password, the host and the certificate change.
    turns: list[tuple[Callable[[], Any], str | None]] = [
        (closed_vault, "the function that gives the connection failed: the vault is closed"),
        (lambda: nobody, "expected Connection or Options, not str"),
        (lambda: dataclasses.replace(good, key_passphrase="of yesterday"), "cannot connect"),
        (lambda: dataclasses.replace(good, crl_file="no-such.crl"), "no-such.crl"),
        (lambda: connection(server, 1), "cannot connect"),
        (lambda: dataclasses.replace(good, trace=lambda event: None), "trace"),
        (misuses, None),
    ]
    calls = 0

    def of_now() -> Options | Connection:
        nonlocal calls
        calls += 1
        given: Options | Connection = turns[calls - 1][0]()
        return given

    with Store(Source.kmip(of_now, ["asked-each-time"])) as store:
        assert calls == 0
        for turn, (_, why) in enumerate(turns, 1):
            if why is None:
                with store.guard(Mode.ENFORCE) as guard:
                    assert serial(guard) == 5
            else:
                with pytest.raises(AgilityError, match=why) as failed:
                    store.guard(Mode.ENFORCE)
                assert failed.value.status == agility.UNAVAILABLE
            assert calls == turn
    # A source no store took asks nothing.
    Source.central(of_now).close()
    assert calls == len(turns)


def test_a_store_closed_while_it_asks_for_a_connection(tmp_path: Path, server: Server) -> None:
    asked = threading.Event()
    calls: list[str] = []

    def of_now() -> Connection:
        calls.append("in")
        if len(calls) > 2:  # The one on which it listens, on a thread of the library.
            asked.set()
            time.sleep(0.3)
        calls.append("out")
        return connection(server, central.port)

    with central_and_store(tmp_path, server) as (central, _):
        store = Store(Source.central(of_now))
        store.guard(Mode.ENFORCE).close()
        assert asked.wait(10)
        store.close()
        assert calls == ["in", "out"] * 2
        time.sleep(0.1)
        assert len(calls) == 4


def test_a_library_that_does_not_ask_for_a_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    class Library(ctypes.CDLL):
        """One of 1.4.0."""

        def __getattr__(self, name: str) -> Any:
            if name.startswith("kmip_agility_connecting_"):
                raise AttributeError(name)
            return super().__getattr__(name)

    monkeypatch.setattr(_ffi, "_library", None)
    monkeypatch.setattr(ctypes, "CDLL", Library)
    with pytest.raises(NotImplementedError, match=r"older than 1\.5\.0"):
        Source.central(lambda: Connection("kms", certificate_file="c", key_file="k"))
    Source.central(Connection("kms", certificate_file="c", key_file="k")).close()


def test_each_change_of_a_folder_and_what_a_floor_refuses(tmp_path: Path, server: Server) -> None:
    write(tmp_path, version(1, "DES"))
    found: list[FindingKind | int] = []
    floor = Policy.from_yaml(
        "format: 1\nname: floor\nrules:\n"
        "  - {rule: no-rc4, field: Cryptographic Algorithm, deny: RC4}\n"
    )
    with (
        floor,
        Store(
            Source.folder(tmp_path),
            floor=floor,
            when_unavailable=Unavailable.REFUSE,
            reconnect=(timedelta(milliseconds=20), timedelta(milliseconds=40)),
        ) as store,
        store.guard(Mode.ENFORCE) as guard,
        Client(options(server, request_hook=guard.hook)) as client,
    ):
        guard.on_finding(lambda finding: found.append(finding.kind))

        def refresh() -> tuple[ChangeKind | int, str]:
            [change] = store.refresh()
            return change.kind, change.message

        weak = "recipes:\n  old:\n    object_type: Symmetric Key\n"
        weak += "    attributes: {Cryptographic Algorithm: RC4}\n"
        write(tmp_path, f"format: 1\nname: payments\nserial: 2\n{weak}")
        kind, why = refresh()
        assert kind is ChangeKind.INVALID and "floor/no-rc4" in why

        write(tmp_path, "format: 1\nname: payments\nserial: 3\ndeprecated: true\n")
        assert refresh()[0] is ChangeKind.DEPRECATED
        [stored] = store.policies()
        assert stored.policy.deprecated
        write(tmp_path, version(4, "DES"))
        assert refresh()[0] is ChangeKind.APPLIED

        # Without its policy, the guard refuses every request.
        (tmp_path / "payments.yaml").unlink()
        kind, why = refresh()
        assert kind is ChangeKind.UNAVAILABLE and "refuse every request" in why
        with pytest.raises(Refused, match="the policies cannot be had"):
            client.send(aes(256))
        assert found == [FindingKind.UNAVAILABLE]
        write(tmp_path, version(4, "DES"))
        assert refresh()[0] is ChangeKind.AVAILABLE
        client.send(aes(256))


def test_signed_policies_of_a_central_server(tmp_path: Path, server: Server) -> None:
    private, public = keys(tmp_path, "ours")
    folder, state = tmp_path / "policies", tmp_path / "state"
    folder.mkdir()
    clients = tmp_path / "who.yaml"

    def give(*names: str) -> None:
        clients.write_text(
            f"format: 1\nclients:\n  - cn: client\n    policies: [{', '.join(names)}]\n"
        )

    with SigningKey(private) as signing, TrustedKey(public) as trusted:
        write(folder, signing.sign(version(1, "DES")))
        other = signing.sign("format: 1\nname: other\n")
        (folder / "other.yaml").write_text(other, newline="")
        (folder / "unsigned.yaml").write_text("format: 1\nname: unsigned\n")
        give("other", "payments")
        [mistake] = agility.validate(folder, clients=clients, keys=[trusted])
        assert "unsigned.yaml" in mistake

        with CentralServer(
            folder,
            server.file("server.pem"),
            server.file("server.key"),
            server.file("ca.pem"),
            address="127.0.0.1:0",
            every=timedelta(hours=1),
            signed_by=[trusted],
            clients=clients,
            state=state,
        ) as central:
            assert "unsigned.yaml" in str(agility.CentralStatus.of(central.status()).problems)
            for signed_by, expected, left in (
                ([], ChangeKind.WITHDRAWN, 1),
                ([trusted], ChangeKind.KEPT, 2),
            ):
                told: queue.Queue[agility.Change] = queue.Queue()
                give("other", "payments")
                central.refresh()
                source = Source.central(connection(server, central.port))
                with (
                    Store(source, signed_by=signed_by) as store,
                    store.guard(Mode.ENFORCE) as guard,
                ):
                    assert len(guard.policies()) == 2
                    store.on_change(told.put)
                    give("payments")
                    central.refresh()
                    # Told by the server, or read now: once either way.
                    store.refresh()
                    change = told.get(timeout=10)
                    assert (change.policy, change.kind) == ("other", expected)
                    assert len(guard.policies()) == left

            # A signed file is written again with its key, not without.
            with pytest.raises(AgilityError) as unsigned:
                agility.deprecate(folder, "payments")
            assert unsigned.value.status == agility.FAILED
            agility.deprecate(folder, "payments", signing)
            assert central.refresh() == ["payments"]
            agility.restore(folder, "payments", signing)
            assert central.refresh() == ["payments"]

        # The state knows a later serial than the file.
        (folder / "unsigned.yaml").unlink()
        write(folder, signing.sign(version(1, "DES")))
        [mistake] = agility.validate(folder, clients=clients, keys=[trusted], state=state)
        assert "serial 1 is not above 3" in mistake
