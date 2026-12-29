"""The hints, in Python: every hint the library can give (the golden file of
the C library, `crates/kmipkit-ffi/tests/hints.txt`) reads with the names a
Python program writes, and the hints that depend on the request say the
right thing.

A name of C (`kmip_options.timeout_ms`) or of Rust (`ClientBuilder::https`)
left in a hint is a leak: a Python programmer cannot follow it. So is a
Python name that does not exist (`Options.timeot_ms`), or a setting
`Options` does not have.
"""

from __future__ import annotations

import dataclasses
import inspect
import re
import socket
import ssl
import threading
import time
from pathlib import Path

import pytest

import kmipkit
from kmipkit import Attributes, Call, Client, Item, KmipError, Options, Profile, constants
from kmipkit.constants import Operation, ResultReason, ResultStatus, Tag, Version
from kmipkit.errors import in_python

from .conftest import Servers

ROOT = Path(__file__).resolve().parents[3]
HINTS = ROOT / "crates" / "kmipkit-ffi" / "tests" / "hints.txt"


def _hints() -> list[str]:
    lines = HINTS.read_text(encoding="utf-8").splitlines()
    return [line for line in lines if line.strip() and not line.startswith("#")]


def _public() -> dict[str, object]:
    """Every name a Python program imports from the package."""
    names: dict[str, object] = {name: getattr(constants, name) for name in constants.__all__}
    names.update({name: getattr(kmipkit, name) for name in kmipkit.__all__})  # `Connection`
    names["kmipkit"] = kmipkit
    return names


def _has(owner: object, attribute: str) -> bool:
    """Whether `owner.attribute` is something a program can write: an
    attribute, or a field of a dataclass (with or without a default)."""
    if hasattr(owner, attribute):
        return True
    if dataclasses.is_dataclass(owner) and attribute in {f.name for f in dataclasses.fields(owner)}:
        return True
    return isinstance(owner, type) and any(
        attribute in getattr(base, "__annotations__", {}) for base in owner.__mro__
    )


def _fields(cls: type) -> set[str]:
    return {f.name for f in dataclasses.fields(cls)}


#: The fields a hint may name bare: of `Options` and `Call`, of a request or
#: a response, or of `KmipError`.
_PAYLOAD_FIELDS = {
    name
    for _, cls in inspect.getmembers(kmipkit.operations, inspect.isclass)
    if dataclasses.is_dataclass(cls)
    for name in _fields(cls)
}
_BARE = _fields(Options) | _fields(Call) | _PAYLOAD_FIELDS | set(KmipError.__annotations__)

_QUOTED = re.compile(r'"[^"]*"')
_SPAN = re.compile(r"`([^`]+)`")
_DOTTED = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\.([A-Za-z_]\w*)")
_CAPITALIZED = re.compile(r"(?<![\w.])[A-Z][A-Za-z0-9]*[a-z][A-Za-z0-9]*\b")
_CAMEL = re.compile(r"\b[a-z]+[A-Z]\w*")
_SNAKE = re.compile(r"^[a-z_][a-z0-9_]*$")
_ASSIGNED = re.compile(r"^([a-z_][a-z0-9_]*) = ")
#: "`x` in `Options`", "`x = ...` in `Options` or `Call`", "`x` and `y` of
#: `Options`": the settings a hint tells to set.
_IN_OPTIONS = re.compile(r"`([a-z_][a-z0-9_]*)(?: = [^`]+)?` in `Options`( or `Call`)?")
_OF_OPTIONS = re.compile(r"`([a-z_][a-z0-9_]*)` and `([a-z_][a-z0-9_]*)` of `Options`")


def _leaks(hint: str) -> list[str]:
    """What in a hint, already in Python, a Python program could not follow."""
    found = []
    for raw in ("kmip_", "KMIP_", "::"):
        if raw in hint:
            found.append(f"{raw!r} is C or Rust")
    public = _public()
    for span in _SPAN.findall(hint):
        code = _QUOTED.sub('""', span)
        for camel in _CAMEL.findall(code):
            found.append(f"`{span}`: {camel} is not a Python name")
        for name in _CAPITALIZED.findall(code):
            if name not in public:
                found.append(f"`{span}`: {name} is not a name of kmipkit")
        for owner, attribute in _DOTTED.findall(code):
            if owner not in public:
                found.append(f"`{span}`: {owner} is not a name of kmipkit")
            elif not _has(public[owner], attribute):
                found.append(f"`{span}`: {owner} has no {attribute}")
        bare = _ASSIGNED.match(code)
        name = bare.group(1) if bare else code if _SNAKE.match(code) else None
        if name is not None and name not in _BARE:
            found.append(f"`{span}`: {name} is no field of Options, Call or a payload")
    options, call = _fields(Options), _fields(Call)
    for setting, or_call in _IN_OPTIONS.findall(hint):
        if setting not in options:
            found.append(f"Options has no {setting}")
        if or_call and setting not in call:
            found.append(f"Call has no {setting}")
    for pair in _OF_OPTIONS.findall(hint):
        found.extend(f"Options has no {setting}" for setting in pair if setting not in options)
    return found


def test_the_golden_file_is_there() -> None:
    assert len(_hints()) > 20


@pytest.mark.parametrize("hint", _hints())
def test_every_hint_reads_in_python(hint: str) -> None:
    assert _leaks(in_python(hint)) == []


@pytest.mark.parametrize(
    ("hint", "leak"),
    [
        ("set `kmip_options.timeout_ms`", "C or Rust"),
        ("set `ClientBuilder::https`", "C or Rust"),
        ("set `Options.timeot_ms`", "Options has no timeot_ms"),
        ("set `maxItems`", "not a Python name"),
        ("`TlsConfig` has it", "not a name of kmipkit"),
        ("`no_such_field = 1` in `Options`", "Options has no no_such_field"),
        ("`timeout_ms` in `Options` or `Call`", "Call has no timeout_ms"),
    ],
)
def test_the_leak_check_finds_leaks(hint: str, leak: str) -> None:
    assert any(leak in found for found in _leaks(hint))


def test_the_settings_named_only_for_options_read_as_options() -> None:
    hint = in_python(
        "build the client with `unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP` "
        "in `kmip_options`: those attributes are then in the response's `unread_attributes`"
    )
    assert "`unreadable_attributes = UnreadableAttributes.KEEP` in `Options`" in hint
    assert "`unread_attributes`" in hint
    assert _leaks(hint) == []


def test_a_text_longer_than_any_of_the_library_stays_as_it_is() -> None:
    longest = "kmip_locate".ljust(4096)
    assert in_python(longest).rstrip() == "Client.locate"
    assert in_python(longest + " ") == longest + " "


def test_a_profile_reads_as_options_profile() -> None:
    hint = in_python(
        "`profile_product` and `profile_version` of `kmip_options` sets everything it "
        'needs: `"Cosmian KMS"` and `"5.30.0"`.'
    )
    assert hint == (
        '`Options.profile` sets everything it needs: `Profile.find("Cosmian KMS", "5.30.0")`.'
    )
    assert _leaks(hint) == []


# ---------------------------------------------------------------------------
# What the library says of a request depends on the request
# ---------------------------------------------------------------------------


def _answer(request: bytes, reason: int, message: str) -> bytes:
    """A response of KMIP 2.1 to the one request of a message: the versions
    to a Discover Versions, a refusal to anything else."""
    asked = Item.decode(request).find(Tag.OPERATION)
    operation = Operation.CREATE if asked is None else asked.get_enumeration() or 0
    if operation == Operation.DISCOVER_VERSIONS:
        result = [
            Item.enumeration(Tag.RESULT_STATUS, ResultStatus.SUCCESS),
            Item.structure(Tag.RESPONSE_PAYLOAD, Item.protocol_version(Version.V2_1)),
        ]
    else:
        result = [
            Item.enumeration(Tag.RESULT_STATUS, ResultStatus.OPERATION_FAILED),
            Item.enumeration(Tag.RESULT_REASON, reason),
            Item.text(Tag.RESULT_MESSAGE, message),
        ]
    return Item.structure(
        Tag.RESPONSE_MESSAGE,
        Item.structure(
            Tag.RESPONSE_HEADER,
            Item.protocol_version(Version.V2_1),
            Item.date_time(Tag.TIME_STAMP, int(time.time())),
            Item.integer(Tag.BATCH_COUNT, 1),
        ),
        Item.structure(Tag.BATCH_ITEM, Item.enumeration(Tag.OPERATION, operation), *result),
    ).encode()


class _Refusing:
    """A transport to a server that refuses whatever it is sent, and keeps
    what it was."""

    def __init__(self, reason: int, message: str) -> None:
        self.reason = reason
        self.message = message
        self.sent: list[bytes] = []

    def exchange(self, request: bytes) -> bytes:
        self.sent.append(request)
        return _answer(request, self.reason, self.message)


class _RefusingServer(_Refusing):
    """The same server over TLS, on a port of loopback, for one connection:
    a connection whose encoding the library knows (TTLV)."""

    def __init__(self, servers: Servers, reason: int, message: str) -> None:
        super().__init__(reason, message)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(servers.server_certificate, servers.server_key)
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.socket.settimeout(30)
        self.port: int = self.socket.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        with (
            self.socket,
            self.context.wrap_socket(self.socket.accept()[0], server_side=True) as tls,
        ):
            while True:
                header = _read(tls, 8)
                if len(header) < 8:
                    return
                request = header + _read(tls, int.from_bytes(header[4:8], "big"))
                tls.sendall(self.exchange(request))


def _read(connection: ssl.SSLSocket, length: int) -> bytes:
    data = b""
    while len(data) < length:
        more = connection.recv(length - len(data))
        if not more:
            break
        data += more
    return data


def test_an_unknown_value_is_sent_and_its_refusal_says_to_check_it(servers: Servers) -> None:
    # TTLV over TLS, with a server's profile: no name can be the reason, so
    # the hint is not about names but about the value given.
    server = _RefusingServer(
        servers, ResultReason.UNKNOWN_ENUMERATION, "Unknown enumeration value: 12345"
    )
    options = Options(
        host="localhost",
        port=server.port,
        ca_file=servers.ca,
        certificate_file=servers.certificate,
        key_file=servers.key,
        profile=Profile.find("Cosmian KMS", "5.30.0"),
    )
    with Client(options) as client, pytest.raises(kmipkit.ServerError) as refused:
        client.create(object_type=12345, attributes=Attributes())
    server.thread.join(timeout=30)
    # The value KMIP does not define went as it was given.
    creates = [Item.decode(each).find(Tag.OBJECT_TYPE) for each in server.sent]
    assert [each.get_enumeration() for each in creates if each is not None] == [12345]
    error = refused.value
    assert error.result_reason == ResultReason.UNKNOWN_ENUMERATION
    assert error.hint is not None
    assert error.hint.startswith(
        "the server does not know a value of an enumeration of the request: check the values given."
    )
    assert "enumeration_names" not in error.hint
    assert _leaks(error.hint) == []


def test_an_unknown_value_goes_as_given_over_a_transport() -> None:
    server = _Refusing(ResultReason.UNKNOWN_ENUMERATION, "Unknown enumeration value: 12345")
    with Client.over(server, Version.V2_1) as client:
        client.set_settings(Profile.find("Cosmian KMS", "5.30.0").settings())
        with pytest.raises(kmipkit.ServerError) as refused:
            client.create(object_type=12345, attributes=Attributes())
    sent = Item.decode(server.sent[0]).find(Tag.OBJECT_TYPE)
    assert sent is not None and sent.get_enumeration() == 12345
    assert refused.value.hint is not None and _leaks(refused.value.hint) == []


def test_a_missing_field_is_refused_before_sending_in_python_names() -> None:
    server = _Refusing(ResultReason.GENERAL_FAILURE, "never sent")
    with (
        Client.over(server, Version.V2_1) as client,
        pytest.raises(kmipkit.InvalidArgument) as refused,
    ):
        # 0: no Object Type, which the library refuses by its Python name.
        client.create(0, attributes=Attributes())
    assert server.sent == []
    error = refused.value
    assert error.nothing_was_sent
    assert "object_type" in error.message
    assert "kmip_" not in error.message and "::" not in error.message
    assert error.hint is None or _leaks(error.hint) == []
