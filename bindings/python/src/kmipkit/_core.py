"""What the generated operations are built on: identifiers, data, what a
request is sent with, and the base classes of requests and responses."""

from __future__ import annotations

import dataclasses
from collections.abc import Sequence
from ctypes import c_int32
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, ClassVar, Generic, TypeAlias, TypeVar

from ._removed import in_seconds, without
from ._values import Time, number
from .constants import (
    DataKind,
    EnumerationNames,
    ExtensionNames,
    IdentifierCheck,
    IdKind,
    JsonDateTimes,
    JsonNumbers,
    MaskNames,
    StructureTypes,
    TagNames,
    TextReading,
    UnreadableAttributes,
    XmlNamespace,
)

if TYPE_CHECKING:
    from .item import Item, Naming
    from .operations import PollResponse
    from .structures import MessageExtension

#: Bytes given to the library: any of the three forms, copied once into C and
#: erased there after the call.
Bytes: TypeAlias = bytes | bytearray | memoryview


@dataclass(frozen=True)
class Id:
    """A *Unique Identifier* in one of the forms other than plain text.

    Almost every identifier is the text a server returned, and is given and
    received as a `str`. The other forms the specification allows are made
    with the class methods: `Id.placeholder()`, `Id.index(n)`, and in KMIP
    3.0 `Id.reference(text)` and `Id.name(text)`.
    """

    kind: IdKind
    text: str | None = None
    number: int = 0

    @classmethod
    def placeholder(cls, value: int | None = None) -> Id:
        """A value of the *Unique Identifier* enumeration: by default the ID
        Placeholder, the object of the previous operation of a batch."""
        from .constants import UniqueIdentifier

        if value is None:
            value = UniqueIdentifier.ID_PLACEHOLDER
        return cls(IdKind.PLACEHOLDER, None, number(value, c_int32, "a placeholder"))

    @classmethod
    def index(cls, index: int) -> Id:
        """The `index`th identifier of the batch."""
        return cls(IdKind.INDEX, None, index)

    @classmethod
    def reference(cls, text: str) -> Id:
        """A *Reference* (KMIP 3.0)."""
        return cls(IdKind.REFERENCE, text)

    @classmethod
    def name(cls, text: str) -> Id:
        """A *Name Reference* (KMIP 3.0): the *Name* of the object."""
        return cls(IdKind.NAME, text)

    def __str__(self) -> str:
        """Its text; of a form without one, the form and its number."""
        return self.text if self.text is not None else f"{self.kind.name}:{self.number}"


@dataclass(frozen=True)
class DataSource:
    """*Data* of a cryptographic operation that is not bytes given here: in a
    batch, data an earlier operation of it produced."""

    kind: DataKind
    number: int

    @classmethod
    def output_of(cls, value: int) -> DataSource:
        """The output of an earlier operation: a value of the *Data*
        enumeration (`constants.Data`)."""
        return cls(DataKind.OUTPUT_OF, number(value, c_int32, "a value of Data"))

    @classmethod
    def index(cls, index: int) -> DataSource:
        """The `index`th data of the batch."""
        return cls(DataKind.INDEX, index)


@dataclass(kw_only=True)
class HeaderFields:
    """Fields of the *Request Header* that only the program can say, for
    every request of a connection (`Options.header_fields`), for a call
    (`Call.header_fields`) or for a batch. The nearest that says a field is
    heard, field by field.

    The library writes none by itself, but the *Time Stamp* of a *Put* or a
    *Notify*. The rest of the header is not the program's: the version, the
    credentials and the number of requests are the library's to write. From
    1.4.0 on.

    Attributes:
        maximum_response_size: *Maximum Response Size*: the most bytes of
            TTLV the program is able to receive in the response. A server
            that would answer with more refuses instead
            (`ResultReason.RESPONSE_TOO_LARGE`). It is never said from
            `Options.max_message_size`, which is what the library reads and
            not what the server writes. None: not said; 0 is refused.
        attestation_capable: *Attestation Capable Indicator*: whether the
            client is able to produce an attestation, should the server ask
            for one. None: not said.
        attestation_types: *Attestation Type* (`AttestationType`): the kinds
            of attestation the client supports. Empty: not said.
        server_correlation_value: *Server Correlation Value*: the text a
            server gave for its logs, in a request that goes with an earlier
            answer of it. None: not said.
        time_stamp: `TimeStamp`: whether the header has a *Time Stamp*. 0:
            not said, which is none but in a *Put* or a *Notify*, where KMIP
            requires it.
        time_stamp_at: The time of `TimeStamp.AT`, in seconds since the Unix
            epoch.
    """

    maximum_response_size: int | None = None
    attestation_capable: bool | None = None
    attestation_types: Sequence[int] = ()
    server_correlation_value: str | None = None
    time_stamp: int = 0
    time_stamp_at: int = 0

    def or_(self, fallback: HeaderFields) -> HeaderFields:
        """These fields, and those of `fallback` for what these do not say
        (`HeaderFields::or` in Rust): a call's fields over a connection's. From
        1.6.0 on."""
        if not isinstance(fallback, HeaderFields):
            raise TypeError(f"expected HeaderFields, not {type(fallback).__name__}")
        said: dict[str, Any] = {}
        if self.maximum_response_size is not None:
            said["maximum_response_size"] = self.maximum_response_size
        if self.attestation_capable is not None:
            said["attestation_capable"] = self.attestation_capable
        if self.attestation_types:
            said["attestation_types"] = self.attestation_types
        if self.server_correlation_value is not None:
            said["server_correlation_value"] = self.server_correlation_value
        if self.time_stamp:
            said.update(time_stamp=self.time_stamp, time_stamp_at=self.time_stamp_at)
        return dataclasses.replace(fallback, **said)


@without(**in_seconds("exchange_timeout"))
@dataclass(kw_only=True)
class Call:
    """What a request is sent with besides its own fields.

    The settings (`tag_names` to `identifier_check`) say how this
    request is written and read where servers differ, before what the
    connection says (its `Options` and their `profile`): each is the field
    of `Options` of the same name, with the same values; 0 says nothing,
    and the connection decides (docs/profiles.md in the repository).

    Attributes:
        asynchronous: Whether the server may perform it asynchronously
            (`AsynchronousIndicator`): Optional lets it, Mandatory requires
            it, Prohibited forbids it. 0 says nothing, which a server takes
            as Prohibited. A request left pending raises `Pending`, whose
            `correlation_value` is what to give to Poll or Cancel.
        extensions: Fields of a vendor to send after those of the request:
            items built from a tag of the vendor. A vendor's *attribute* goes
            in the attributes instead.
        message_extensions: The *Message Extensions* of the request
            (`structures.MessageExtension`): what a vendor lets a client say
            beside the payload. A server that does not know a critical one
            refuses the request, and ignores one that is not critical. From
            1.5.0 on.
        values_as_given: Send the values of enumerations as the numbers
            given, without checking that the KMIP version in use defines
            them (off: everything that is not strictly the standard is
            asked for).
        tag_names: `TagNames`: KMIP's tags by name or in hexadecimal.
        enumeration_names: `EnumerationNames`: enumeration values by name or
            in hexadecimal.
        mask_names: `MaskNames`: masks by the names of their bits or as
            numbers.
        extension_names: `ExtensionNames`: a vendor's items in hexadecimal
            or by the product's names.
        json_numbers: `JsonNumbers`: numbers in JSON as JSON numbers or as
            hexadecimal strings.
        json_date_times: `JsonDateTimes`: Date-Time values in JSON as text
            or in hexadecimal.
        structure_types: `StructureTypes`: whether a structure says its type.
        xml_namespace: `XmlNamespace`: whether an XML message is in KMIP's
            namespace.
        text_reading: `TextReading`: how strictly the response in JSON or
            XML is read.
        unreadable_attributes: `UnreadableAttributes`: what to do with an
            attribute of the response that cannot be read.
        keep_unread_answer: How many bytes of an answer that arrives whole
            and cannot be read to keep in the `InvalidResponse`, as
            `KmipError.unread_answer`: None says nothing (what the connection
            says), 0 keeps nothing (turns off what the connection
            keeps), more keeps up to that many (never more than
            `UnreadAnswer.MAX`, 1 MiB). The answer can hold secrets (keys,
            passwords): for diagnosing a server only.
        identifier_check: `IdentifierCheck`: whether the response must be
            about the object the request named (`MATCH`, the default) or
            is not compared (`OFF`).
        exchange_timeout: The longest the exchange of this call may
            take, in seconds or a `timedelta`, instead of `Options.exchange_timeout`:
            None, what the connection says; negative, no limit. When it passes
            the call raises `TimeoutFailure` and the connection is closed;
            the server may still do what was asked.
        client_correlation_value: The *Client Correlation Value* of the
            request header: a text of the program's own, which a server may
            write in its logs, to find there what this call did. Not the
            correlation value of an asynchronous operation. None: none is
            sent. From 1.2.0 on.
        header_fields: Other fields of the request header (`HeaderFields`),
            before those of `Options.header_fields`, one by one. None: those
            of the connection. From 1.4.0 on."""

    asynchronous: int = 0
    extensions: Sequence[Item] = field(default_factory=tuple)
    message_extensions: Sequence[MessageExtension] = field(default_factory=tuple)
    values_as_given: bool = False
    tag_names: int = 0
    enumeration_names: int = 0
    mask_names: int = 0
    extension_names: int = 0
    json_numbers: int = 0
    json_date_times: int = 0
    structure_types: int = 0
    xml_namespace: int = 0
    text_reading: int = 0
    unreadable_attributes: int = 0
    keep_unread_answer: int | None = None
    identifier_check: int = 0
    exchange_timeout: Time | None = None
    #: The request is not sent again once it may have reached the server, whatever
    #: `Options.retry_also` says. For kmipkit-agility: it is not an API for
    #: programs and may change in any release.
    _send_once: bool = field(default=False, repr=False, kw_only=True)
    client_correlation_value: str | None = None
    header_fields: HeaderFields | None = None

    def with_settings(self, settings: Settings) -> Call:
        """A copy of this call with what `settings` says over its own
        settings; what `settings` does not say stays as it was."""
        return dataclasses.replace(self, **_given(settings))


#: The settings a call, and a batch, can give: the fields of `kmip_call` of
#: the same names.
CALL_SETTINGS = (
    "tag_names",
    "enumeration_names",
    "mask_names",
    "extension_names",
    "json_numbers",
    "json_date_times",
    "structure_types",
    "xml_namespace",
    "text_reading",
    "unreadable_attributes",
    "keep_unread_answer",
    "identifier_check",
)

#: The constants of each setting: what a value read from the library becomes.
#: `keep_unread_answer` is a number of bytes, not a constant.
SETTING_TYPES: dict[str, type[Any]] = {
    "tag_names": TagNames,
    "enumeration_names": EnumerationNames,
    "mask_names": MaskNames,
    "extension_names": ExtensionNames,
    "json_numbers": JsonNumbers,
    "json_date_times": JsonDateTimes,
    "structure_types": StructureTypes,
    "xml_namespace": XmlNamespace,
    "text_reading": TextReading,
    "unreadable_attributes": UnreadableAttributes,
    "identifier_check": IdentifierCheck,
}


@dataclass(frozen=True, kw_only=True)
class Settings:
    """The settings of a connection, a call or a profile as one value
    (`kmip_settings` in C): what a program reads from its configuration,
    gives to a client already connected (`Client.set_settings`), or reads
    back (`Client.settings`, `Profile.settings`).

    Each field is the field of `Options` and `Call` of the same name, with
    the same values; 0, or None for `keep_unread_answer`, says nothing about
    it, and the next level decides (a
    call, then the connection, then its profile, then the standard:
    docs/profiles.md in the repository). `negotiation` is not here: the
    version is agreed once, when the connection opens (`Options.negotiation`).
    No profile sets `keep_unread_answer` (it is for diagnosing, not a
    property of a server) or `identifier_check`.

        numbers = Settings(mask_names=MaskNames.NUMBER)
        options = options.with_settings(numbers)

    Attributes:
        tag_names: `TagNames`.
        enumeration_names: `EnumerationNames`.
        mask_names: `MaskNames`.
        extension_names: `ExtensionNames`.
        json_numbers: `JsonNumbers`.
        json_date_times: `JsonDateTimes`.
        structure_types: `StructureTypes`.
        xml_namespace: `XmlNamespace`.
        text_reading: `TextReading`.
        unreadable_attributes: `UnreadableAttributes`.
        keep_unread_answer: The most bytes of an answer that cannot be read
            kept in the error (`KmipError.unread_answer`); 0: none. Off by
            default; it can hold secrets.
        identifier_check: `IdentifierCheck`.
    """

    tag_names: int = 0
    enumeration_names: int = 0
    mask_names: int = 0
    extension_names: int = 0
    json_numbers: int = 0
    json_date_times: int = 0
    structure_types: int = 0
    xml_namespace: int = 0
    text_reading: int = 0
    unreadable_attributes: int = 0
    keep_unread_answer: int | None = None
    identifier_check: int = 0

    def or_(self, fallback: Settings) -> Settings:
        """These settings, and those of `fallback` for what these do not
        say (`Settings::or` in Rust): a call's settings over a connection's."""
        if not isinstance(fallback, Settings):
            raise TypeError(f"expected Settings, not {type(fallback).__name__}")
        return dataclasses.replace(fallback, **_given(self))

    def naming(self, vendors: Sequence[str] = ()) -> Naming:
        """How a client with these settings writes and reads JSON and XML, the
        standard for what they do not say: for an item (`Item.encode`) or a
        listener (`ListenerOptions.naming`) that should do as the client does.
        `vendors` are the products whose names are understood (`Naming.vendors`),
        which are not in the settings. From 1.6.0 on.

            names = client.settings().naming(["Cosmian KMS"])
        """
        from .item import Naming

        return Naming(
            vendors=vendors,
            vendor_names=self.extension_names == ExtensionNames.BY_NAME,
            hexadecimal_enumerations=self.enumeration_names == EnumerationNames.HEXADECIMAL,
            hexadecimal_tags=self.tag_names == TagNames.HEXADECIMAL,
            mask_numbers=self.mask_names == MaskNames.NUMBER,
            hexadecimal_numbers=self.json_numbers == JsonNumbers.HEXADECIMAL,
            hexadecimal_date_times=self.json_date_times == JsonDateTimes.HEXADECIMAL,
            structure_types=self.structure_types == StructureTypes.WRITTEN,
            xml_namespace=self.xml_namespace == XmlNamespace.WRITTEN,
            strict_reading=self.text_reading == TextReading.STRICT,
        )


def _given(settings: Settings) -> dict[str, Any]:
    """What `settings` says: its fields that are not 0, or None."""
    if not isinstance(settings, Settings):
        raise TypeError(f"expected Settings, not {type(settings).__name__}")
    given = {name: getattr(settings, name) for name in CALL_SETTINGS}
    return {
        name: value
        for name, value in given.items()
        if (value is not None if name == "keep_unread_answer" else value)
    }


def read_settings(c: Any) -> Settings:
    """The `Settings` of a `kmip_settings` the library filled: each value
    as its constant (a number of bytes for `keep_unread_answer`), 0 or None
    where nothing is said."""
    values: dict[str, Any] = {}
    for name in CALL_SETTINGS:
        value = int(getattr(c, name))
        kind = SETTING_TYPES.get(name)
        values[name] = kind(value) if value and kind is not None else value
    kept = values["keep_unread_answer"]
    values["keep_unread_answer"] = max(kept, 0) if kept else None
    return Settings(**values)


_R = TypeVar("_R", bound="Response | Item")
_Q = TypeVar("_Q", bound="Request[Any]")


@dataclass(kw_only=True)
class Request(Generic[_R]):
    """A request of an operation: the generated `CreateRequest`, `GetRequest`..."""

    OPERATION: ClassVar[int]
    _RESPONSE: ClassVar[Any]
    _C: ClassVar[Any]
    _FIELDS: ClassVar[tuple[tuple[str, str], ...]]

    def __setattr__(self, name: str, value: object) -> None:
        # They go together: C reads the structure as that of the operation.
        if name in ("OPERATION", "_RESPONSE", "_C", "_FIELDS"):
            raise AttributeError(f"{name} is of the class of the request, and does not change")
        from . import _convert

        super().__setattr__(name, _convert.as_items(value))

    def to_item(self, version: int) -> Item:
        """The payload of this request as an item (*Request Payload*), as `version`
        writes it: what goes in the *Batch Item* of a message the program writes
        itself (`Client.exchange`). Nothing is sent. Raises `InvalidRequest` if
        that version cannot say it. From 1.6.0 on."""
        from . import _convert

        return _convert.request_to_item(self, version)

    @classmethod
    def from_item(cls: type[_Q], payload: Item, version: int) -> _Q:
        """The request that `payload` says, an item of `version`, as in
        `GetRequest.from_item(item, Version.V2_1)`: that of a request hook, or of a
        message a transport of the program carries. Raises `InvalidArgument` if
        it is not the payload of that operation in that version. From 1.6.0 on."""
        from . import _convert

        return _convert.request_from_item(cls, payload, version)


@dataclass(kw_only=True)
class VendorRequest(Request["Item"]):
    """What `Batch.add_operation` adds: a request of an operation of a vendor."""

    operation: int
    payload: tuple[Item, ...] = field(repr=False)


@dataclass(frozen=True, kw_only=True)
class Response:
    """What a server answered: the generated `CreateResponse`, `GetResponse`...

    Besides the fields of the operation, every response has:

    Attributes:
        raw_ttlv: The whole response message as it arrived, if it was TTLV.
        raw_json: The same, if it was JSON.
        raw_xml: The same, if it was XML.
        extensions: The fields with a vendor's tag.
        unread_attributes: The attributes the library could not read, kept
            apart when the client is told so (`UnreadableAttributes.KEEP`).
        message_extensions: The *Message Extensions* of the answer that are not
            critical. An answer with a critical one is an error.
    """

    _C: ClassVar[Any]
    _FIELDS: ClassVar[tuple[tuple[str, str], ...]]

    raw_ttlv: bytes | None = field(default=None, repr=False)
    raw_json: bytes | None = field(default=None, repr=False)
    raw_xml: bytes | None = field(default=None, repr=False)
    extensions: tuple[Item, ...] = field(default=(), repr=False)
    unread_attributes: tuple[Item, ...] = field(default=(), repr=False)
    message_extensions: tuple[MessageExtension, ...] = field(default=(), repr=False)

    @classmethod
    def from_poll(cls: type[_R], polled: PollResponse, version: int) -> _R:
        """The answer of a *Poll*, read as this response: that of the operation
        polled, as in `CreateResponse.from_poll(client.poll(...), client.version)`.
        `version` is that of the connection. Raises `InvalidArgument` if it is the
        answer of another operation, or not as that version writes it."""
        from . import _convert

        return _convert.response_from_poll(cls, polled, version)

    def to_item(self, version: int) -> Item:
        """The payload of this response as an item (*Response Payload*), as
        `version` writes it, with its `extensions`: for a transport of the program
        that answers by itself. Raises `InvalidArgument` if that version cannot say
        it. From 1.6.0 on."""
        from . import _convert

        return _convert.response_to_item(self, version)

    @classmethod
    def from_item(cls: type[_R], payload: Item, version: int) -> _R:
        """The response that `payload` says, an item of `version`, as in
        `GetResponse.from_item(item, Version.V2_1)`. Raises `InvalidArgument` if it
        is not the payload of that operation in that version. From 1.6.0 on."""
        from . import _convert

        return _convert.response_from_item(cls, payload, version)


@dataclass(frozen=True)
class Receipt(Generic[_R]):
    """What adding a request to a batch gives: what its result is asked for
    with (`BatchResults.get`)."""

    index: int
    request: Request[_R] = field(repr=False)
    # The token of the batch it was added to.
    _batch: object = field(default=None, repr=False, compare=False)
