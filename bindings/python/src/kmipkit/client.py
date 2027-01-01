"""Connections to a server: `Options`, `Client` and `Pool`.

    options = Options(host="kms.example.com", ca_file="ca.pem",
                      certificate_file="client.pem", key_file="client.key")
    with Client(options) as client:
        created = client.create(object_type=ObjectType.SYMMETRIC_KEY,
                                attributes=attributes)
        print(created.unique_identifier)

A client is one connection. It can be used from several threads, one call at
a time (it has a lock). A `Pool` keeps several, for threads that send at the
same time. `aio.AsyncPool` sends without blocking, with `asyncio`.
"""

from __future__ import annotations

import contextvars
import dataclasses
import itertools
import logging
import os
import threading
import weakref
from collections.abc import Callable, Generator, Sequence
from ctypes import (
    CFUNCTYPE,
    addressof,
    byref,
    c_bool,
    c_char_p,
    c_size_t,
    c_uint32,
    c_void_p,
    cast,
    pointer,
    sizeof,
    string_at,
)
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, ClassVar, Protocol, TypeVar

from . import _convert, _ffi, _library, daily
from . import kem as _kem
from ._core import (
    CALL_SETTINGS,
    SETTING_TYPES,
    Bytes,
    Call,
    HeaderFields,
    Id,
    Request,
    Response,
    Settings,
    read_settings,
)
from ._core import _given as _given_settings
from ._life import Life, Uncopied, closed_meanwhile, received, taken
from ._values import (
    Time,
    buffer,
    kept,
    limit,
    milliseconds,
    number,
    seconds,
    set_field,
    spoken,
    wipe,
)
from ._values import text as c_text
from .constants import (
    Encoding,
    EventKind,
    Negotiation,
    ServeEnd,
    Status,
    Version,
    VersionFrom,
)
from .daily import EncryptedData, Found, PostQuantumReadiness, Protection
from .errors import (
    LIBRARY_PREFIX,
    ClosedError,
    ConfigurationError,
    KmipError,
    check,
    in_python,
    stopped,
)
from .item import Item, _take_string, decode_memory
from .kem import SharedKey
from .operations import DestroyResponse, Operations, PollResponse, QueryResponse
from .parts import InParts
from .purge import Purged, PurgePlan, _asked, _planned
from .rotate import RotatedKey

if TYPE_CHECKING:
    from ._convert import Structure
    from .batch import Batch
    from .serve import Handler

_R = TypeVar("_R", bound=Response)
_P = TypeVar("_P", PurgePlan, Purged, RotatedKey, SharedKey)
_log = logging.getLogger("kmipkit")


def _lib() -> Any:
    return _library.lib()


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


@dataclass(kw_only=True, slots=True, weakref_slot=True)
class Retry:
    """When to send a request again after the connection failed.

    Attributes:
        attempts: How many times more, at most. 0: never; with another field
            given, connecting refuses it.
        delay: How long to wait before the first, in seconds or a `timedelta`, as
            every time of the package.
        backoff: By how much the wait is multiplied each time; 1 waits the same
            every time. 0 is refused.
        max_delay: The longest wait. 0: no wait.
        also: Operations (`Operation`) to repeat besides the ones that only read.
    """

    attempts: int = 0
    delay: Time = 0
    backoff: int = 2
    max_delay: Time = 30
    also: Sequence[int] = field(default_factory=tuple)


@dataclass(frozen=True)
class Vendor:
    """A product the server is, so that its extensions have names.

    Attributes:
        product: The product: `"Cosmian KMS"`, or its first word.
        version: Its version, `(major, minor, patch)`, if known.
    """

    product: str
    version: tuple[int, int, int] | None = None


@dataclass(frozen=True)
class Event:
    """What a client does, told to the trace function.

    Attributes:
        kind: What happened (`EventKind`).
        text: The event in one line, for a log.
        message: The message sent or received, as text for a person, without
            its secrets (`REQUEST`, `RESPONSE`).
        elapsed_us: How long the server took, in microseconds (`RESPONSE`).
        host: Where it connects again (`RECONNECTING`).
        port: The same.
        attempt: Which attempt this is (`RETRYING`).
        attempts: How many attempts there may be.
        error: The error (`RETRYING`, `FAILED`).
        hint: What may fix it (`FAILED`), or None.
        operation: The operation of the call as KMIP names it, `Batch` for a
            batch, `Message` for one already encoded (`CALL`), or None. From
            1.2.0 on.
        duration_us: How long the whole call took (`CALL`), or how long it
            waited for a connection (`POOL_WAITED`), in microseconds. From
            1.2.0 on.
        error_kind: The kind of error the call failed with (`Status`), or
            None if it succeeded (`CALL`). From 1.2.0 on.
        result_reason: The server's Result Reason as KMIP names it
            (`Item Not Found`), or None (`CALL`). From 1.2.0 on.
        nothing_was_sent: Of a call that was cancelled (`CALL`, with an
            `error_kind` of `CANCELLED`), whether it is certain that nothing of
            it was sent: False if the server may have done it. In every other
            event it is False, and says nothing. From 1.6.0 on.
    """

    kind: EventKind
    text: str
    message: str | None = None
    elapsed_us: int = 0
    host: str | None = None
    port: int = 0
    attempt: int = 0
    attempts: int = 0
    error: str | None = None
    hint: str | None = None
    operation: str | None = None
    duration_us: int = 0
    error_kind: Status | None = None
    result_reason: str | None = None
    nothing_was_sent: bool = False


Trace = Callable[[Event], None]


@dataclass(frozen=True)
class TlsDetails:
    """What TLS agreed on for a connection (`Client.tls_details`,
    `AsyncPool.tls_details`): a program
    checks with it that a server accepted what was asked of it, such as a
    post-quantum group (`Options.groups`).

    Attributes:
        version: The version, as OpenSSL names it: `"TLSv1.3"`, `"TLSv1.2"`.
        cipher_suite: The cipher suite, by its OpenSSL name
            (`"TLS_AES_256_GCM_SHA384"`).
        group: The key exchange group, by its name in the IANA registry of
            TLS Supported Groups (`"X25519MLKEM768"`, `"x25519"`,
            `"secp256r1"`), the name `Options.groups` takes; a group without
            a name there is its number (`"0x11ee"`). None when the key
            exchange used no group (TLS 1.2 with RSA key transport or
            finite-field Diffie-Hellman).
    """

    version: str
    cipher_suite: str | None
    group: str | None


def _agreed(copy: Callable[..., bool], handle: int) -> TlsDetails | None:
    """What `copy`, a function of the library, writes of the connection of
    `handle`: the texts, which are freed; None if nothing is known."""
    texts = c_void_p(), c_void_p(), c_void_p()
    copy(handle, *map(byref, texts))
    version, suite, group = [_take_string(text.value) for text in texts]
    return None if version is None else TlsDetails(version, suite, group)


@dataclass(frozen=True)
class Send:
    """What a request hook returns to send a request as it is."""


@dataclass(frozen=True)
class Refuse:
    """What a request hook returns to refuse a request: the call raises
    `Refused`, whose message carries `reason`, and nothing is sent."""

    reason: str


@dataclass(frozen=True)
class Fill:
    """What a request hook returns to send another request message in place
    of the one it was given: the same one with fields added. Only its batch
    items are taken, and they may only add to what the program wrote;
    anything else makes the call raise `Refused`."""

    message: Item


Verdict = Send | Refuse | Fill
"""What a request hook says of a request: `Send()` sends it as it is,
`Refuse(reason)` refuses it, `Fill(message)` sends that message instead.
Anything else, `None` included (a hook that returns nothing), refuses it:
a request the rule could not judge is not sent."""

RequestHook = Callable[[Item], Verdict]
"""A function asked about every request message before it leaves: given
the message (an `Item`, without the credentials of its header), it returns
a `Verdict`. See `Options.request_hook`."""


@dataclass(frozen=True)
class ProfileNote:
    """Why a profile sets a setting: the fields of the `INTEROP` note the
    library keeps with it (docs/interop.md in the repository).

    Attributes:
        date: When the behaviour of the server was observed, `YYYY-MM-DD`.
        change: What the client does with the setting that it would not do
            without.
        reason: What the server does, as observed.
        standard: What the specification or the KMIP Profiles say, with the
            section.
        tested: What shows it: the test that shows what the setting does
            without the server, or the request that measured it.
    """

    date: str
    change: str
    reason: str
    standard: str
    tested: str


@dataclass(frozen=True)
class ProfileEntry:
    """One setting of a profile (`kmip_profile_entry` in C), with why.

    Attributes:
        setting: The setting, as `Options` names it: `"mask_names"`,
            `"negotiation"`...
        value: The value the profile gives it: the member of that setting's
            constants (`MaskNames.NUMBER`).
        since: The first version of the product that needs it: `"5.30.0"`.
        until: The last version that needs it, or None if the later ones the
            profile knows need it too.
        note: Why: the server's behaviour, the standard and the test.
    """

    setting: str
    value: int
    since: str
    until: str | None
    note: ProfileNote


def _profile_text(value: bytes | None) -> str:
    return value.decode("utf-8") if value is not None else ""


def _profile_handles() -> list[int]:
    """The library's profiles; each lives as long as the program."""
    lib = _lib()
    return [lib.kmip_profile_at(index) for index in range(lib.kmip_profile_count())]


def _profile_of(handle: int) -> Profile:
    lib = _lib()
    return Profile(
        _profile_text(lib.kmip_profile_product(handle)),
        _profile_text(lib.kmip_profile_version(handle)),
    )


def _find_profile(product: str, version: str) -> int:
    """The library's profile of `product` at `version`."""
    found = c_void_p()
    error = c_void_p()
    check(
        _lib().kmip_profile_find(
            c_text(product, "Profile.product"),
            c_text(version, "Profile.version"),
            byref(found),
            byref(error),
        ),
        error,
    )
    assert found.value is not None
    return found.value


@dataclass(frozen=True)
class Profile:
    """A server's profile: one product at one version, whose settings the
    library keeps, built in or loaded from a file (`kmip_profile` in C;
    docs/profiles.md in the repository). Given to `Options.profile`, its
    settings apply where the options say nothing (0), and the product is
    declared as `Options.vendors` would.

    Made with `Profile.find`, which says at once if the library has no
    profile for it, listed with `Profile.all`, loaded with
    `Profile.from_file`, or suggested for a server by
    `Client.detect_profile`; one made directly is checked when it connects,
    and by the methods that read it.

    Attributes:
        product: The product, as people call it: `"Cosmian KMS"`.
        version: Its version: `"5.30.0"`. Only the versions the profile was
            prepared for are known.
    """

    product: str
    version: str

    @classmethod
    def all(cls) -> list[Profile]:
        """Every profile the library has, one per product and version: the
        built-in ones, then those loaded, in the order they were loaded
        (`profiles::tables()` in Rust). Read again at each call."""
        return [_profile_of(handle) for handle in _profile_handles()]

    @classmethod
    def find(cls, product: str, version: str) -> Profile:
        """The profile of `product` at `version`: the product as people call
        it (`"Cosmian KMS"`, in any case) or its name, in lower case with
        `_` between its words (`"cosmian_kms"`); the profile found has the product's own name.
        Raises `InvalidArgument`, whose message names the products or the
        versions the library knows, if it has none: a newer version may have
        fixed what the profile works around, or broken something else, and
        only the program can decide to use the profile of another one."""
        return _profile_of(_find_profile(product, version))

    def _handle(self) -> int:
        return _find_profile(self.product, self.version)

    def name(self) -> str:
        """The product in lower case with `_` between its words, which `find`
        also accepts, and the name of its function in Rust if it is built
        in: `"cosmian_kms"`."""
        return _profile_text(_lib().kmip_profile_name(self._handle()))

    def vendor(self) -> Vendor | None:
        """The product whose extensions a connection with this profile is
        told, at the profile's version (as `Options.vendors` would), or None
        if the library has no extensions of it."""
        handle = self._handle()
        product = _lib().kmip_profile_vendor(handle)
        if product is None:
            return None
        major, minor, patch = (int(part) for part in self.version.split("."))
        return Vendor(_profile_text(product), (major, minor, patch))

    def entries(self) -> list[ProfileEntry]:
        """What the profile sets, each setting with why."""
        lib = _lib()
        handle = self._handle()
        entries = []
        for index in range(lib.kmip_profile_entry_count(handle)):
            c = lib.kmip_profile_entry_at(handle, index).contents
            setting = _profile_text(c.setting)
            kind = SETTING_TYPES.get(setting, Negotiation if setting == "negotiation" else None)
            value = int(c.value)
            entries.append(
                ProfileEntry(
                    setting=setting,
                    value=kind(value) if kind is not None else value,
                    since=_profile_text(c.since),
                    until=None if c.until is None else _profile_text(c.until),
                    note=ProfileNote(
                        date=_profile_text(c.date),
                        change=_profile_text(c.change),
                        reason=_profile_text(c.reason),
                        standard=_profile_text(c.standard),
                        tested=_profile_text(c.tested),
                    ),
                )
            )
        return entries

    def settings(self) -> Settings:
        """What the profile sets, as `Settings`: 0 where it says nothing."""
        c = _ffi.kmip_settings()
        c.size = sizeof(_ffi.kmip_settings)
        error = c_void_p()
        check(_lib().kmip_profile_settings(self._handle(), byref(c), byref(error)), error)
        return read_settings(c)

    def negotiation(self) -> int:
        """What the profile says of the agreement on the KMIP version
        (`Negotiation`), or 0 if it says nothing."""
        value = _lib().kmip_profile_negotiation(self._handle())
        return Negotiation(value) if value else 0

    @property
    def source(self) -> str:
        """Where what the profile sets was measured: the `source` of its
        file, as its author wrote it (for Cosmian KMS, the reports of its
        verification)."""
        return _profile_text(_lib().kmip_profile_source(self._handle()))

    @property
    def built_in(self) -> bool:
        """Whether the profile is built into the library (True) or was
        loaded from a file or a text (`Profile.load`)."""
        return bool(_lib().kmip_profile_built_in(self._handle()))

    @property
    def identifies(self) -> ProfileIdentity | None:
        """How a server says it is the product of the profile, in its answer
        to *Query*: what `Client.detect_profile` compares. None if the
        profile does not say: it cannot be detected."""
        c = _ffi.kmip_profile_identity()
        c.size = sizeof(_ffi.kmip_profile_identity)
        if not _lib().kmip_profile_identifies(self._handle(), byref(c)):
            return None
        # A newer library may say a place this package has no name for: its
        # number, then, as `ProfileEntry.value` gives a value it does not know.
        try:
            version_from: VersionFrom | int = VersionFrom(c.version_from)
        except ValueError:
            version_from = int(c.version_from)
        return ProfileIdentity(
            vendor_identification=_profile_text(c.vendor_identification),
            server_name=None if c.server_name is None else _profile_text(c.server_name),
            product_name=None if c.product_name is None else _profile_text(c.product_name),
            version_from=version_from,
        )

    # ---- Which profile a server needs ------------------------------------

    @classmethod
    def identify(cls, answer: QueryResponse) -> DetectedProfile:
        """Which profile the server that gave `answer` (an answer to *Query*
        the program already has: `client.query(...)`, from a `Pool` or an
        `AsyncPool`) needs, as `Client.detect_profile` says it. Only its
        *Vendor Identification* and *Server Information* are read. It
        suggests and applies nothing."""
        if not isinstance(answer, QueryResponse):
            raise TypeError(f"answer is a QueryResponse, not {type(answer).__name__}")
        c = _ffi.kmip_query_response()
        c.size = sizeof(_ffi.kmip_query_response)
        keep = _convert.Keep()
        detected = c_void_p()
        error = c_void_p()
        try:
            # Only the two fields read: a value elsewhere that no C structure
            # could hold is no error of this.
            _convert.fields_to_c(answer, c, ("vendor_identification", "server_information"), keep)
            status = _lib().kmip_profile_identify(byref(c), byref(detected), byref(error))
        finally:
            keep.wipe()
        check(status, error)
        return _take_detected(detected)

    # ---- Profiles from files ---------------------------------------------

    @classmethod
    def from_file(cls, path: str | os.PathLike[str], version: str) -> Profile:
        """Loads the profile in the file at `path` (docs/profiles/format.md
        in the repository), as `load` does, and gives it at `version`.

        A version the file does not have raises `InvalidArgument`, and leaves
        the profile loaded at the versions it has."""
        found = c_void_p()
        error = c_void_p()
        status = _lib().kmip_profile_load_file(
            _file(path), c_text(version, "version"), byref(found), byref(error)
        )
        check(status, error)
        assert found.value is not None
        return _profile_of(found.value)

    @classmethod
    def from_text(cls, text: str, version: str) -> Profile:
        """Loads the profile in `text`, as `load_text` does, and gives it at
        `version`."""
        found = c_void_p()
        error = c_void_p()
        status = _lib().kmip_profile_load_text(
            c_text(text, "text"), c_text(version, "version"), byref(found), byref(error)
        )
        check(status, error)
        assert found.value is not None
        return _profile_of(found.value)

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> None:
        """Loads the profile in the file at `path`, in the format of the
        built-in ones (docs/profiles/format.md in the repository), for the
        rest of the program: from then on `find`, `all`, `Options.profile`,
        the detection and the hints know it, at every version it was
        prepared for. Nothing is applied by itself.

        The file is checked strictly, as a built-in profile is: it is
        refused with `InvalidArgument`, whose message says the file, the
        line, the column and the key, if it is not in the format, if it sets
        what a profile never sets (TLS, credentials, the server's address,
        `identifier_check`, `keep_unread_answer`), if it says something else
        than a profile the library has for the same product and version (but
        for a built-in one that sets nothing: the one loaded wins), or
        once the program has loaded 256. The same profile loaded again is
        the one loaded first; a loaded profile is never freed nor changed.
        Safe from any thread."""
        error = c_void_p()
        check(_lib().kmip_profile_load_file(_file(path), None, None, byref(error)), error)

    @classmethod
    def load_text(cls, text: str) -> None:
        """Loads the profile in `text`, as `load` does from a file: for a
        program that keeps its profiles elsewhere."""
        error = c_void_p()
        check(
            _lib().kmip_profile_load_text(c_text(text, "text"), None, None, byref(error)),
            error,
        )

    @classmethod
    def validate(cls, text: str) -> None:
        """Checks the text of a profile as `load_text` would, without loading
        it: `InvalidArgument`, whose message says where and what is wrong,
        if it would be refused. It does not compare it with the profiles the
        library has."""
        error = c_void_p()
        check(_lib().kmip_profile_validate(c_text(text, "text"), byref(error)), error)

    def __str__(self) -> str:
        return f"{self.product} {self.version}"


def _file(path: str | os.PathLike[str]) -> bytes:
    """The path of a profile's file, for C."""
    if not isinstance(path, (str, os.PathLike)):
        raise TypeError(f"path is a str or a path, not {type(path).__name__}")
    return c_text(os.fspath(path), "path")


@dataclass(frozen=True)
class ProfileIdentity:
    """How a server says it is the product of a profile, in its answer to
    *Query* (`Profile.identifies`; `kmip_profile_identity` in C). Each text
    is compared whole, without regard to case.

    Attributes:
        vendor_identification: The *Vendor Identification* the server gives:
            `"cosmian"`.
        server_name: The *Server Name* of its *Server Information*, or None
            if the profile does not compare it: `"Cosmian KMS"`.
        product_name: The *Product Name* of its *Server Information*, or None
            if the profile does not compare it.
        version_from: Where the version of the product is read
            (`VersionFrom.SERVER_VERSION`), or its number if this package
            does not know it (a newer library of the same ABI may say one).
    """

    vendor_identification: str
    server_name: str | None
    product_name: str | None
    version_from: VersionFrom | int


@dataclass(frozen=True)
class DetectedProfile:
    """What a server says it is, and the profiles there are for it
    (`Client.detect_profile`, `Profile.identify`; `kmip_detected` in C). A
    suggestion for the program, which decides: nothing applies a profile by
    itself. `str()` says it in one sentence: `the server is Cosmian KMS
    5.30.0; its profile: Cosmian KMS 5.30.0`.

    Attributes:
        vendor_identification: The *Vendor Identification* the server gave,
            or None.
        server_name: The *Server Name* of its *Server Information*, or None.
        product_name: The *Product Name* of its *Server Information*, or None.
        server_version: The *Server Version* of its *Server Information*, as
            it wrote it but for the spaces around it, or None.
        version: The version of the product (`"5.30.0"`), when its *Server
            Version* is `major.minor.patch`; None otherwise.
        product: The product, as a profile names it (`"Cosmian KMS"`), when a
            profile identifies the server; None when none does.
        profiles: The profiles prepared for this product at this version:
            those loaded first, then the built-in one. Mostly one, or none.
        nearest: When no profile was prepared for this version: the profile
            of the nearest older version the library knows, or None. Never a
            profile for this server: it may have fixed what that one works
            around, or broken something else. Only the program can decide to
            try it.
    """

    vendor_identification: str | None
    server_name: str | None
    product_name: str | None
    server_version: str | None
    version: str | None
    product: str | None
    profiles: tuple[Profile, ...]
    nearest: Profile | None
    _text: str = field(default="", repr=False, compare=False)

    @property
    def profile(self) -> Profile | None:
        """The first of `profiles`: the profile for the server, if there is
        one."""
        return self.profiles[0] if self.profiles else None

    def __str__(self) -> str:
        return self._text


def _take_detected(detected: c_void_p) -> DetectedProfile:
    """A copy of a `kmip_detected`, which is freed."""
    handle = detected.value
    assert handle is not None
    try:
        return _read_detected(handle)
    finally:
        _lib().kmip_detected_free(handle)
        detected.value = None


def _read_detected(handle: int) -> DetectedProfile:
    """A copy of a `kmip_detected`: one the library gave, or one it lends to
    a completion. Its profiles live as long as the program."""
    lib = _lib()

    def optional(value: bytes | None) -> str | None:
        return None if value is None else _profile_text(value)

    nearest = lib.kmip_detected_nearest(handle)
    return DetectedProfile(
        vendor_identification=optional(lib.kmip_detected_vendor_identification(handle)),
        server_name=optional(lib.kmip_detected_server_name(handle)),
        product_name=optional(lib.kmip_detected_product_name(handle)),
        server_version=optional(lib.kmip_detected_server_version(handle)),
        version=optional(lib.kmip_detected_version(handle)),
        product=optional(lib.kmip_detected_product(handle)),
        profiles=tuple(
            _profile_of(lib.kmip_detected_profile_at(handle, index))
            for index in range(lib.kmip_detected_profile_count(handle))
        ),
        nearest=None if nearest is None else _profile_of(nearest),
        _text=_profile_text(lib.kmip_detected_text(handle)),
    )


if TYPE_CHECKING:

    class _Credentials:
        """Given as items or structures, read as items."""

        def __get__(self, instance: object, owner: type | None = None) -> Sequence[Item]: ...
        def __set__(self, instance: object, value: Sequence[Item | Structure]) -> None: ...


@dataclass(kw_only=True, slots=True, weakref_slot=True)
class Options:
    """Everything that can be said of a connection. Only `host` is required
    (from 1.6.0 on, not by `check_tls`): what is 0, empty or None is the default of the library
    (docs/configuration.md and docs/python/settings.md in the repository).

    Attributes:
        host: The server: a name, an IPv4 address or an IPv6 address
            without brackets, never with a port (`port`).
        port: Its port. None: 5696. 0 is refused.
        ca_file: A file with the CA certificates to trust, in PEM. Neither
            this nor `ca_pem`: the authorities of the system.
        ca_files: More files like it: those of all of them are trusted. From
            1.5.0 on.
        ca_pem: The same as `ca_file`, in memory.
        certificate_file: The client's certificate (and its chain), a PEM file.
        key_file: The client's private key, a PEM file.
        certificate_pem: The client's certificate, in memory.
        key_pem: The client's private key, in memory.
        pkcs12: The client's certificate and key as a PKCS #12 archive.
        pkcs12_password: The password of the archive.
        key_passphrase: The passphrase of the private key of `key_file` or
            `key_pem`, if it is encrypted. None: an encrypted key is a
            `ConfigurationError` when connecting; nothing asks for it on
            the terminal.
        server_name: The name the server's certificate must have, if not
            `host` (an IPv6 host without its zone).
        insecure_skip_verification: Do not verify the server's certificate.
            For tests only.
        allow_common_name: Take by its *Common Name* a certificate that has no
            host name in its *Subject Alternative Name*, for a server with an
            old one. False: the name of the server is looked for only in the
            second, as RFC 9525 says, and such a certificate is a `TlsError`
            that says so. From 2.0.0 on.
        cipher_list: The TLS 1.2 ciphers, in OpenSSL's syntax.
        cipher_suites: The TLS 1.3 cipher suites, in OpenSSL's syntax.
        groups: The key exchange groups to offer, in order of preference, in
            OpenSSL's syntax: `"X25519MLKEM768:x25519"`. None: OpenSSL's
            list. A hybrid post-quantum group needs OpenSSL 3.5 or later;
            one this OpenSSL does not have is a `ConfigurationError` when
            connecting. `Client.tls_details` says which one TLS agreed on.
        signature_algorithms: The signature algorithms of the TLS handshake,
            in order of preference, by the names OpenSSL gives them:
            `"ecdsa_secp384r1_sha384:rsa_pss_rsae_sha256"`. They are those
            the server may sign with, and those this client signs with if it
            has a certificate; TLS announces them for the signatures of the
            certificates too. None: OpenSSL's list. `mldsa87` and its like
            need OpenSSL 3.5 or later; a name this OpenSSL does not have is
            a `ConfigurationError` when connecting, which says which. From
            1.5.0 on.
        crl_file: A PEM file with the certificate revocation lists (CRL) that
            say whether the server's certificate, or one of its chain, was
            revoked: one of each authority of the chain, the root's
            included, one after another. None: nothing is checked. With a
            file, a certificate that was revoked does not connect, and
            neither does one whose authority has no list in it, or one out
            of date or signed by somebody else. The file is read again for
            each connection that is opened; the library never downloads a
            list. With `insecure_skip_verification` nothing is checked. From
            1.5.0 on.
        crl_files: More files like it, each read again as it is: the lists of
            all of them count. From 1.6.0 on.
        crl_pem: The same as `crl_file`, in memory: one list or several, one
            after another. With both, the lists of both count. They are those
            of the client, or of the pool, for as long as it lives: with new
            ones the program makes another. From 1.5.0 on.
        disable_tls_session_reuse: Make a whole TLS handshake for every
            connection. False: the connections of a client, or of a pool,
            after the first offer the server a TLS session of the ones
            before, for five minutes at most, and the handshake is shorter.
            A session is only for the same server and these same options, and
            with a revocation list none is offered. From 1.6.0 on.
        minimum_tls_version: `TlsVersion.TLS_1_2` or `TLS_1_3`. 0: TLS 1.2.
        maximum_tls_version: The newest TLS offered, to see whether a server
            accepts an older one. 0: the newest OpenSSL has. Older than
            `minimum_tls_version` is a `ConfigurationError`.
        https: Send the messages in HTTPS POST requests instead of over TLS.
        https_path: The path of those requests. None: `/kmip`. It turns
            `https` on by itself.
        encoding: `Encoding.TTLV`, `JSON` or `XML`. 0: TTLV.
        versions: The KMIP versions to agree on with the server
            (`Version`), which is asked which of them it has, also if there
            is one: the first of its list that is here. None: every one of
            the library.
        version: The KMIP version to speak (`Version`), without asking the
            server whether it has it: one that does not refuses the first
            request. `versions` does nothing then. None: one is agreed on.
            From 1.5.0 on.
        timeout: How long to wait for an answer, in seconds or a
            `timedelta`, as every time of the package. None: the default
            (30 s); negative: for ever. 0 is refused, as in the two below.
        connect_timeout: How long to wait for the connection. None: the
            default; negative: for ever.
        exchange_timeout: The longest a whole exchange may take: writing a
            request and reading its whole response. None: the default, 120 s,
            so that a server that answers a few bytes at a time, each within
            `timeout`, cannot hold a call for ever. Negative: no bound beyond `timeout` for each
            read and write. When it passes, the call raises
            `TimeoutFailure`, and is sent again as `retry` says.
        max_message_size: The largest message accepted, in bytes. 0: the default.
        max_depth: The deepest nesting accepted. 0: the default (64). At
            most 128: more is taken as 128, so that no message can overflow
            the stack of the thread that reads it.
        max_message_items: The most items a message may have, counting each
            structure and each field. 0: the default, 262,144, or one for
            each 64 bytes of `max_message_size` if that is more. From 1.6.0
            on.
        pool_wait: How long a pool makes a caller wait for a connection.
            None: until 30 seconds pass without any coming back; negative: for
            ever. 0: it does not wait.
        username: *Username* of a credential sent with every request.
        password: Its *Password*.
        credentials: More credentials sent with every request, of any type
            (device, attestation, one-time password, ticket...):
            *Credential* structures, sent after that of `username`. Every
            connection made with these options sends them: those of a pool,
            synchronous or asynchronous, and those opened again.
        vendors: The products the server is (`Vendor`, or the name).
        extension_names: `ExtensionNames`: how a vendor's items are written.
        enumeration_names: `EnumerationNames`: how enumerations are written.
        unreadable_attributes: `UnreadableAttributes`: what to do with an
            attribute of a response that cannot be read.
        tag_names: `TagNames`: KMIP's tags in JSON and XML by name or in
            hexadecimal.
        mask_names: `MaskNames`: masks in JSON and XML by the names of their
            bits or as numbers. 0: by name, the standard's form.
        json_numbers: `JsonNumbers`: numbers in JSON as JSON numbers or as
            hexadecimal strings.
        json_date_times: `JsonDateTimes`: Date-Time values in JSON as text
            or in hexadecimal.
        structure_types: `StructureTypes`: whether a structure says its type
            in JSON and XML.
        xml_namespace: `XmlNamespace`: whether an XML message is in KMIP's
            namespace.
        text_reading: `TextReading`: how strictly a response in JSON or XML
            is read.
        keep_unread_answer: Keep the start of an answer that arrives whole
            and cannot be read (TTLV that is not valid, JSON or XML that is
            not KMIP) in the `InvalidResponse`, where
            `KmipError.unread_answer` gives it: up to this many bytes,
            never more than `UnreadAnswer.MAX` (1 MiB). None, the default,
            and 0: nothing, unless a `Call` says otherwise; no profile
            sets it. The answer can hold secrets (keys, passwords): for
            diagnosing a server only.
        identifier_check: `IdentifierCheck`: whether a response must be
            about the object its request named. 0: it must
            (`IdentifierCheck.MATCH`): a response to Get, Activate, Revoke,
            Destroy, Encrypt, Decrypt, Sign and the other operations on one
            object that names another is an `InvalidResponse`. `OFF` does
            not compare, for a server known to write identifiers in a form
            of its own. No profile sets it.
        negotiation: `Negotiation`: what the agreement on the version makes
            of an answer to *Discover Versions* it cannot read.
        profile: The server's `Profile`: its settings apply where these
            options say nothing (0). None: the standard.
        retry: When to send a request again when the connection fails.
            None: once, the operations that only read. It covers the
            requests of a client that is connected, not connecting.
        connect_retry: How `Client(options)` (and a pool opening a
            connection) tries again when it cannot open the first
            connection: nothing listens yet, the TLS handshake fails, or the
            connection is lost while the version is agreed. `also` means
            nothing here. None, the default: one attempt, and its failure is
            the error.
        connection: `Connection`: one connection kept open, or one per request.
        trace: A function told what the client does (`Event`). It is called
            by the thread that uses the client, or the pool's thread.
        request_hook: A function asked about every request message before
            it leaves (`RequestHook`): to send it, refuse it or send it with
            fields added. None, the default: nothing is asked. It is called
            by the thread that uses the client, by every client of a pool,
            or by the pool's thread, and must be quick.
        header_fields: Fields of the header of every request
            (`HeaderFields`), but those that agree on the version; a call or
            a batch may say others. None, the default: none. From 1.4.0 on."""

    host: str = ""
    port: int | None = None
    ca_file: str | os.PathLike[str] | None = None
    ca_files: Sequence[str | os.PathLike[str]] = field(default_factory=tuple)
    ca_pem: bytes | None = None
    certificate_file: str | os.PathLike[str] | None = None
    key_file: str | os.PathLike[str] | None = None
    certificate_pem: bytes | None = None
    key_pem: bytes | None = field(default=None, repr=False)
    pkcs12: bytes | None = field(default=None, repr=False)
    pkcs12_password: str | None = field(default=None, repr=False)
    key_passphrase: str | None = field(default=None, repr=False)
    server_name: str | None = None
    insecure_skip_verification: bool = False
    cipher_list: str | None = None
    cipher_suites: str | None = None
    groups: str | None = None
    minimum_tls_version: int = 0
    maximum_tls_version: int = 0
    https: bool = False
    https_path: str | None = None
    encoding: int = 0
    versions: Sequence[int] = field(default_factory=tuple)
    timeout: Time | None = None
    connect_timeout: Time | None = None
    exchange_timeout: Time | None = None
    max_message_size: int = 0
    max_depth: int = 0
    pool_wait: Time | None = None
    username: str | None = None
    password: str | None = field(default=None, repr=False)
    if TYPE_CHECKING:
        credentials: _Credentials = _Credentials()
    else:
        credentials: Sequence[Item] = field(default_factory=tuple, repr=False)
    vendors: Sequence[Vendor | str] = field(default_factory=tuple)
    extension_names: int = 0
    enumeration_names: int = 0
    unreadable_attributes: int = 0
    tag_names: int = 0
    mask_names: int = 0
    json_numbers: int = 0
    json_date_times: int = 0
    structure_types: int = 0
    xml_namespace: int = 0
    text_reading: int = 0
    keep_unread_answer: int | None = None
    identifier_check: int = 0
    negotiation: int = 0
    profile: Profile | None = None
    retry: Retry | None = None
    connect_retry: Retry | None = None
    connection: int = 0
    trace: Trace | None = None
    request_hook: RequestHook | None = None
    header_fields: HeaderFields | None = None
    signature_algorithms: str | None = None
    crl_file: str | os.PathLike[str] | None = None
    crl_files: Sequence[str | os.PathLike[str]] = field(default_factory=tuple)
    crl_pem: bytes | None = None
    version: int | None = None
    max_message_items: int = 0
    disable_tls_session_reuse: bool = False
    allow_common_name: bool = False

    def __setattr__(self, name: str, value: object) -> None:
        if name == "credentials":
            value = _convert.as_items(value)
        object.__setattr__(self, name, value)  # super() is of the class without its slots

    def __repr__(self) -> str:
        """The options without the secrets, and `https_path` without its query,
        which may hold one."""
        path = self.https_path
        if path is not None and "?" in str(path):
            return repr(dataclasses.replace(self, https_path=str(path).partition("?")[0]))
        fields = (field.name for field in dataclasses.fields(self) if field.repr)
        shown = ", ".join(f"{name}={getattr(self, name)!r}" for name in fields)
        return f"{type(self).__name__}({shown})"

    def with_settings(self, settings: Settings) -> Options:
        """A copy of these options with what `settings` says over their own
        settings (`ClientBuilder::settings` in Rust); what `settings` does
        not say stays as it was."""
        return dataclasses.replace(self, **_given_settings(settings))

    def check_tls(self) -> None:
        """Checks the settings of TLS without connecting: it reads the files
        and gives everything to OpenSSL, as `Client` would, and keeps nothing.
        Nothing is sent and no name is looked up. A `ConfigurationError` if
        one cannot be used, whose `values.setting` says which. Whether the server
        accepts them only connecting says. A private key that OpenSSL
        reads from a device, with a provider of its own, is asked for: its module
        is loaded, and may log in. From 1.5.0 on."""
        library = _library.lib()
        keep = _convert.Keep()
        error = c_void_p()
        try:
            c, _ = options_to_c(self, keep)
            status = library.kmip_options_check_tls(byref(c), byref(error))
        finally:
            keep.wipe()
        check(status, error)


def _path(value: str | os.PathLike[str] | None, keep: _convert.Keep, what: str) -> bytes | None:
    if value is None:
        return None
    if not isinstance(value, (str, os.PathLike)):
        raise TypeError(f"{what} is a path, not {type(value).__name__}")
    return keep.text(os.fspath(value), what)


def _paths(values: Any, keep: _convert.Keep, what: str) -> _ffi.kmip_text_list:
    out = _ffi.kmip_text_list()
    paths = [_path(value, keep, what) for value in _convert._sequence(values, what)]
    if None in paths:
        raise TypeError(f"{what} is of paths, not None")
    if paths:
        out.items, out.count = keep.array(c_char_p, paths), len(paths)
    return out


def _vendor(vendor: Vendor | str, keep: _convert.Keep) -> _ffi.kmip_vendor:
    if isinstance(vendor, str):
        vendor = Vendor(vendor)
    if not isinstance(vendor, Vendor):
        raise TypeError(f"a vendor is a Vendor or a str, not {type(vendor).__name__}")
    out = _ffi.kmip_vendor()
    out.size = sizeof(_ffi.kmip_vendor)  # as KMIP_VENDOR_INIT sets it, in a list too
    out.product = keep.text(vendor.product, "Vendor.product")
    if vendor.version is not None:
        out.versioned = True
        major, minor, patch = vendor.version
        set_field(out, "major", major, "Vendor.version")
        set_field(out, "minor", minor, "Vendor.version")
        set_field(out, "patch", patch, "Vendor.version")
    return out


def _retry(given: Retry, name: str, keep: _convert.Keep) -> Any:
    """A `kmip_retry` of `given`, kept alive by `keep`, for the option
    `name` of `Options`."""
    if not isinstance(given, Retry):
        raise TypeError(f"Options.{name} is a Retry, not {type(given).__name__}")
    retry = _ffi.kmip_retry()
    retry.size = sizeof(_ffi.kmip_retry)
    for field_name in ("attempts", "backoff"):
        set_field(retry, field_name, getattr(given, field_name), f"Retry.{field_name}")
    for field_name in ("delay", "max_delay"):
        wait = milliseconds(getattr(given, field_name), f"Retry.{field_name}")
        set_field(retry, f"{field_name}_ms", wait, f"Retry.{field_name}")
    if retry.backoff == 0:
        raise ValueError("Retry.backoff cannot be 0: 1 waits the same every time")
    if retry.attempts == 0:
        if given != Retry():
            raise ValueError(
                "a Retry without attempts never retries: what else it says means nothing"
            )
        retry.backoff = retry.max_delay_ms = 0
    if retry.max_delay_ms == 0:
        # 0 is the default there: with a zero, no first wait, and so none.
        retry.delay_ms = 0
    if given.also:
        also = [number(o, c_uint32, "Retry.also") for o in given.also]
        retry.also.items = keep.array(c_uint32, also)
        retry.also.count = len(also)
    keep.alive.append(retry)
    return pointer(retry)


def _event_text(text: str) -> str:
    """The text of an event with the Python names in the library's hint, and
    nothing else changed: the rest is the message exchanged, or an error that
    may quote the server."""
    return "\n".join(
        in_python(line) if line.startswith("kmip: hint:") else line for line in text.split("\n")
    )


def _trace_function(
    trace: Trace | None, made_in: Callable[[int], contextvars.Context | None] | None = None
) -> Any:
    """The C function of a trace, or a null one; to keep alive as long as
    the client it is given to. `made_in` gives the context to run it in for the
    request of an asynchronous pool with the number it is given."""
    if trace is None:
        return _ffi.kmip_trace_function()

    def called(user: int | None, event: Any) -> None:
        del user
        e = event.contents

        def text(value: bytes | None) -> str | None:
            return None if value is None else value.decode("utf-8", "replace")

        try:
            kind: EventKind | int = EventKind(e.kind)
        except ValueError:
            kind = e.kind
        hint = text(e.hint)
        error_kind = e.error_kind
        try:
            failed = Status(error_kind) if error_kind else None
        except ValueError:  # a kind of a newer library
            failed = Status.INTERNAL
        context = made_in(e.call_user) if made_in and e.call_user else None
        told = Event(
            kind=kind,  # type: ignore[arg-type]
            text=_event_text(text(e.text) or ""),
            message=text(e.message),
            elapsed_us=e.elapsed_us,
            host=text(e.host),
            port=e.port,
            attempt=e.attempt,
            attempts=e.attempts,
            error=text(e.error),
            # The hint is the library's own words, written for C: with
            # the Python names.
            hint=None if hint is None else in_python(hint),
            operation=text(e.operation),
            duration_us=e.duration_us,
            error_kind=failed,
            result_reason=text(e.result_reason),
            nothing_was_sent=e.nothing_was_sent,
        )
        try:
            if context is None:
                trace(told)
            else:
                context.run(trace, told)
        except BaseException as error:
            # It goes no further: the client carries on. ctypes reports it too
            # (sys.unraisablehook).
            _log.error("a trace failed; the call goes on", exc_info=error)
            raise

    return _ffi.kmip_trace_function(called)


def _request_hook_function(hook: RequestHook | None) -> Any:
    """The C function of a request hook, or a null one; to keep alive as
    long as the client it is given to."""
    if hook is None:
        return _ffi.kmip_request_hook()

    def refuse(verdict: int, reason: str) -> None:
        text = reason.replace("\0", " ").encode("utf-8", "replace")
        _lib().kmip_verdict_refuse(verdict, text, None)

    def called(user: int | None, data: int, length: int, verdict: int) -> None:
        del user
        # Nothing may cross back into C: a hook that fails refuses, so that
        # a request its rule could not judge is not sent.
        try:
            try:
                said = hook(decode_memory(data, length))
                if isinstance(said, Send):
                    _lib().kmip_verdict_send(verdict, None)
                elif isinstance(said, Refuse):
                    refuse(verdict, str(said.reason))
                elif isinstance(said, Fill):
                    error = c_void_p()
                    with said.message._encoded() as filled:
                        status = _lib().kmip_verdict_fill(
                            verdict, filled.data, filled.len, byref(error)
                        )
                    check(status, error)
                else:
                    returned = type(said).__name__
                    refuse(verdict, f"the request hook returned {returned}, not a Verdict")
            except BaseException as error:  # noqa: BLE001
                if not isinstance(error, Exception):
                    stopped.by = error
                refuse(verdict, f"the request hook failed: {reason_of(error).decode()}")
        except BaseException:  # noqa: BLE001
            _lib().kmip_verdict_refuse(verdict, b"the request hook failed", None)

    return _ffi.kmip_request_hook(called)


def _that_answers(function: Any) -> tuple[Any, int | None]:
    """The request hook `function` as C is given it, and its `user`: by the one
    of the library that refuses what `function` says nothing about. Python may
    raise the exception of a signal as `called` starts, before its `try`, and
    ctypes only reports it. `function` is to be kept as before."""
    if not function:
        return function, None
    asks = cast(_library.lib().kmip_request_hook_answered, _ffi.kmip_request_hook)
    return asks, addressof(function)


def _settings_to_c(settings: Settings) -> Any:
    """A `kmip_settings` from `settings`, each value checked."""
    if not isinstance(settings, Settings):
        raise TypeError(f"expected Settings, not {type(settings).__name__}")
    c = _ffi.kmip_settings()
    c.size = sizeof(_ffi.kmip_settings)
    for name in CALL_SETTINGS:
        if name != "keep_unread_answer":
            set_field(c, name, getattr(settings, name), f"Settings.{name}")
    c.keep_unread_answer = kept(settings.keep_unread_answer, "Settings.keep_unread_answer")
    return c


def pool_wait(given: Time | None, what: str) -> int:
    """How long a call waits for a connection, for C: 0 is not given there, not to
    wait is KMIP_NO_WAIT, and any other negative is no limit."""
    if given is None:
        return 0
    return max(milliseconds(given, what), -1) or -(2**63)


def options_to_c(options: Options, keep: _convert.Keep) -> tuple[Any, Any]:
    """A `kmip_options` from `options`, and its trace and request hook
    functions, which are to be kept alive as long as what is made with them.
    Every value is checked against the type C gives it."""
    if not isinstance(options, Options):
        raise TypeError(f"expected Options, not {type(options).__name__}")
    c = _ffi.kmip_options()
    c.size = sizeof(_ffi.kmip_options)
    for name in (
        "host",
        "pkcs12_password",
        "key_passphrase",
        "server_name",
        "cipher_list",
        "cipher_suites",
        "groups",
        "signature_algorithms",
    ):
        value = getattr(options, name)
        if value is not None:
            setattr(c, name, keep.text(value, f"Options.{name}"))
    if options.https_path is not None:
        c.https_path = keep.text(options.https_path, "Options.https_path")
    for name in ("ca_file", "certificate_file", "key_file", "crl_file"):
        setattr(c, name, _path(getattr(options, name), keep, f"Options.{name}"))
    c.ca_files = _paths(options.ca_files, keep, "Options.ca_files")
    c.crl_files = _paths(options.crl_files, keep, "Options.crl_files")
    for name, secret in (
        ("ca_pem", False),
        ("certificate_pem", False),
        ("key_pem", True),
        ("crl_pem", False),
    ):
        value = getattr(options, name)
        if value is not None:
            setattr(c, name, keep.data(value, secret, f"Options.{name}"))
    if options.pkcs12 is not None:
        c.pkcs12 = keep.data(options.pkcs12, True, "Options.pkcs12")
    if options.port is not None:
        if options.port == 0:
            raise ValueError("Options.port cannot be 0: None is 5696")
        set_field(c, "port", options.port, "Options.port")
    for name in ("timeout", "connect_timeout", "exchange_timeout"):
        setattr(c, f"{name}_ms", limit(getattr(options, name), f"Options.{name}"))
    c.pool_wait_ms = pool_wait(options.pool_wait, "Options.pool_wait")
    c.keep_unread_answer = kept(options.keep_unread_answer, "Options.keep_unread_answer")
    for name in (
        "insecure_skip_verification",
        "disable_tls_session_reuse",
        "allow_common_name",
        "minimum_tls_version",
        "maximum_tls_version",
        "https",
        "encoding",
        "max_message_size",
        "max_depth",
        "max_message_items",
        "extension_names",
        "enumeration_names",
        "unreadable_attributes",
        "tag_names",
        "mask_names",
        "json_numbers",
        "json_date_times",
        "structure_types",
        "xml_namespace",
        "text_reading",
        "identifier_check",
        "negotiation",
        "connection",
    ):
        set_field(c, name, getattr(options, name), f"Options.{name}")
    if options.profile is not None:
        profile = options.profile
        if not isinstance(profile, Profile):
            raise TypeError(f"Options.profile is a Profile, not {type(profile).__name__}")
        c.profile_product = keep.text(profile.product, "Profile.product")
        c.profile_version = keep.text(profile.version, "Profile.version")
    c.version = spoken(options.version, "Options.version")
    if options.versions:
        versions = [number(v, c_uint32, "Options.versions") for v in options.versions]
        c.versions.items = keep.array(c_uint32, versions)
        c.versions.count = len(versions)
    for name in ("username", "password"):
        value = getattr(options, name)
        if value is not None:
            setattr(c, name, keep.text(value, f"Options.{name}"))
    if options.credentials:
        _convert.to_c_field(
            c, "credentials", "items", options.credentials, keep, what="Options.credentials"
        )
    if options.vendors:
        vendors = [_vendor(v, keep) for v in options.vendors]
        c.vendors.items = keep.array(_ffi.kmip_vendor, vendors)
        c.vendors.count = len(vendors)
    if options.retry is not None:
        c.retry = _retry(options.retry, "retry", keep)
    if options.connect_retry is not None:
        c.connect_retry = _retry(options.connect_retry, "connect_retry", keep)
    if options.header_fields is not None:
        c.header_fields = _convert.header_fields_to_c(
            options.header_fields, keep, "Options.header_fields"
        )
    trace = _trace_function(options.trace)
    c.trace = trace
    hook = _request_hook_function(options.request_hook)
    c.request_hook, c.request_hook_user = _that_answers(hook)
    return c, (trace, hook)


# ---------------------------------------------------------------------------
# A transport of the caller's own
# ---------------------------------------------------------------------------


class Transport(Protocol):
    """A way of carrying messages of the caller's own (a tunnel, a test
    double), for `Client.over`.

    It may also have a `close()` method, called once: when the client is
    closed, or as soon as an exchange fails (`exchange` raised, or what it
    returned is not bytes), since a late answer must not be read as the
    answer to the next request. Bytes that come back keep the transport,
    even bytes that cannot be read as a response. So does a
    `ConfigurationError` that `exchange` raises: it says that nothing was
    sent, for what the transport finds before it writes anything. The call
    raises one too, with its `nothing_was_sent`, and the next call uses the
    transport. From 1.5.0 on.

    The call fails with a `ConnectionFailure`, whatever `exchange` raises, but
    for the errors of this library that say what else a connection fails of:
    a `TimeoutFailure`, a `TlsError` (the handshake failed, so that nothing was
    sent), an `HttpError` and an `InvalidResponse` are those of the call too.
    `raise TimeoutFailure(why)` is enough, and a `TimeoutError` of Python is one
    too. From 1.6.0 on.

    If its connection is lost it fails, and does not open another by itself:
    the library cannot see that, and `Client.purge` would destroy an object
    through a connection on which nobody looked at it.

    It may also have these, from 1.4.0 on:

    - `encoding`, an `Encoding`: what the messages are written in, TTLV
      without it. With JSON or XML, `exchange` is given that text, and what
      it returns is read as it: the library translates. - `tls_details`, a
      `TlsDetails`: what TLS agreed on for the connection the messages travel
      on, for `Client.tls_details`: read each time that is. None: not TLS, or
      not said. - `limit_exchange(seconds: float) -> bool`: called before
      `exchange` for a call with an `exchange_timeout` of its own, with what
      the next exchange, and only that one, may take (negative: no limit). The
      transport keeps it: the library cannot interrupt `exchange`. False, or no
      such method: the call raises `ConfigurationError` and nothing is sent. -
      `receive() -> bytes | None` and `reply(response: bytes) -> None`, for
      `Client.serve`: the next request message of the server (None: it closed
      the connection), and the response to it. An exception ends `serve` with a
      `ConnectionFailure` that says its text. Without both, `serve` raises
      `ConfigurationError`. - `max_message_size` and `max_depth`, from 1.5.0 on:
      the largest message `receive` may give, in bytes, and its deepest nesting.
      A larger one ends `serve`. Without them, or 0: 16 MiB and 64 levels. -
      `max_message_items`, from 1.6.0 on: its most items, counting each structure
      and each field. Without it, or 0: 262,144, or one for each 64 bytes of
      `max_message_size` if that is more.

    `encoding` and the last three are read once, by `Client.over`."""

    def exchange(self, request: bytes) -> bytes:
        """Sends one request message (TTLV, or `encoding`) and returns the
        response message, in the same.
        An exception says there is none; its text is the reason.

        The library sees the size of the response when it is whole. A transport
        that reads it from a stream takes how much to read from
        `kmipkit.message_length`, which refuses one that is too large.

        `request` is an immutable `bytes` with the whole message, key
        material included: neither the package nor the transport can erase
        it, and it stays in memory until it is collected. So does what this
        returns; the package erases only its own copy of it."""
        ...


def reason_of(error: BaseException) -> bytes:
    """The text of an exception as a C string, whatever it holds."""
    try:
        message = str(error) or type(error).__name__
    except BaseException:  # noqa: BLE001 - a __str__ that fails is still a failure
        message = type(error).__name__
    return message.replace("\0", " ").encode("utf-8", "replace")


def fail_reply(reply: int | None, error: BaseException, failed: str) -> None:
    """Says to C, with `kmip_reply_fail` or `kmip_async_reply_fail` (`failed`), why
    there is no answer; its kind too, if it is an error of the library or the
    time-out of the platform (`kmip_reply_fail_with`,
    `kmip_async_reply_fail_with`), and that nothing was sent, if a transport
    says so (`kmip_reply_fail_unsent`, `kmip_async_reply_fail_unsent`)."""
    # By its name too: that of asyncio is another class before Python 3.11.
    if isinstance(error, TimeoutError) or type(error).__name__ == "TimeoutError":
        getattr(_lib(), f"{failed}_with")(reply, Status.TIMEOUT, reason_of(error))
        return
    if not isinstance(error, KmipError):
        getattr(_lib(), failed)(reply, reason_of(error))
        return
    why = error.message.removeprefix(LIBRARY_PREFIX).replace("\0", " ").encode("utf-8", "replace")
    if isinstance(error, ConfigurationError):
        getattr(_lib(), f"{failed}_unsent")(reply, why)
    else:
        getattr(_lib(), f"{failed}_with")(reply, error.kind, why)


def say_carried(c: Any, transport: object) -> None:
    """What a transport says of itself, in its C structure."""
    encoding = getattr(transport, "encoding", Encoding.TTLV)
    if encoding != Encoding.TTLV:
        c.encoding = number(encoding, c_uint32, "encoding")


def say_tls(transport: object, out: int) -> None:
    """Tells C what TLS agreed on, in a function it calls."""
    try:
        details: TlsDetails | None = getattr(transport, "tls_details", None)
        if details is not None:
            _lib().kmip_tls_details_set(
                out,
                c_text(details.version, "TlsDetails.version"),
                None
                if details.cipher_suite is None
                else c_text(details.cipher_suite, "TlsDetails.cipher_suite"),
                None if details.group is None else c_text(details.group, "TlsDetails.group"),
            )
    except BaseException as error:  # noqa: BLE001 - nothing may cross back into C
        _log.error("tls_details of a transport failed", exc_info=error)


def _transport_functions(transport: Transport) -> Any:
    fields: dict[str, Any] = {name: kind for name, kind, *_ in _ffi.kmip_transport._fields_}

    def give(reply: int, message: Callable[[], bytes | None], what: str) -> None:
        # Nothing may cross back into C, and the reply is always answered.
        try:
            try:
                response = message()
                if response is None and what == "receive":
                    return
                array, size = buffer(response, f"what Transport.{what} returns")
            except BaseException as error:  # noqa: BLE001
                fail_reply(reply, error, "kmip_reply_fail")
                return
            try:
                _lib().kmip_reply_set(reply, array, size)
            finally:
                wipe(array)
        except BaseException:  # noqa: BLE001
            _lib().kmip_reply_fail(reply, b"the transport failed")

    def exchange(user: int | None, data: Any, length: int, reply: int) -> None:
        del user
        give(reply, lambda: transport.exchange(string_at(data, length)), "exchange")

    def limit(user: int | None, timeout_ms: int) -> bool:
        del user
        try:
            return bool(limiter(seconds(timeout_ms)))
        except BaseException:  # noqa: BLE001
            return False

    def receive(user: int | None, reply: int) -> None:
        del user
        give(reply, receiver, "receive")

    def respond(user: int | None, data: Any, length: int, failure: int) -> None:
        del user
        try:
            replier(string_at(data, length))
        except BaseException as error:  # noqa: BLE001
            _lib().kmip_reply_fail(failure, reason_of(error))

    def close(user: int | None) -> None:
        del user
        closer = getattr(transport, "close", None)
        if callable(closer):
            closer()

    c = _ffi.kmip_transport()
    c.size = sizeof(_ffi.kmip_transport)
    c.exchange = fields["exchange"](exchange)
    c.close = fields["close"](close)
    say_carried(c, transport)
    c.tls_details = fields["tls_details"](lambda _user, out: say_tls(transport, out))
    limiter: Any = getattr(transport, "limit_exchange", None)
    if callable(limiter):
        c.limit_next_exchange = fields["limit_next_exchange"](limit)
    receiver: Any = getattr(transport, "receive", None)
    replier: Any = getattr(transport, "reply", None)
    if callable(receiver) and callable(replier):
        c.receive = fields["receive"](receive)
        c.reply = fields["reply"](respond)
        for name in ("max_message_size", "max_depth", "max_message_items"):
            set_field(c, name, getattr(transport, name, 0), f"Transport.{name}")
    return c


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


class _Changeable(Uncopied):
    """What can be changed on a `Client` and on an `aio.AsyncPool` once
    connected.

    On a client a change is a call like any other: it waits for the one in
    progress, and holds for those that start after it. On an asynchronous
    pool it never waits, whatever is in flight, and any thread may make it: it
    holds for the requests that take a connection after it, and a request
    already on a connection keeps what it had."""

    _life: Life
    #: The function of the library each method calls.
    _CHANGES: ClassVar[dict[str, str]]

    def _change(self, what: str, *arguments: Any) -> None:
        error = c_void_p()
        with self._life.call() as handle:
            status = getattr(_lib(), self._CHANGES[what])(handle, *arguments, byref(error))
        check(status, error)

    def add_credential(self, credential: Item | Structure) -> None:
        """Adds a credential sent with every request from now on: a
        *Credential* structure. For one the program gets once connected, such
        as the ticket of a *Login*; one it has from the start goes in
        `Options.credentials`."""
        credential = _convert.as_items(credential)
        if not isinstance(credential, Item):
            raise TypeError(f"a credential is an Item, not {type(credential).__name__}")
        # A copy: another thread may be changing it.
        given = credential.clone()
        self._change("add_credential", given._handle)

    def remove_credential(self, credential: Item | Structure) -> bool:
        """Stops sending a credential added with `add_credential` or given
        in the options: every one equal to `credential` is removed. Returns
        whether there was one. For the ticket of a *Login* after *Logout*,
        or a credential that changed."""
        credential = _convert.as_items(credential)
        if not isinstance(credential, Item):
            raise TypeError(f"a credential is an Item, not {type(credential).__name__}")
        removed = c_bool()
        given = credential.clone()
        self._change("remove_credential", given._handle, byref(removed))
        return removed.value

    def add_vendor(self, vendor: Vendor | str) -> None:
        """Tells the library one more product the server is, so that a
        request using something its version does not have fails without
        being sent. From now on every exchange also reads the product's
        names in JSON and XML, and writes them with
        `ExtensionNames.BY_NAME`, as with a vendor of `Options.vendors`
        from the start."""
        keep = _convert.Keep()
        self._change("add_vendor", byref(_vendor(vendor, keep)))

    def set_settings(self, settings: Settings) -> None:
        """Changes the settings from now on: what `settings` says over what
        there was (the `Options`, their profile, and what was told since);
        what `settings` leaves at 0 stays as it was, and a `Call` still
        comes first. They hold for the connections opened later too.

        On a client, if another thread is in a call this waits for it to
        end. On a client lent by a `Pool` they last until it is given back:
        the pool lends it again with its own options, and has no settings to
        change itself: a request that needs others says so with
        `call=Call(...)`. On an `AsyncPool` they change for every thread
        that shares it."""
        self._change("set_settings", byref(_settings_to_c(settings)))

    def settings(self) -> Settings:
        """The settings as they are now: what was told and, where nothing
        was, what the profile says; 0 where neither says anything, which is
        the standard."""
        c = _ffi.kmip_settings()
        c.size = sizeof(_ffi.kmip_settings)
        self._change("settings", byref(c))
        return read_settings(c)


#: The clients that another library of KMIPKit has: what frees each, its handle and
#: what C calls for it.
_relayed: dict[int, tuple[Life, int, object]] = {}
_relayed_numbers = itertools.count(1)


def _relay_closed(number: int | None) -> None:
    """The other library is done with a client."""
    try:
        life, handle, kept = _relayed.pop(number or 0)
        life.free(handle)
        del kept  # until here
    except Exception as error:  # noqa: BLE001 - nothing may be raised into the library
        _log.error("a client of a store could not be closed", exc_info=error)


#: Kept for the life of the program: the library holds its address.
_RELAY_CLOSED = CFUNCTYPE(None, c_void_p)(_relay_closed)


def _asks(
    closing: Callable[[], bool], raised: list[BaseException]
) -> Generator[bool, object, None]:
    """What C asks whether to stop, each time by its `send`. A generator and not a
    function: what the handler of a signal raises comes as Python code begins to
    run again, which in a function is before its `try`, and here is inside."""
    stop = False
    while True:
        try:
            yield stop
            stop = closing()
        except GeneratorExit:
            return
        except BaseException as error:  # noqa: BLE001
            raised.append(error)
            stop = True


def _waited(
    told: tuple[Any, Any, Any, _convert.Keep],
    closing: Callable[[], bool],
    send: Callable[..., int],
) -> PollResponse:
    """Waits with `send`, a function of C, on this thread."""
    data, wait, call, keep = told
    raised: list[BaseException] = []
    asks = _asks(closing, raised)
    next(asks)
    wait.stop = type(wait.stop)(asks.send)
    polled = PollResponse._C()
    polled.size = sizeof(PollResponse._C)  # as its _INIT macro sets it
    error = c_void_p()
    try:
        status = send(data.data, data.len, byref(wait), call, byref(polled), byref(error))
        if raised:
            _lib().kmip_error_free(error)
            value = string_at(data.data, data.len)
            raised[0].add_note(f"the wait was stopped: wait again for the value {value!r}")
            raise raised[0]
        check(status, error)
        response: PollResponse = _convert.payload_from_c(PollResponse, polled)
        return response
    finally:
        keep.wipe()
        _lib().kmip_response_free(byref(polled))


class Client(_Changeable, Operations, InParts):
    """A connection to a KMIP server.

    Made from `Options` (`Client(options)`), lent by a `Pool`
    (`pool.acquire()`), or over a transport of the caller's
    (`Client.over(transport)`). Closed with `close()` or at the end of a
    `with` block; one that is forgotten is closed when it is collected.

    Every operation is a method that takes the fields of its request
    (`client.get(unique_identifier=id)`), the arguments of the Rust
    client's call first for those it has a shortcut for (`client.get(id)`,
    `client.create_aes_key(256, KeyPurpose.ENCRYPT)`), and `send` sends any request object.
    Each returns the response, or raises a `KmipError`.

    Several threads may use it, one call at a time: the others wait. A
    function it calls during a call (the trace, a transport, a handler)
    cannot use it or close it: that raises `RuntimeError`.
    """

    _CHANGES: ClassVar[dict[str, str]] = {
        "add_credential": "kmip_client_add_credential",
        "remove_credential": "kmip_client_remove_credential",
        "add_vendor": "kmip_client_add_vendor",
        "set_settings": "kmip_client_set_settings",
        "settings": "kmip_client_settings",
    }

    def __init__(self, options: Options) -> None:
        keep = _convert.Keep()
        error = c_void_p()
        with received(_lib().kmip_client_free) as handle:
            try:
                c, (trace, hook) = options_to_c(options, keep)
                status = _lib().kmip_connect(byref(c), byref(handle), byref(error))
            finally:
                keep.wipe()
            check(status, error)
            self._setup(taken(handle), _lib().kmip_client_free, [], trace, hook)

    def _setup(
        self,
        handle: int,
        free: Callable[[int], None],
        keep_alive: list[object],
        trace: object = None,
        hook: object = None,
    ) -> None:
        self._life = Life(handle, free, "client", one_at_a_time=True)
        self._version = Version(_lib().kmip_client_version(handle))
        # What C calls (transport, trace, hook) lives until the handle is
        # freed. It is held here, not by the finalizer: a trace that refers to
        # its client does not keep it for ever.
        self._keep_alive = keep_alive
        # The last is the one in use; before it, one C may still have because
        # an exception came while it was replaced.
        self._traces = [trace]
        self._hooks = [hook]
        self._finalizer = weakref.finalize(self, self._life.finalize)

    @classmethod
    def _lent(cls, handle: int, give_back: Callable[[int], None], pool: Pool) -> Client:
        client = cls.__new__(cls)
        client._setup(handle, give_back, [pool])
        return client

    @classmethod
    def over(cls, transport: Transport, version: int | None = None) -> Client:
        """A client that carries its messages through `transport` instead of
        TLS. `version` is the KMIP version to speak (`Version`), or None to
        ask the server which.

        The client cannot open the transport again and sends nothing twice:
        once an exchange has failed, the transport is closed (its `close`,
        if it has one) and every later call raises `ConnectionFailure`
        without sending anything. Make a new client over a new transport
        then."""
        c = _transport_functions(transport)
        error = c_void_p()
        spoken_version = spoken(version, "version")
        with received(_lib().kmip_client_free) as handle:
            status = _lib().kmip_client_over(byref(c), spoken_version, byref(handle), byref(error))
            check(status, error)
            client = cls.__new__(cls)
            client._setup(taken(handle), _lib().kmip_client_free, [c, transport])
        return client

    # ---- Life ------------------------------------------------------------

    def close(self) -> None:
        """Closes the connection, or gives it back to its pool, after the call
        in progress. Closing again does nothing."""
        self._life.close()
        if self._life.freed:
            self._finalizer.detach()
            # C calls them no more, and a closed client keeps nothing.
            for held in (self._keep_alive, self._traces, self._hooks):
                held.clear()

    def _relay(self, take: Callable[[Any], None]) -> None:
        """Gives this client to another library of KMIPKit: `take` is given the
        `kmip_relay` of it, and whoever has it closes it. To the program it is
        closed from here on."""
        self._life.refuse_inside()
        self._life.stop()
        handle = self._life.take()
        if handle is None:
            raise ClosedError("the client is closed, or in use: a store takes one that is free")
        self._finalizer.detach()
        number = next(_relayed_numbers)
        relay, error = _ffi.kmip_relay(size=sizeof(_ffi.kmip_relay)), c_void_p()
        try:
            check(_lib().kmip_client_relay(handle, byref(relay), byref(error)), error)
        except BaseException:
            self._life.free(handle)
            raise
        # What C calls lives until the client is freed, whatever the program does
        # with this object.
        kept = (self._keep_alive, self._traces, self._hooks)
        self._keep_alive, self._traces, self._hooks = [], [], []
        _relayed[number] = (self._life, handle, kept)
        relay.close, relay.close_user = _RELAY_CLOSED, number
        take(byref(relay))

    @property
    def closed(self) -> bool:
        """Whether `close` was called."""
        return self._life.closed

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *exception: object) -> None:
        self.close()

    @property
    def version(self) -> Version:
        """The KMIP version the client speaks: `str()` writes it as people do
        (`"2.1"`), and it is the number `Version.V2_1` too. Also after the
        client is closed."""
        return self._version

    @property
    def tls_details(self) -> TlsDetails | None:
        """What TLS agreed on for the connection this client has open: the
        version, the cipher suite and the key exchange group. Over HTTPS,
        those of the last connection opened; with a connection for each
        request, those of the last one closed after its request. None when
        no connection is open
        (after a failure, until the next request opens another)."""
        with self._life.call() as handle:
            return _agreed(_library.lib().kmip_client_copy_tls_details, handle)

    # ---- Sending ---------------------------------------------------------

    def send(self, request: Request[_R], call: Call | None = None) -> _R:
        """Sends a request and waits for the answer: its response, or a
        `KmipError`. `call` says what it is sent with besides its fields."""
        _convert.check_request(request)
        keep = _convert.Keep()
        response_class = request._RESPONSE
        c_response = response_class._C()
        c_response.size = sizeof(response_class._C)  # as its _INIT macro sets it
        error = c_void_p()
        try:
            c_request = _convert.request_to_c(request, keep)
            c_call = _convert.call_to_c(call, keep)
            with self._life.call() as handle:
                status = _lib().kmip_send_with(
                    handle,
                    request.OPERATION,
                    byref(c_request),
                    c_call,
                    byref(c_response),
                    byref(error),
                )
            check(status, error)
            response: _R = _convert.payload_from_c(response_class, c_response)
        finally:
            keep.wipe()
            # One that was never filled is accepted.
            _lib().kmip_response_free(byref(c_response))
        return response

    def send_raw(self, request: Request[Any], call: Call | None = None) -> Item:
        """Sends a request and gives the payload of the response as the server
        wrote it, as an item, without reading it: to see what a server that
        does not follow KMIP answered.

        Nothing is taken out of the payload or rewritten:
        `UnreadableAttributes.KEEP` does not set attributes apart here,
        whether the call, the connection or its profile says it; the settings
        of JSON and XML still say how the message is written and read. An
        answer that is not a message it can read is an `InvalidResponse`, as
        for `send`, which keeps its start in `KmipError.unread_answer` if
        `keep_unread_answer` says so."""
        _convert.check_request(request)
        keep = _convert.Keep()
        error = c_void_p()
        with received(_lib().kmip_item_free) as payload:
            try:
                c_request = _convert.request_to_c(request, keep)
                c_call = _convert.call_to_c(call, keep)
                with self._life.call() as handle:
                    status = _lib().kmip_send_raw(
                        handle,
                        request.OPERATION,
                        byref(c_request),
                        c_call,
                        byref(payload),
                        byref(error),
                    )
            finally:
                keep.wipe()
            check(status, error)
            return Item._own(taken(payload))

    def send_operation(
        self, operation: int, payload: Sequence[Item] = (), call: Call | None = None
    ) -> Item:
        """Asks for an operation by its number, with a payload the program
        writes itself: `operation` is one of a vendor, 0x80000000 to
        0x8FFFFFFF, which KMIP does not define, or, from 1.5.0 on, one of KMIP
        (`Operation.GET`), for a field that its own method does not have;
        `payload` has the fields of its *Request Payload*, in order. Returns
        the payload of the response as the server wrote it, a *Response
        Payload* item.

        It is a call as any other: the version, the credentials and the
        header of the connection, with what `call` says, its errors, its
        trace. The fields are sent as given: the library checks none of them.
        An operation of KMIP is sent again (`Options.retry`), and its answer
        compared with the object it named (`IdentifierCheck`), as its own
        method does. The library cannot know what one of a vendor does, so
        that is only sent again if nothing of it had been sent. A number of
        neither, or an operation the version of the connection does not have,
        is an `InvalidRequest`, and nothing is sent. From 1.4.0 on."""
        given = _convert.vendor_payload(payload)
        library = _library.lib()
        code = number(operation, c_uint32, "operation")
        keep = _convert.Keep()
        error = c_void_p()
        with received(_lib().kmip_item_free) as answer:
            try:
                c_payload = _convert.vendor_payload_to_c(given, keep)
                c_call = _convert.call_to_c(call, keep)
                with self._life.call() as handle:
                    status = library.kmip_send_operation(
                        handle, code, c_payload, c_call, byref(answer), byref(error)
                    )
            finally:
                keep.wipe()
            check(status, error)
            return Item._own(taken(answer))

    def exchange(self, message: bytes | bytearray | memoryview, call: Call | None = None) -> bytes:
        """Sends a whole request message that the program encoded itself, in
        TTLV, through the connection of the client, and gives the answer in
        TTLV, whatever it says: to send again a message that was kept, or to
        see what a server does with one that is not valid.

        **The credentials of the client are not added**, nor anything of its
        header: the message is sent as it is, and the library does not check
        it. A refusal of the server is an answer as any other. A connection in
        JSON or XML translates both. The limits of time and size of the
        connection hold, a lost one is opened again, and the trace is told.
        The message is never sent again once it may have reached the server.
        The request hook is shown it, and lets it go or refuses it: with one
        that would add fields it is not sent (`Refused`). Of `call`, only the
        time limit and the settings of JSON and XML are for it: anything else
        is an `InvalidRequest`, and nothing is sent. From 1.5.0 on."""
        library = _library.lib()
        data, length = buffer(message, "message")
        keep = _convert.Keep()
        answer = _ffi.kmip_buffer()
        answer.size = sizeof(_ffi.kmip_buffer)
        error = c_void_p()
        try:
            c_call = _convert.call_to_c(call, keep)
            with self._life.call() as handle:
                status = library.kmip_client_exchange(
                    handle, data, length, c_call, byref(answer), byref(error)
                )
            check(status, error)
            return string_at(answer.data, answer.len)
        finally:
            wipe(data)
            keep.wipe()
            library.kmip_buffer_free(byref(answer))

    def validate_request(self, request: Request[Any], call: Call | None = None) -> None:
        """Checks, without sending anything, everything about a request that
        needs no server: the same checks `send` makes first. Raises the
        `KmipError` sending would."""
        _convert.check_request(request)
        keep = _convert.Keep()
        error = c_void_p()
        try:
            c_request = _convert.request_to_c(request, keep)
            c_call = _convert.call_to_c(call, keep)
            with self._life.call() as handle:
                status = _lib().kmip_request_validate(
                    handle, request.OPERATION, byref(c_request), c_call, byref(error)
                )
        finally:
            keep.wipe()
        check(status, error)

    def preview_request(self, request: Request[Any], call: Call | None = None) -> str:
        """The whole message `send` would send, as text without the values
        that may be secret. Nothing is sent."""
        _convert.check_request(request)
        keep = _convert.Keep()
        text = c_void_p()
        error = c_void_p()
        try:
            c_request = _convert.request_to_c(request, keep)
            c_call = _convert.call_to_c(call, keep)
            with self._life.call() as handle:
                status = _lib().kmip_request_preview(
                    handle,
                    request.OPERATION,
                    byref(c_request),
                    c_call,
                    byref(text),
                    byref(error),
                )
        finally:
            keep.wipe()
        check(status, error)
        return _take_string(text.value) or ""

    def batch(self) -> Batch:
        """An empty batch, to send with its `send`: several requests in one
        message. `Batch(client, ...)` makes one with its options."""
        from .batch import Batch

        return Batch(self)

    def _new_batch(self) -> int:
        with self._life.call() as handle:
            batch: int = _lib().kmip_batch_new(handle)
            return batch

    # ---- What programs use most -------------------------------------------

    def encrypt_aes_gcm(
        self,
        key: str | Id,
        data: Bytes,
        *,
        additional_data: Bytes | None = None,
        call: Call | None = None,
    ) -> EncryptedData:
        """Encrypts `data` with an AES key of the server, with AES-GCM. The server makes
        the nonce, and the answer has all that `decrypt_aes_gcm` needs. `additional_data`
        goes with it without being encrypted, such as the number of the customer it is
        of: it is not kept in the answer, and is given again to decrypt.

        The data goes to the server, so it is of what fits in a message; and a key is
        for less than 2^32 of them (NIST SP 800-38D). For more, for files and for what
        another program opens, use `Envelope`. An answer without the nonce or the tag
        is an `InvalidResponse`: the data could not be decrypted.

        Rust: `client.encrypt_aes_gcm(key, data)`. From 2.0.0 on."""
        request = daily._encrypt(daily._AES_GCM, key, data, additional_data)
        return daily._encrypted(key, data, self.send(request, call))

    def decrypt_aes_gcm(
        self,
        encrypted: EncryptedData,
        *,
        additional_data: Bytes | None = None,
        call: Call | None = None,
    ) -> bytes:
        """Decrypts what `encrypt_aes_gcm` gave. If the key, the data, its nonce, its
        tag or the additional data are not the same, the server refuses, and nothing is
        given. A nonce that is not of 12 bytes, or a tag that is not of 16, is an
        `InvalidRequest`, and nothing is sent.

        Rust: `client.decrypt_aes_gcm(&encrypted)`. From 2.0.0 on."""
        request = daily._decrypt(daily._AES_GCM, encrypted, additional_data)
        return daily._decrypted(encrypted, self.send(request, call))

    def encrypt_chacha20_poly1305(
        self,
        key: str | Id,
        data: Bytes,
        *,
        additional_data: Bytes | None = None,
        call: Call | None = None,
    ) -> EncryptedData:
        """`encrypt_aes_gcm` with a ChaCha20-Poly1305 key (RFC 8439), for less than 2^32
        messages too.

        Rust: `client.encrypt_chacha20_poly1305(key, data)`. From 2.0.0 on."""
        request = daily._encrypt(daily._CHACHA20_POLY1305, key, data, additional_data)
        return daily._encrypted(key, data, self.send(request, call))

    def decrypt_chacha20_poly1305(
        self,
        encrypted: EncryptedData,
        *,
        additional_data: Bytes | None = None,
        call: Call | None = None,
    ) -> bytes:
        """Decrypts what `encrypt_chacha20_poly1305` gave, as `decrypt_aes_gcm` does.

        Rust: `client.decrypt_chacha20_poly1305(&encrypted)`. From 2.0.0 on."""
        request = daily._decrypt(daily._CHACHA20_POLY1305, encrypted, additional_data)
        return daily._decrypted(encrypted, self.send(request, call))

    def find_by_name(self, name: str, *, call: Call | None = None) -> Found:
        """Finds the object with a name: none, one or several, told apart. It looks at
        every type of object, on-line and archived: a certificate or a key of a pair may
        have the same name as a key.

        Rust: `client.find_by_name(name)`. From 2.0.0 on."""
        return daily._found(self.send(daily._by_name(name), call))

    def get_wrapped_key(
        self,
        key: str | Id,
        wrapping_key: str | Id,
        *,
        how: int | None = None,
        call: Call | None = None,
    ) -> bytes:
        """Reads a key wrapped with another of the server, `wrapping_key`: its bytes,
        wrapped alone. If the server gives the key in clear, or wrapped with another, it
        is an `InvalidResponse`, and the key is not given.

        `how` is a `WrapMode`, or None for `WrapMode.PADDED`, which is what a key made with
        `create_aes_key(256, KeyPurpose.WRAP)` has. A server refuses a way that the
        wrapping key does not say in its *Cryptographic Parameters*. If it says that it
        wrapped the key another way, that is an `InvalidResponse` too.

        Rust: `client.get_wrapped_key(key, wrapping_key, how)`. From 2.0.0 on."""
        request = daily._wrapped(key, wrapping_key, how)
        return daily._wrapped_key(wrapping_key, how, self.send(request, call))

    def get_private_key_seed(self, key: str | Id, *, call: Call | None = None) -> bytes | None:
        """Takes the seed of a private key of ML-DSA or ML-KEM out of the server. None is
        that the server gave the key without it. KMIP 3.0.

        WARNING: the seed is the private key: once it is out, the server protects it no
        more.

        Rust: `client.get_private_key_seed(key)`. From 2.0.0 on."""
        return daily._seed(self.send(daily._seed_of(key), call))

    def get_protection(
        self, unique_identifier: str | Id, *, call: Call | None = None
    ) -> Protection:
        """What the server keeps of `Attributes.add_protection`, which may be nothing: a
        server may make the key and drop what it was told.

        Rust: `client.get_protection(id)`. From 2.0.0 on."""
        return daily._protection(
            self.send(daily._protection_of(unique_identifier), daily._keeping(call))
        )

    def post_quantum_readiness(self) -> PostQuantumReadiness:
        """Whether the server is ready for post-quantum cryptography: what it says in
        *Query*, and what TLS agreed on for this connection. What the server does not say
        is not known, and the answer says so. A refusal of *Query* is an error.

        Rust: `client.post_quantum_readiness()`. From 2.0.0 on."""
        readiness, error = c_void_p(), c_void_p()
        with self._life.call() as handle:
            status = _lib().kmip_post_quantum_readiness(handle, byref(readiness), byref(error))
        check(status, error)
        assert readiness.value is not None
        try:
            return daily._read_readiness(readiness.value)
        finally:
            _lib().kmip_readiness_free(readiness.value)

    # ---- Retiring an object ---------------------------------------------

    def retire(
        self, unique_identifier: str | Id, reason: Item | Structure, state: int | None = None
    ) -> DestroyResponse:
        """Revokes the object if it is Active, then destroys it: what a
        program does to take an object out of use whatever state it is in.
        A convenience of this library over standard operations, not an
        operation of KMIP (Rust: `client.retire(id, reason)`).

        KMIP destroys an object only in the Pre-Active or Deactivated state
        (KMIP 2.1 §6.1.15), and a Compromised one becomes Destroyed
        Compromised (the state model, §4.57), so an Active object must be
        revoked first; and a server may refuse to revoke an object that is
        not Active (Cosmian KMS 5.30.0 refuses it for a Pre-Active one,
        unless the reason is a compromise). So it sends, in this order, each
        in a message of its own:

        1. *Get Attributes* of the object's *State*, unless `state` gives it
           (`State.ACTIVE`...; None: read it). Only the state is read: an
           attribute of the answer that cannot be read is set aside
           (`UnreadableAttributes.KEEP`) whatever the options say;
        2. only if the state is *Active*, *Revoke* with `reason`
           (`RevocationReason(code)`); in KMIP 3.0, where *Revoke*
           always makes the object Compromised (§6.1.51), *Deactivate*
           unless `reason` is a compromise, with the message of `reason` or
           the name of its code;
        3. *Destroy*, whose response it returns.

        The object is any `str` or, in KMIP 3.0, an `Id` that is a *Reference*
        or a *Name*. A place in a batch (`Id.placeholder()`, `Id.index(n)`)
        names nothing here, and raises `InvalidRequest`.

        An object whose state the server does not give is destroyed without
        revoking it. The first request that fails raises its `KmipError`,
        and what was done stays done: an object revoked and not destroyed
        is Deactivated (or Compromised, as `reason` says).
        """
        why, known = _retire_arguments(reason, state)
        keep = _convert.Keep()
        c_response = DestroyResponse._C()
        c_response.size = sizeof(DestroyResponse._C)  # as its _INIT macro sets it
        error = c_void_p()
        try:
            identifier = _convert.id_pointer(unique_identifier, "unique_identifier")
            given = keep.item(why)
            with self._life.call() as handle:
                status = _lib().kmip_retire(
                    handle, identifier, given, known, byref(c_response), byref(error)
                )
            check(status, error)
            response: DestroyResponse = _convert.payload_from_c(DestroyResponse, c_response)
        finally:
            keep.wipe()
            _lib().kmip_response_free(byref(c_response))
        return response

    def plan_purge(
        self,
        unique_identifier: str | Id,
        reason: Item | Structure | None = None,
        *,
        call: Call | None = None,
    ) -> PurgePlan:
        """Says what `purge` would do to the object, and changes nothing: it
        reads who the server is, what it does and what the object is (Rust:
        `client.plan_purge(id, reason)`).

            plan = client.plan_purge(key)
            print(plan)
            if input("Its identifier, to destroy it: ") == str(plan.unique_identifier):
                purged = client.purge(plan)

        The steps depend on the *State*: *Deactivate* if it is *Active*, or
        *Revoke* if `reason` (`RevocationReason(code)`) is a compromise;
        *Destroy*, unless it is destroyed already; and *Obliterate*. The reason
        is sent only with the first.

        KMIP 3.0 only: before it there is no *Obliterate*, and it raises
        `InvalidRequest` with nothing sent; so does a server that does not list
        one of the steps in its *Query*. A type, a state, a date or a name that
        the server does not say, or that cannot be read, raises
        `InvalidResponse`. From 2.0.0 on.

        Args:
            unique_identifier: The object.
            reason: Why, if it is to be said.
            call: What each request is sent with: settings, a time limit and
                fields of the header.
        """
        keep = _convert.Keep()
        try:
            identifier, why, sent = _asked(unique_identifier, reason, call, keep)
            return self._filled(
                PurgePlan,
                lambda c, plan, error: _lib().kmip_plan_purge(
                    c, identifier, why, sent, plan, error
                ),
            )
        finally:
            keep.wipe()

    def purge(self, plan: PurgePlan, *, call: Call | None = None) -> Purged:
        """Destroys the object of `plan` and has the server erase all trace of
        it, **for ever**: the steps of the plan, all of them and no other (Rust:
        `client.purge(&plan)`).

        Before the first it reads again who the server is and what the object
        is. If anything is not as in the plan (another server or version,
        another state, a name that it did not have, no such object), it raises
        `PlanChanged`, and nothing was touched. Every step is sent once. If one
        is refused or has no answer no other is sent, and the error has
        `values.interrupted`, with what was done and whether it is sure in
        `values.done`. After either, make another plan.

        **KMIP has no request that compares and destroys.** Between the last
        reading and *Destroy* there is a moment in which another program can
        begin to use the object, or give it a name, and it is destroyed all the
        same; or put another in its place with the same identifier, and then
        that one is. While a purge runs, nobody else should change the object.

        **What only the object opens is lost**: data, and every key that was
        wrapped with it, which KMIP does not list. The audit log and the
        backups of the server stay, and so do the links
        of other objects to it, the keys derived from it and the copies given
        out or wrapped. From 2.0.0 on.
        """
        keep = _convert.Keep()
        try:
            told, sent = _planned(plan, call, keep)
            return self._filled(
                Purged,
                lambda c, purged, error: _lib().kmip_purge(c, byref(told), sent, purged, error),
            )
        finally:
            keep.wipe()

    def rotate_key(self, key: str | Id, *, call: Call | None = None) -> RotatedKey:
        """Replaces a key with a new one of the same kind, which takes its name: a
        symmetric key with *Re-key*, and a pair, by its private key, with *Re-key
        Key Pair* (Rust: `client.rotate_key(key)`).

            rotated = client.rotate_key(Id.name("payments"))
            for problem in rotated.problems:
                print(problem)

        `key` is an identifier, or an `Id.name`: then the library looks for the
        one *Active* key with that name, in every version of KMIP, and it is an
        error if there is none or more than one. `call` says what each request is
        sent with: settings, a time limit and fields of the header.

        Before anything changes it reads the key. It raises `Refused`, and nothing
        was done, if it is not *Active*; if it was replaced already, and then the
        error says by which key; if it is neither a symmetric key nor the private
        key of a pair; or if the new key could not protect data, since *Re-key*
        gives it the *Protect Stop Date* and the *Deactivation Date* of the old
        one. What the server does not say and has to be known is an
        `InvalidResponse`.

        **Once the new key is made it does not raise**: what goes wrong then is in
        `RotatedKey.problems`. Look at them: with `KeyProblemKind.NAME_NOT_MOVED`,
        say, the new key is not the one that the name leads to. The new key is
        activated if the server did not, but not if its algorithm, its length or
        its usage are others.

        **The old key stays** as the server leaves it, neither revoked nor
        destroyed: what was encrypted with it needs it. Keep with the data the
        identifier of the key that encrypted it, which *Encrypt* answers with: the
        name leads to another key now.

        The *Re-key* is sent once, on the connection on which the key was read. If
        it has no clear answer, the error has `values.interrupted`, and its text
        says how to know whether there is a new key. Rotate a key from one place:
        two programs that do it at once may replace it twice. This looks at no
        policy. From 2.0.0 on.
        """
        keep = _convert.Keep()
        try:
            old, sent = _convert.id_pointer(key, "key"), _convert.call_to_c(call, keep)
            return self._filled(
                RotatedKey,
                lambda c, rotated, error: _lib().kmip_rotate_key(c, old, sent, rotated, error),
            )
        finally:
            keep.wipe()

    def _filled(self, kind: type[_P], give: Callable[[int, Any, Any], int]) -> _P:
        """What `give(client, answer, error)` fills, a structure of `kind`."""
        answer = kind._C()
        answer.size = sizeof(kind._C)
        error = c_void_p()
        try:
            with self._life.call() as handle:
                status = give(handle, byref(answer), byref(error))
            check(status, error)
            return kind._read(answer)
        finally:
            _lib().kmip_response_free(byref(answer))

    def encapsulate_aes_key(
        self,
        public_key: str | Id,
        bits: int,
        information: Bytes,
        *,
        usage: int | None = None,
        call: Call | None = None,
    ) -> SharedKey:
        """Makes a secret for the holder of the private key of `public_key`, an
        ML-KEM key of the server, and derives from it an AES key of `bits` (128,
        192 or 256) that stays in the server. The other side makes the same key
        from `encapsulated` with `decapsulate_aes_key` and the same `information`:
        bytes that say what the key is for, not empty, and no secret. KMIP 3.0. A
        convenience of this library over *Encapsulate* and *Derive Key* with HKDF,
        not an operation of KMIP.

        **Nothing says who the other side is.** Anyone with the public key can do
        this, and bytes that were changed on the way give another key and no error
        (FIPS 203): it is seen when the first message does not open. The pair needs
        the usage *Key Agreement*. **It was only tried on test servers.**

            sent = client.encapsulate_aes_key(their_public_key, 256, b"orders, 2027")
            # Send them sent.encapsulated, and what sent.key encrypts.

        `usage` is what the key may be used for (`CryptographicUsageMask`), if not
        *Encrypt* and *Decrypt*. `call` says what each request is sent with; what is
        of one request alone is refused.

        The secret and the key are made *Sensitive* and not *Extractable*, and if the
        server does not say so of either it is an error, and both are destroyed. The
        secret is destroyed at the end. A failure after the first request has
        `values.interrupted`, and in `values.left` what could not be destroyed. If
        the key is good and the secret could not be destroyed, it is no error: it is
        in `SharedKey.left`. From 2.0.0 on.

        Rust: `client.encapsulate_aes_key(id, bits, information)`."""
        given, keep = _kem._to_c(public_key, "public_key", None, (bits, information, usage, call))
        return self._shared(_lib().kmip_encapsulate_aes_key, given, keep)

    def decapsulate_aes_key(
        self,
        private_key: str | Id,
        encapsulated: Bytes,
        bits: int,
        information: Bytes,
        *,
        usage: int | None = None,
        call: Call | None = None,
    ) -> SharedKey:
        """Makes, with an ML-KEM private key of the server, the AES key of who sent
        `encapsulated`: `encapsulate_aes_key` says how, with *Decapsulate*. `bits` and
        `information` have to be the same. KMIP 3.0. From 2.0.0 on.

        Rust: `client.decapsulate_aes_key(id, encapsulated, bits, information)`."""
        if encapsulated is None:
            raise TypeError("encapsulated is bytes, not None")
        given, keep = _kem._to_c(
            private_key, "private_key", encapsulated, (bits, information, usage, call)
        )
        return self._shared(_lib().kmip_decapsulate_aes_key, given, keep)

    def _shared(self, function: Any, given: tuple[Any, ...], keep: _convert.Keep) -> SharedKey:
        try:
            return self._filled(
                SharedKey, lambda c, shared, error: function(c, *given, shared, error)
            )
        finally:
            keep.wipe()

    def wait_for(
        self,
        value: bytes,
        *,
        seconds: Time | None,
        every: Time | None = None,
        silence: Time | None = 60,
        call: Call | None = None,
    ) -> PollResponse:
        """Waits for the answer of a request that the server performs
        asynchronously, and returns it as *Poll* does: `value` is the
        `correlation_value` of the `Pending` that request raised. It sends
        *Poll* until the server has the answer: a convenience of this library,
        not an operation of KMIP (Rust:
        `client.wait_for(value, up_to)`).

            try:
                created = client.create_aes_key(256, KeyPurpose.ENCRYPT, call=optional)
            except Pending as pending:
                polled = client.wait_for(pending.correlation_value, seconds=60)
                created = CreateResponse.from_poll(polled, client.version)

        Every error has the value, to wait again with. `Pending`: the time
        ended, and the server had not done it. Any other has
        `values.interrupted`: if `values.done` has a *Poll*, the answer may
        have been lost with it. A *Poll* is never sent again by `Retry`.

        What the handler of a signal raises (Ctrl+C) stops the wait, a *Poll*
        under way once it ends, and is raised with the value in its notes.
        From 2.0.0 on.

        Args:
            value: The *Asynchronous Correlation Value*.
            seconds: How long all of it may take: opening a connection, each
                *Poll* and the pauses. 0 is one *Poll*; None, no limit. A
                negative is a time that has ended: `Pending`, and nothing is
                sent.
            every: The pause between two, in seconds; None: 0.2, doubling up
                to 5.
            silence: How long without any answer of the server before it gives
                up, in seconds; None, never.
            call: What each *Poll* is sent with: settings, a time limit and
                fields of the header.
        """
        told = _convert.wait_to_c(value, seconds, every, silence, call)
        with self._life.call() as handle:
            return _waited(told, lambda: False, lambda *given: _lib().kmip_wait_for(handle, *given))

    def detect_profile(self) -> DetectedProfile:
        """Asks the server what it is (*Query* with *Query Server
        Information*) and which profile there is for it, built in or loaded
        (`Profile.identify` of the answer). Only a suggestion: the
        connection goes on exactly as it was, and the program decides
        whether to make another with the profile (`Options.profile`). A
        refusal of *Query*, or an answer that cannot be read, is the error
        of that call."""
        detected = c_void_p()
        error = c_void_p()
        with self._life.call() as handle:
            status = _lib().kmip_profile_detect(handle, byref(detected), byref(error))
        check(status, error)
        return _take_detected(detected)

    def set_trace(self, trace: Trace | None) -> None:
        """Sets the function told what the client does from now on (None:
        none). A client lent by a pool gets the pool's back when it is given
        back."""
        function = _trace_function(trace)
        error = c_void_p()
        with self._life.call() as handle:
            # Before C has it: an exception on the way back loses neither.
            self._traces.append(function)
            status = _lib().kmip_client_set_trace(handle, function, None, byref(error))
            check(status, error)
            # Those before may go: the client is used one call at a time, so
            # the library is not in them, and no longer has them.
            del self._traces[:-1]

    def set_request_hook(self, hook: RequestHook | None) -> None:
        """Sets the function asked about every request message from now on
        (`Options.request_hook`); None stops asking, and every request is
        sent as the program wrote it. A client lent by a pool gets the
        pool's back when it is given back."""
        function = _request_hook_function(hook)
        error = c_void_p()
        with self._life.call() as handle:
            # As in `set_trace`.
            self._hooks.append(function)
            status = _lib().kmip_client_set_request_hook(
                handle, *_that_answers(function), byref(error)
            )
            check(status, error)
            del self._hooks[:-1]

    # ---- Serving ---------------------------------------------------------

    def serve(self, handler: Handler) -> ServeEnd:
        """Exchanges roles with the server (*Set Endpoint Role*) and answers
        what it sends with `handler`, over this same connection, until it
        closes it or gives the roles back: which, is returned."""
        from .serve import _serve_with

        with self._life.call() as handle:
            return _serve_with(
                handler, lambda c, how, err: _lib().kmip_client_serve(handle, c, how, err)
            )


def _expect_client(client: object) -> None:
    """Refuses what is not a `Client`: C would read its handle as that of one."""
    if not isinstance(client, Client):
        raise TypeError(f"expected a Client, not {type(client).__name__}")


def _retire_arguments(reason: object, state: int | None) -> tuple[Item, int]:
    """Checks the arguments of `retire` (`Client.retire`, `AsyncPool.retire`)
    and gives the item of the reason, and the state as C takes it: 0 to read it
    from the server."""
    reason = _convert.as_items(reason)
    if not isinstance(reason, Item):
        raise TypeError(f"reason is an Item (a Revocation Reason), not {type(reason).__name__}")
    known = 0 if state is None else number(state, c_uint32, "state")
    if state is not None and known == 0:
        raise ValueError("state is a State, not 0: None reads it from the server")
    return reason, known


# ---------------------------------------------------------------------------
# Pool
# ---------------------------------------------------------------------------


class Pool(Uncopied):
    """Connections to one server shared by several threads: at most `size`,
    opened as they are needed.

        with Pool(options, 4) as pool:
            with pool.acquire() as client:   # in each thread
                client.get(id)
    """

    def __init__(self, options: Options, size: int) -> None:
        keep = _convert.Keep()
        error = c_void_p()
        with received(_lib().kmip_pool_free) as handle:
            try:
                c, functions = options_to_c(options, keep)
                count = number(size, c_size_t, "size")
                status = _lib().kmip_pool_new(byref(c), count, byref(handle), byref(error))
            finally:
                keep.wipe()
            check(status, error)
            self._size: int = _lib().kmip_pool_size(handle)
            self._life = Life(taken(handle), _lib().kmip_pool_free, "pool")
        # The trace and the hook live until the handle is freed (not in the
        # finalizer: a trace that refers to its pool would keep it for ever).
        self._functions: object = functions
        self._lent: weakref.WeakSet[Client] = weakref.WeakSet()
        self._lent_lock = threading.Lock()
        self._finalizer = weakref.finalize(self, self._life.finalize)

    def _lend(self, handle: int) -> Client:
        """A client of a connection the pool lent; inside the call that got it."""
        life = self._life
        life.hold()

        def give_back(handle: int) -> None:
            # The library gives the connection the pool's own trace and
            # settings back: the client's functions are no longer called.
            try:
                _lib().kmip_client_free(handle)
            finally:
                life.release()

        client = Client._lent(handle, give_back, self)
        with self._lent_lock:
            self._lent.add(client)
            closed = life.closed
        if closed:
            # Closed while this call waited. Looked at once `close` can see the
            # client: it would wait for ever for one it did not.
            client.close()
            raise ClosedError("the pool was closed")
        return client

    def acquire(self) -> Client:
        """A connection of the pool, waiting for one if all are in use (as
        long as `Options.pool_wait` says). Closing it gives it back. Not
        from a function that one of its clients calls: `RuntimeError`, since it
        could wait for the connection of that call."""
        self._not_in_a_call("take another connection of the pool and wait for it")
        error = c_void_p()
        with self._life.call() as pool, received(_lib().kmip_client_free) as handle:
            status = _lib().kmip_pool_acquire(pool, byref(handle), byref(error))
            check(status, error)
            return self._lend(taken(handle))

    def wait_for(
        self,
        value: bytes,
        *,
        seconds: Time | None,
        every: Time | None = None,
        silence: Time | None = 60,
        call: Call | None = None,
    ) -> PollResponse:
        """`Client.wait_for` with the connections of the pool: each *Poll*
        takes one, and gives it back before the pause. To close the pool stops
        it. From 2.0.0 on."""
        self._not_in_a_call("wait for an answer")
        told = _convert.wait_to_c(value, seconds, every, silence, call)
        with self._life.call() as pool:
            return _waited(
                told,
                lambda: self._life.closed,
                lambda *given: _lib().kmip_pool_wait_for(pool, *given),
            )

    def try_acquire(self) -> Client | None:
        """The same without waiting: None if every connection is in use."""
        error = c_void_p()
        with self._life.call() as pool, received(_lib().kmip_client_free) as handle:
            status = _lib().kmip_pool_try_acquire(pool, byref(handle), byref(error))
            check(status, error)
            if not handle.value:
                return None
            return self._lend(taken(handle))

    @property
    def size(self) -> int:
        """How many connections the pool may have, also once it is closed."""
        return self._size

    @property
    def idle(self) -> int:
        """How many connections nobody is using.

        One that was closed, after a failure, a cancelled request or each
        request, counts too: its next request opens it again. 0 once it is closed.
        """
        return self._life.count(_lib().kmip_pool_idle)

    @property
    def in_use(self) -> int:
        """How many connections the pool has lent and not had back: 0 once it is
        closed. From 1.2.0 on."""
        return self._life.count(_library.lib().kmip_pool_in_use)

    def send(self, request: Request[_R], call: Call | None = None) -> _R:
        """Sends a request through a client of the pool, taken for it with
        `acquire` and given back at the end: `Client.send`. For several requests
        one after another take a client. From 1.5.0 on."""
        _convert.check_request(request)
        with self.acquire() as client:
            return client.send(request, call)

    def validate_request(self, request: Request[Any], call: Call | None = None) -> None:
        """`Client.validate_request` for a request that would go through a
        client of the pool. It needs no connection: it neither opens one nor
        waits for one, and sends nothing. The request is checked for the
        version of KMIP the first connection agreed on; before the pool has
        opened one, for the newest of `Options.versions`. From 1.4.0 on."""
        _convert.check_request(request)
        lib = _library.lib()
        keep = _convert.Keep()
        error = c_void_p()
        try:
            c_request = _convert.request_to_c(request, keep)
            c_call = _convert.call_to_c(call, keep)
            with self._life.call() as pool:
                status = lib.kmip_pool_request_validate(
                    pool, request.OPERATION, byref(c_request), c_call, byref(error)
                )
        finally:
            keep.wipe()
        check(status, error)

    def preview_request(self, request: Request[Any], call: Call | None = None) -> str:
        """`Client.preview_request` for a request that would go through a
        client of the pool. Like `validate_request`, it needs no connection.
        From 1.4.0 on."""
        _convert.check_request(request)
        lib = _library.lib()
        keep = _convert.Keep()
        text = c_void_p()
        error = c_void_p()
        try:
            c_request = _convert.request_to_c(request, keep)
            c_call = _convert.call_to_c(call, keep)
            with self._life.call() as pool:
                status = lib.kmip_pool_request_preview(
                    pool, request.OPERATION, byref(c_request), c_call, byref(text), byref(error)
                )
        finally:
            keep.wipe()
        check(status, error)
        return _take_string(text.value) or ""

    @property
    def closed(self) -> bool:
        """Whether `close` was called (or `close_now`). From 1.3.0 on."""
        return self._life.closed

    def close_now(self) -> None:
        """`close` without waiting for the calls in progress, which end as they
        would: their connections are closed then, on another thread. Calls that
        start from now on raise `ClosedError`, those of the clients it lent too,
        and an `acquire` that waits for a connection raises `ConfigurationError`.
        `close` after it waits. Not from a function that one of its clients
        calls: `RuntimeError`, and the pool stays open. From 1.6.0 on."""
        self._not_in_a_call("close the pool")
        self._life.stop_with(_lib().kmip_pool_close_now)
        for client in self._not_back():
            client._life.stop()
        closed_meanwhile(self.close)

    def close(self) -> None:
        """Closes the pool. Calls that start from now on raise `ClosedError`;
        the clients it lent are given back (each after the call it is in),
        an `acquire` in progress is waited for, and what it gets is given back.
        Closing again does nothing. `close_now` does not wait. Not from a
        function that one of its clients calls: `RuntimeError`, and the pool
        stays open."""
        self._not_in_a_call("close the pool")
        self._life.stop()
        while lent := self._not_back():
            for client in lent:
                client.close()
        self._life.close()
        if self._life.freed:
            self._finalizer.detach()
            self._functions = None

    def _not_in_a_call(self, what: str) -> None:
        if any(client._life.here for client in self._not_back()):
            raise RuntimeError(
                "a function that one of its clients calls (trace, request hook) "
                f"cannot {what}: do it after the call returns"
            )

    def _not_back(self) -> list[Client]:
        """The clients lent and not given back yet, also one that is being
        closed, or whose close was interrupted."""
        with self._lent_lock:
            return [client for client in self._lent if not client._life.freed]

    def __enter__(self) -> Pool:
        return self

    def __exit__(self, *exception: object) -> None:
        self.close()


__all__ = [
    "Client",
    "Event",
    "Options",
    "Pool",
    "Profile",
    "Retry",
    "Trace",
    "Transport",
    "Vendor",
]
