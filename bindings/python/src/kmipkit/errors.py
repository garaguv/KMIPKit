"""The exceptions of KMIPKit.

Every failure is a `KmipError`, and one of two sorts: a `KmipServerError`
(the server answered in KMIP, and its answer is not a success) or a
`KmipLibraryError` (there is no KMIP answer to act on: the library's own
refusal, the settings, the network, TLS, a timeout). Under them is the
subclass of its kind (`ServerError`, `TimeoutFailure`...). Its `kind` is the number of the C
status, which is the numbered `ErrorKind` of the Rust library and never
changes (docs/diagnostics.md in the repository); `origin`
says which of the two it is, `message` what happened (it starts with
`KMIP server: ` or `KMIPKit: `), `hint` what may fix it, `detail` what is
technical, and a server's refusal has its
*Result Status*, *Result Reason* and *Result Message*. An answer that
could not be read is kept in `unread_answer` only if the client was told
to keep it (`keep_unread_answer`).

The library writes its messages and hints for C: the names of the C ABI in
them (`kmip_locate`, `kmip_options.timeout_ms`, `KMIP_QUERY_FUNCTION_...`)
are replaced with what Python calls the same thing (`Client.locate`,
`Options.timeout`, `QueryFunction....`), from the table `cargo xtask
python` generates (`_names.py`). A name with no Python equivalent stays,
and what the server wrote (its *Result Message*) is never changed.

A mistake of the program itself (a value of the wrong type, a client used
after it was closed) is the usual Python exception: `TypeError`,
`ValueError`. One used after it was closed is a `ValueError` of its own,
`ClosedError`.
"""

from __future__ import annotations

import re
import threading
from ctypes import c_void_p, string_at
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, ClassVar

from . import _ffi, _library, constants
from ._names import CONSTANT_PREFIXES, NAMES
from ._removed import in_seconds, without
from .constants import Encoding, Origin, Status, TtlvProblem

if TYPE_CHECKING:
    from ._core import Id, Settings
    from .client import Profile


class ClosedError(ValueError):
    """A client, a pool or another object of this package was used after it
    was closed. Nothing was sent. From 1.4.0 on; before, a plain
    `ValueError`, which it still is."""


@without(**in_seconds("waited"))
@dataclass(frozen=True, kw_only=True)
class ErrorValues:
    """What an error knows as values, apart from its text
    (`KmipError.values`). What is not of the failure is None, empty or 0.

    Attributes:
        requested_identifier: The answer is about another object: the
            identifier the request named.
        answered_identifier: The identifier that answer carries.
        unreadable_attributes: The tags of the attributes of the answer that
            are not as KMIP defines them.
        server_versions: No version of KMIP in common: those the server
            offered, as `"1.4"`.
        waited: Every connection of the pool was in use: how long the call
            waited, in seconds.
        item_name: The version of KMIP (`kmip_version`), or that of the
            vendor's product (`product_version`), lacks something of the
            request: the name of the field, tag or value.
        kmip_version: The version of KMIP that lacks it, or the one of a
            message the library does not support: `"2.1"`.
        product: The vendor's product, or the one a profile was asked for.
        product_version: Its version: `"5.30.0"`.
        product_versions: The profile is not prepared for that version: those
            it knows.
        tag: The tag of the item that is wrong, missing or not expected in a
            message. None for any other failure.
        parent_tag: The tag of the structure that lacks it, or that it does
            not belong in. None if the failure does not say.
        expected_tag: The tag that was expected instead of `tag`. None if the
            failure is not that.
        expected_type: The type KMIP gives the item, which has another
            (`ItemType`); None if the failure is not that.
        found_type: The type the item has, or the number that is none; None if
            the failure does not say.
        ttlv_problem: What is wrong with the TTLV (`TtlvProblem`, or the
            number of one a newer library says); None for any other failure.
        ttlv_value: The number `ttlv_problem` is about: the length, the
            boolean, or the levels a message to send can have. 0 for the
            others.
        ttlv_offset: The byte of the message where the TTLV is wrong, from 0.
            None for any other failure.
        item_path: Where the JSON or XML is wrong:
            `"ResponseMessage/BatchItem/Operation"`.
        problem: What is wrong, alone: with a value of an item, a JSON or XML
            document or a profile.
        step: What a call of several requests was doing when it stopped, and
            how to go on (`interrupted`). The other values are those of that
            failure.
        profile_file: A profile was refused: its file, if it was read from
            one.
        profile_line: The line, from 1; 0 when it is about the whole profile.
        profile_column: The column, from 1; 0 with no line.
        profile_key: The key the problem is in: `"settings[2].value"`.
        missing: Whether the item `tag` is missing in the structure
            `parent_tag`.
        unexpected: Whether the item `tag` does not belong in the structure
            `parent_tag`, or is in it more times than KMIP allows.
        setting: A setting of TLS cannot be used: which, by the name of its
            field in C (`"key_passphrase"`), the same word in every language.
            From 1.5.0 on.
        interrupted: A call of several requests stopped after one of them did
            something, or may have: the next four say what. From 2.0.0 on.
        during: The request that did not go well (`Operation`); None for any
            other failure. From 2.0.0 on.
        may_repeat: Whether making the same call again can do nothing twice.
            From 2.0.0 on.
        done: What was done to objects of the program, in order. From 2.0.0 on.
        left: What the call made and is in the server, or may be. From 2.0.0 on.
    """

    requested_identifier: str | None = None
    answered_identifier: str | None = None
    unreadable_attributes: tuple[int, ...] = ()
    server_versions: tuple[str, ...] = ()
    waited: float | None = None
    item_name: str | None = None
    kmip_version: str | None = None
    product: str | None = None
    product_version: str | None = None
    product_versions: tuple[str, ...] = ()
    tag: int | None = None
    parent_tag: int | None = None
    expected_tag: int | None = None
    expected_type: int | None = None
    found_type: int | None = None
    ttlv_problem: TtlvProblem | int | None = None
    ttlv_value: int = 0
    ttlv_offset: int | None = None
    item_path: str | None = None
    problem: str | None = None
    step: str | None = None
    profile_file: str | None = None
    profile_line: int = 0
    profile_column: int = 0
    profile_key: str | None = None
    missing: bool = False
    unexpected: bool = False
    setting: str | None = None
    interrupted: bool = False
    during: int | None = None
    may_repeat: bool = False
    done: tuple[Done, ...] = ()
    left: tuple[Left, ...] = ()


@dataclass(frozen=True, kw_only=True)
class Done:
    """Something a call of several requests did to an object of the program
    (`ErrorValues.done`). From 2.0.0 on.

    Attributes:
        operation: What was asked for (`Operation`).
        object: The object; None if it is of none.
        sure: False if its answer did not come.
    """

    operation: int
    object: str | Id | None
    sure: bool


@dataclass(frozen=True, kw_only=True)
class Left:
    """Something a call of several requests made and could not take away
    (`ErrorValues.left`). From 2.0.0 on.

    Attributes:
        object: Its identifier; None if it is not known: look for its name.
        name: Its *Name*, if the call gave it one.
        object_type: What it is (`ObjectType`).
        sure: False if it may exist, now or in a while.
        why: Why it was not taken away.
    """

    object: str | Id | None
    name: str | None
    object_type: int
    sure: bool
    why: str


@dataclass(frozen=True, kw_only=True)
class LoadProblem:
    """One thing that is wrong in the file of a vendor or of a profile
    (`KmipError.problems`). From 1.6.0 on.

    Attributes:
        line: The line, from 1; 0 when it is about the whole file.
        column: The column, from 1; 0 with no line.
        key: The key it is in: `"tags[0].value"`; None if none.
        message: What is wrong.
    """

    line: int
    column: int
    key: str | None
    message: str


@dataclass(frozen=True, kw_only=True)
class Sent:
    """How a request was written that the server refused (`KmipError.sent`):
    what tells whether a setting of the connection may be why. From 1.6.0 on.

    Attributes:
        operation: The operation refused (`Operation`, or the number of a
            vendor's); None if it is not known.
        encoding: The encoding of the connection; None if it is not known.
        settings: The settings that wrote the request: the call's, then the
            connection's, then its profile's. What none says is the standard's.
        profile: The profile of the connection, or None if it has none.
    """

    operation: int | None
    encoding: Encoding | None
    settings: Settings
    profile: Profile | None


@dataclass(frozen=True, kw_only=True, repr=False)
class UnreadAnswer:
    """The start of an answer that arrived whole and could not be read (TTLV
    that is not valid, JSON or XML that is not KMIP), exactly as the server
    sent it: what `KmipError.unread_answer` gives when the client was told
    to keep it (`keep_unread_answer` of `Options`, `Call`, `Batch` or
    `Settings`).

    It can hold secrets (keys, passwords, plaintext): for diagnosing a
    server, never for a log others read. Nothing else shows it: not the
    message of the error, its hint, its `str` or `repr`, nor the trace; the
    `repr` of this object gives only the encoding and the sizes. `data` and
    `text` are Python's `bytes` and `str`, which cannot be erased: the
    program's (the library erases its own copy).

    Attributes:
        encoding: The encoding the answer arrived in (`Encoding`).
        data: The start that was kept, exactly as received.
        length: The length of the whole answer, in bytes: larger than
            `data` if only its start was kept.
        text: The answer for a person: JSON and XML as they are (bytes that
            are not UTF-8 as U+FFFD), TTLV in upper-case hexadecimal, and,
            if only its start was kept, a last line
            `[truncated: 9 of 93 bytes kept]`.
    """

    #: The most bytes an error keeps (`KMIP_UNREAD_ANSWER_MAX`): 1 MiB. A
    #: larger `keep_unread_answer` keeps this many.
    MAX: ClassVar[int] = _ffi.KMIP_UNREAD_ANSWER_MAX

    encoding: Encoding
    data: bytes
    length: int
    text: str

    @property
    def is_truncated(self) -> bool:
        """Whether only the start of the answer was kept."""
        return len(self.data) < self.length

    def __repr__(self) -> str:
        return (
            f"UnreadAnswer(encoding={self.encoding.name}, length={self.length}, "
            f"kept={len(self.data)}, data=<redacted>)"
        )

    __str__ = __repr__


#: What the message of every error of the library starts with.
LIBRARY_PREFIX = "KMIPKit: "


class KmipError(Exception):
    """A call of the library failed.

    What is raised is a `KmipServerError` or a `KmipLibraryError`:

        try:
            client.get(key)
        except KmipServerError as refused:
            ...  # the server answered, and refused: see refused.result_reason
        except KmipLibraryError as failed:
            ...  # no KMIP answer to act on: failed.kind says what failed

    Attributes:
        kind: What kind of failure (`Status`), the same in every language.
        message: What happened, in English: it starts with `KMIP server: `
            or `KMIPKit: `, where it comes from.
        hint: What may fix it, or None if the library has nothing to add.
        detail: The technical detail, apart from the message (what OpenSSL
            or the operating system said, where in the server's answer the
            problem is), or None. Never a secret.
        result_status: The server's *Result Status* (0 if the error is not
            the server's).
        result_reason: The server's *Result Reason*, or 0.
        result_message: The server's *Result Message*, or None.
        correlation_value: The *Asynchronous Correlation Value* of an
            operation the server left pending (`Pending`), to give to Poll;
            empty otherwise.
        nothing_was_sent: Whether it is certain that the server received
            nothing, so that the request can be sent again safely.
        is_connection_failure: Whether the connection is what failed.
        is_not_in_version: Whether the request uses something the KMIP
            version of the connection does not have.
        closed_here: Whether the `Connection` of a listener ended because
            this program closed it (`Connection.close`), and not because it
            was lost: the end that was asked for. From 1.5.0 on.
        values: What the error knows as values, apart from its text
            (`ErrorValues`): the identifiers of an answer about another
            object, the versions the server offered, where a profile is
            wrong... None if it has none of them.
        problems: All that is wrong in the file of a vendor that was refused
            (`load_vendor`, `validate_vendor`), in the order of the file; of a
            profile that was, the first thing only. Empty for any other error.
            From 1.6.0 on.
        sent: How the request that the server refused was written (`Sent`): its
            operation, the encoding, the settings in use and the profile. None if
            the server did not refuse it, or if this library did not write it.
            From 1.6.0 on.
        unread_answer: The start of an answer that arrived whole and could
            not be read (`InvalidResponse`), if the client was told to keep
            it (`keep_unread_answer`); None otherwise. It can hold secrets:
            it is in none of the other attributes, nor in `str` or `repr`.
        unread_encoding: The encoding (`Encoding`) that answer arrived in, kept
            or not; None for any other error. From 1.6.0 on.

    A program can make one (a test, a layer of its own): `message` is taken
    as it is. Without a `kind`, it is the one of the class
    (`Status.TIMEOUT` for a `TimeoutFailure`; `Status.SERVER` for a
    `KmipServerError`, `Status.INVALID_ARGUMENT` for a `KmipLibraryError` or
    a `KmipError`). A `KmipServerError` of a kind of the library's, or a
    `KmipLibraryError` of one of the server's, is a `ValueError`.
    """

    kind: Status
    message: str
    hint: str | None
    detail: str | None
    result_status: int
    result_reason: int
    result_message: str | None
    correlation_value: bytes
    nothing_was_sent: bool
    is_connection_failure: bool
    is_not_in_version: bool
    closed_here: bool
    unread_answer: UnreadAnswer | None
    unread_encoding: Encoding | None
    values: ErrorValues | None
    problems: tuple[LoadProblem, ...]
    sent: Sent | None

    #: The kind of an error a program makes without saying which.
    _kind: ClassVar[Status] = Status.INVALID_ARGUMENT

    def __init__(
        self,
        message: str,
        *,
        kind: int | None = None,
        hint: str | None = None,
        detail: str | None = None,
        result_status: int = 0,
        result_reason: int = 0,
        result_message: str | None = None,
        correlation_value: bytes = b"",
        nothing_was_sent: bool = False,
        is_connection_failure: bool = False,
        is_not_in_version: bool = False,
        unread_answer: UnreadAnswer | None = None,
        values: ErrorValues | None = None,
        closed_here: bool = False,
        unread_encoding: Encoding | None = None,
        problems: tuple[LoadProblem, ...] = (),
        sent: Sent | None = None,
    ) -> None:
        super().__init__(message)
        if kind is None:
            kind = self._kind
        try:
            self.kind = Status(kind)
        except ValueError:
            self.kind = Status.INTERNAL
        of_the_server = isinstance(self, KmipServerError)
        if (of_the_server or isinstance(self, KmipLibraryError)) and of_the_server != (
            self.kind in _OF_THE_SERVER
        ):
            whose = "library, not of the server" if of_the_server else "server, not of the library"
            raise ValueError(f"{self.kind.name} is an error of the {whose}")
        self.message = message
        self.hint = hint
        self.detail = detail
        self.result_status = result_status
        self.result_reason = result_reason
        self.result_message = result_message
        self.correlation_value = correlation_value
        self.nothing_was_sent = nothing_was_sent
        self.is_connection_failure = is_connection_failure
        self.is_not_in_version = is_not_in_version
        self.closed_here = closed_here
        self.unread_answer = unread_answer
        self.unread_encoding = unread_encoding
        self.values = values
        self.problems = problems
        self.sent = sent

    @property
    def origin(self) -> Origin:
        """Where the error comes from: `Origin.SERVER`, a KMIP answer of the
        server that is not a success, or `Origin.LIBRARY`, with no KMIP
        answer to act on."""
        return Origin.SERVER if self.kind in _OF_THE_SERVER else Origin.LIBRARY

    def __str__(self) -> str:
        return f"{self.message}\nhint: {self.hint}" if self.hint else self.message

    def __reduce__(self) -> tuple[Any, ...]:
        return (_rebuild, (type(self), self.message, self.__dict__))


def _rebuild(cls: type[KmipError], message: str, state: dict[str, Any]) -> KmipError:
    error = cls.__new__(cls)
    Exception.__init__(error, message)
    error.__dict__.update(state)
    return error


#: The kinds that are a KMIP answer of the server: `kmip_status_origin`.
_OF_THE_SERVER = frozenset({Status.SERVER, Status.PENDING, Status.NOT_PERFORMED})


class KmipLibraryError(KmipError):
    """An error of the library: there is no KMIP answer to act on. Its own
    refusal of a request, a setting, the network, TLS, a timeout, an answer
    that is not valid KMIP, the pool: `kind` and the subclass say which. Its
    message starts with `KMIPKit: `."""


class KmipServerError(KmipError):
    """An error of the server: it answered in KMIP, and its answer is not a
    success. It refused or failed (`ServerError`, with `result_reason` and
    `result_message`), left the request pending (`Pending`), or skipped it in
    a batch (`NotPerformed`). Its message starts with `KMIP server: ` and
    names the operation, the reason and the server's own words."""

    _kind = Status.SERVER


class ConfigurationError(KmipLibraryError):
    """A setting cannot be used (a file that is not there, a certificate that
    cannot be read). Nothing was sent."""


class ConnectionFailure(KmipLibraryError):
    """The server cannot be reached, or the connection broke. The server may
    or may not have received the request."""


class TimeoutFailure(KmipLibraryError):
    """The server did not answer in time. It may have received the request.

    From `Listener.accept`: no server connected within
    `ListenerOptions.accept_timeout` (5 minutes by default). Nothing is
    wrong, and the listener can accept again."""


class TlsError(KmipLibraryError):
    """The TLS handshake failed. Nothing was sent."""


class InvalidRequest(KmipLibraryError):
    """The request is not valid KMIP in the version in use, cannot be written
    in the connection's encoding (XML cannot hold a control character), or
    uses what the declared product does not have. Nothing was sent."""


class InvalidResponse(KmipLibraryError):
    """The answer is not a valid KMIP response: not TTLV, not KMIP in the
    connection's JSON or XML, or with attributes not as KMIP defines them
    (`UnreadableAttributes.KEEP` reads the rest). The exchange worked, and
    the server may have done what was asked."""


class ServerError(KmipServerError):
    """The server refused or failed: see `result_reason`."""


class Pending(KmipServerError):
    """The server accepted the request and is doing it asynchronously: Poll
    with `correlation_value`. Not a failure."""


class NotPerformed(KmipServerError):
    """In a batch: not done because an earlier operation failed."""


class PoolTimeout(KmipLibraryError):
    """Every connection of the pool was in use for as long as the pool waits."""


class NoCommonVersion(KmipLibraryError):
    """The server speaks none of the KMIP versions asked for."""


class HttpError(KmipLibraryError):
    """The HTTPS server did not answer with a KMIP message."""


class ListenerClosed(KmipLibraryError):
    """`Listener.accept` or `Listener.incoming` on a listener that was closed
    (`Listener.close`), before or while it waited. Not a failure: the end of
    accepting."""


class Refused(KmipLibraryError):
    """The request hook (`Options.request_hook`) refused the request, or gave
    back one that changes what the program wrote. Nothing was sent; the
    message carries the hook's reason."""


class Integrity(KmipLibraryError):
    """Sealed data of an `Envelope` does not open: it was changed, or the
    context or the key is not the one it was sealed with, or it is not
    sealed data. One message for all, which does not say which. From 1.1.0
    on."""


class PlanChanged(KmipLibraryError):
    """What a plan says is not so any more: the object of a `PurgePlan`, the
    server or the connection is another, and the message says how. Nothing was
    touched: make another plan. From 2.0.0 on."""


class InvalidArgument(KmipLibraryError):
    """The library was given something it cannot use."""


class InternalError(KmipLibraryError):
    """A defect of the library: it panicked. To report."""


_CLASSES: dict[Status, type[KmipError]] = {
    Status.CONFIGURATION: ConfigurationError,
    Status.CONNECTION: ConnectionFailure,
    Status.TIMEOUT: TimeoutFailure,
    Status.TLS: TlsError,
    Status.INVALID_REQUEST: InvalidRequest,
    Status.INVALID_RESPONSE: InvalidResponse,
    Status.SERVER: ServerError,
    Status.PENDING: Pending,
    Status.NOT_PERFORMED: NotPerformed,
    Status.POOL_TIMEOUT: PoolTimeout,
    Status.NO_COMMON_VERSION: NoCommonVersion,
    Status.HTTP: HttpError,
    Status.LISTENER_CLOSED: ListenerClosed,
    Status.REFUSED: Refused,
    Status.INTEGRITY: Integrity,
    Status.PLAN_CHANGED: PlanChanged,
    Status.INVALID_ARGUMENT: InvalidArgument,
    Status.INTERNAL: InternalError,
}


for _status, _class in _CLASSES.items():
    _class._kind = _status


def _text(value: bytes | None) -> str | None:
    return None if value is None else value.decode("utf-8", "replace")


# A function, a structure or its field, a constant, or a group of constants
# as the library writes one: `KMIP_ENCODING_*`, any `KMIP_ENCODING_` one.
_C_NAME = re.compile(r"\bkmip_[a-z0-9_]+(?:\.[a-z0-9_]+)?|\bKMIP_[A-Z0-9_]*[A-Z0-9](?:_\*)?")
_PREFIXES = sorted(CONSTANT_PREFIXES.items(), key=lambda item: -len(item[0]))


# What a `kmip_error` is asked for (`kmip_error_correlation_value`,
# `kmip_error_unread_answer`): the attribute of `KmipError` of that name.
_ERROR_ATTRIBUTES = frozenset(KmipError.__annotations__)


def _python_name(match: re.Match[str]) -> str:
    name = match.group(0)
    if name in NAMES:
        return NAMES[name]
    attribute = name.removeprefix("kmip_error_")
    if attribute != name and attribute in _ERROR_ATTRIBUTES:
        return f"KmipError.{attribute}"
    if name.endswith("_*"):
        # Any member of the enumeration: `Encoding.*`.
        enumeration = CONSTANT_PREFIXES.get(name[:-1])
        return f"{enumeration}.*" if enumeration else name
    for prefix, enumeration in _PREFIXES:
        member = name[len(prefix) :]
        if name.startswith(prefix) and hasattr(getattr(constants, enumeration), member):
            return f"{enumeration}.{member}"
    return name


# What the library says of a profile in the words of C, and in Python's: the
# two fields of `kmip_options` are `Options.profile` (also where a message
# names the field it refuses), and the product and the version a C program
# gives are what `Profile.find` is given.
_PROFILE_FIELDS = "`profile_product` and `profile_version` of `kmip_options`"
_PROFILE_FIELD = re.compile(r"^profile_product: ")
_PROFILE = re.compile(r'`"([^"`]+)"` and `"([^"`]+)"`')


def _in_python(text: str) -> str:
    text = text.replace(_PROFILE_FIELDS, "`Options.profile`")
    text = _PROFILE_FIELD.sub("Options.profile: ", text)
    text = _PROFILE.sub(r'`Profile.find("\1", "\2")`', text)
    return _C_NAME.sub(_python_name, text)


# The most characters of a text that is translated: no text of the library's
# own is as long, and a longer one quotes somebody else's.
_LONGEST = 4096


def in_python(text: str) -> str:
    """A message or hint of the library with the Python names of what it
    calls by its C name. One of more than `_LONGEST` characters, as it is."""
    if len(text) > _LONGEST:
        return text
    if text.startswith(LIBRARY_PREFIX):
        return LIBRARY_PREFIX + _in_python(text[len(LIBRARY_PREFIX) :])
    return _in_python(text)


def _python_text(value: bytes | None) -> str | None:
    text = _text(value)
    return None if text is None else in_python(text)


def _unread_answer(c: Any, handle: int) -> UnreadAnswer | None:
    """A copy of the answer the error kept, which is lent by the error."""
    text = c.kmip_error_unread_answer_text(handle)
    if text is None:
        return None
    data = c.kmip_error_unread_answer(handle)
    return UnreadAnswer(
        encoding=Encoding(c.kmip_error_unread_encoding(handle)),
        data=string_at(data.data, data.len) if data.data else b"",
        length=c.kmip_error_unread_answer_length(handle),
        text=text.decode("utf-8", "replace"),
    )


def _texts(values: Any) -> tuple[str, ...]:
    return tuple(_text(values.items[n]) or "" for n in range(values.count))


def _done(done: Any) -> tuple[Done, ...]:
    """A copy of a `kmip_done_list`."""
    from ._convert import _read_id

    return tuple(
        Done(
            operation=each.operation,
            object=_read_id(each.object) if each.has_object else None,
            sure=each.sure,
        )
        for each in done.items[: done.count]
    )


def _problem(number: int) -> TtlvProblem | int | None:
    """`number` as a `TtlvProblem`; the number itself if a newer library says
    one this package has no name for, and None for 0."""
    try:
        return TtlvProblem(number) if number else None
    except ValueError:
        return number


def _lefts(items: Any) -> tuple[Left, ...]:
    """A copy of a `kmip_left_list`."""
    from ._convert import _read_id

    return tuple(
        Left(
            object=_read_id(each.object) if each.has_object else None,
            name=_text(each.name),
            object_type=each.object_type,
            sure=each.sure,
            why=_text(each.why) or "",
        )
        for each in (items.items[n] for n in range(items.count))
    )


def _values(c: Any, handle: int) -> ErrorValues | None:
    """A copy of what the error knows as values."""
    pointer = c.kmip_error_get_values(handle)
    if not pointer:
        return None

    v = pointer.contents
    return ErrorValues(
        requested_identifier=_text(v.requested_identifier),
        answered_identifier=_text(v.answered_identifier),
        unreadable_attributes=tuple(
            v.unreadable_attributes.items[n] for n in range(v.unreadable_attributes.count)
        ),
        server_versions=_texts(v.server_versions),
        waited=None if v.waited_ms < 0 else v.waited_ms / 1000,
        item_name=_text(v.item_name),
        kmip_version=_text(v.kmip_version),
        product=_text(v.product),
        product_version=_text(v.product_version),
        product_versions=_texts(v.product_versions),
        # Zero is a value when it is what is wrong, and no value otherwise.
        tag=v.tag if v.tag or v.ttlv_problem == TtlvProblem.INVALID_TAG else None,
        parent_tag=v.parent_tag or None,
        expected_tag=v.expected_tag or None,
        expected_type=v.expected_type or None,
        found_type=v.found_type
        if v.found_type or v.ttlv_problem == TtlvProblem.UNKNOWN_ITEM_TYPE
        else None,
        ttlv_problem=_problem(v.ttlv_problem),
        ttlv_value=v.ttlv_value,
        ttlv_offset=None if v.ttlv_offset < 0 else v.ttlv_offset,
        item_path=_text(v.item_path),
        problem=_text(v.problem),
        step=_text(v.step),
        profile_file=_text(v.profile_file),
        profile_line=v.profile_line,
        profile_column=v.profile_column,
        profile_key=_text(v.profile_key),
        missing=v.missing,
        unexpected=v.unexpected,
        setting=_text(v.setting),
        interrupted=v.interrupted,
        during=v.during or None,
        may_repeat=v.may_repeat,
        done=_done(v.done),
        left=_lefts(v.left),
    )


def _problems(c: Any, handle: int) -> tuple[LoadProblem, ...]:
    """A copy of all that was wrong in a file."""
    problems = (
        c.kmip_error_problem_at(handle, index).contents
        for index in range(c.kmip_error_problem_count(handle))
    )
    return tuple(
        LoadProblem(
            line=each.line,
            column=each.column,
            key=_text(each.key),
            message=_text(each.message) or "",
        )
        for each in problems
    )


def _known(encoding: int) -> Encoding | None:
    """None for `KMIP_ENCODING_UNKNOWN`."""
    return None if encoding == 0xFFFFFFFF else Encoding(encoding)


def _sent(c: Any, handle: int) -> Sent | None:
    """A copy of how the request was written."""
    pointer = c.kmip_error_sent(handle)
    if not pointer:
        return None
    from ._core import read_settings
    from .client import _profile_of
    from .constants import Operation

    sent = pointer.contents
    try:
        operation = Operation(sent.operation) if sent.operation else None
    except ValueError:  # Of a vendor.
        operation = sent.operation
    return Sent(
        operation=operation,
        encoding=_known(sent.encoding),
        settings=read_settings(sent.settings.contents),
        profile=_profile_of(sent.profile) if sent.profile else None,
    )


def error_from(status: int, handle: int | None) -> KmipError:
    """The exception of a failed call, read from its `kmip_error` (which is
    not freed here; it may be null)."""
    try:
        kind = Status(status)
    except ValueError:
        kind = Status.INTERNAL
    cls = _CLASSES.get(kind, KmipLibraryError)
    if not handle:
        name = _library.lib().kmip_status_name(status)
        said = _text(name) or f"status {status}"
        prefix = "KMIP server: " if issubclass(cls, KmipServerError) else LIBRARY_PREFIX
        return cls(prefix + said, kind=status)
    c = _library.lib()
    # The error says which status it is the details of: the same, unless the
    # caller of this function mixed them up.
    assert c.kmip_error_status(handle) == status
    correlation = c.kmip_error_correlation_value(handle)
    # What is the server's is as it is: the names in it are its own.
    message = c.kmip_error_message(handle)
    of_the_server = issubclass(cls, KmipServerError)
    return cls(
        (_text(message) if of_the_server else _python_text(message)) or "",
        kind=status,
        hint=_python_text(c.kmip_error_hint(handle)),
        detail=_text(c.kmip_error_detail(handle)),
        result_status=c.kmip_error_result_status(handle),
        result_reason=c.kmip_error_result_reason(handle),
        result_message=_text(c.kmip_error_result_message(handle)),
        correlation_value=string_at(correlation.data, correlation.len) if correlation.data else b"",
        nothing_was_sent=bool(c.kmip_error_nothing_was_sent(handle)),
        is_connection_failure=bool(c.kmip_error_is_connection_failure(handle)),
        is_not_in_version=bool(c.kmip_error_is_not_in_version(handle)),
        closed_here=bool(c.kmip_error_closed_here(handle)),
        unread_answer=_unread_answer(c, handle),
        unread_encoding=Encoding(c.kmip_error_unread_encoding(handle))
        if c.kmip_error_has_unread_answer(handle)
        else None,
        values=_values(c, handle),
        problems=_problems(c, handle),
        sent=_sent(c, handle),
    )


#: `by`: what a request hook raised in this thread that is an order to stop
#: (`KeyboardInterrupt`), for `check` to raise once the call has returned.
stopped = threading.local()


def check(status: int, error: c_void_p) -> None:
    """Raises the exception of a call that did not return OK, freeing its
    error; frees the error in any case."""
    handle = error.value
    if status == Status.OK:
        if handle:
            _library.lib().kmip_error_free(handle)
            error.value = None
        return
    try:
        exception = error_from(status, handle)
    finally:
        if handle:
            _library.lib().kmip_error_free(handle)
            error.value = None
    stop: BaseException | None = stopped.__dict__.pop("by", None)
    if stop is not None:
        raise stop from exception
    raise exception


__all__ = [
    "ConfigurationError",
    "ConnectionFailure",
    "ErrorValues",
    "HttpError",
    "Integrity",
    "InternalError",
    "InvalidArgument",
    "InvalidRequest",
    "InvalidResponse",
    "KmipError",
    "KmipLibraryError",
    "KmipServerError",
    "ListenerClosed",
    "LoadProblem",
    "NoCommonVersion",
    "NotPerformed",
    "Pending",
    "PlanChanged",
    "PoolTimeout",
    "Refused",
    "Sent",
    "ServerError",
    "TimeoutFailure",
    "TlsError",
    "UnreadAnswer",
]
