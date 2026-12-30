"""What a server sends to the client: *Put*, *Notify* and *Query*.

A server sends them over a connection it opens to a `Listener` of the
client, or over the client's own connection after exchanging roles
(`Client.serve`). The client answers with a `Handler`: a method per
operation, which returns to accept, or raises `Refusal` to refuse.

    class Keys(Handler):
        def on_put(self, request: PutRequest) -> None:
            if request.object is None or request.object.tag != Tag.SYMMETRIC_KEY:
                raise Refusal(ResultReason.INVALID_FIELD, "only symmetric keys")
            print("received", request.unique_identifier)

    with Listener(ListenerOptions(address="0.0.0.0:5697", ...)) as listener:
        with listener.accept() as server:
            server.serve(Keys())

`accept` waits 5 minutes unless told otherwise, then raises
`TimeoutFailure`; a program that serves accepts again, and stops when
another thread closes the listener (`ListenerClosed`): see `Listener`.

A method a handler does not define is refused as not supported (for *Put*
and *Notify*) or answered by the library (*Query*).
"""

from __future__ import annotations

import contextlib
import inspect
import logging
import os
import weakref
from collections.abc import Callable, Iterable, Iterator, Sequence
from ctypes import (
    addressof,
    byref,
    c_char_p,
    c_int64,
    c_size_t,
    c_uint32,
    c_void_p,
    create_string_buffer,
    memset,
    pointer,
    sizeof,
)
from dataclasses import dataclass, field, fields
from functools import cached_property
from typing import Any

from . import _convert, _ffi, _library
from ._life import Life, Uncopied, received, taken
from ._values import limit, set_field
from .constants import Encoding, EndpointRole, ResultReason, ServeEnd, Version
from .errors import LIBRARY_PREFIX, ClosedError, ListenerClosed, check
from .item import Item, Naming, _new_buffer, _take_buffer, _take_string
from .operations import (
    DiscoverVersionsRequest,
    DiscoverVersionsResponse,
    NotifyRequest,
    PutRequest,
    QueryRequest,
    QueryResponse,
    SetEndpointRoleRequest,
    SetEndpointRoleResponse,
)
from .structures import MessageExtension

_log = logging.getLogger("kmipkit")


def _lib() -> Any:
    return _library.lib()


class Refusal(Exception):
    """Raised by a method of a `Handler` to refuse the request, with the
    *Result Reason* (`ResultReason`) and *Result Message* to answer with."""

    def __init__(self, reason: int = ResultReason.GENERAL_FAILURE, message: str = "") -> None:
        super().__init__(message or f"refused: {reason:#010x}")
        self.reason = reason
        self.message = message


class Handler:
    """What to do with what a server sends. Subclass it and define the
    methods of the operations to answer; each returns to accept the request
    or raises `Refusal`. What it receives is a copy: it may be kept. Any
    other exception refuses the request with *General Failure* and a fixed
    message (its text is not sent to the server: it is logged, to the
    logger `kmipkit`)."""

    def on_put(self, request: PutRequest) -> None:
        """A *Put*: the server gives an object."""
        raise NotImplementedError

    def on_notify(self, request: NotifyRequest) -> None:
        """A *Notify*: the server tells of a change."""
        raise NotImplementedError

    def on_query(
        self, request: QueryRequest, version: Version, response: QueryResponse
    ) -> QueryResponse | None:
        """A *Query*: the server asks what the client supports, in the KMIP
        `version` of the connection. `response` is the library's answer;
        return another (`dataclasses.replace(response, ...)`) to change it,
        or None to give it as it is."""
        raise NotImplementedError

    def on_discover_versions(
        self,
        request: DiscoverVersionsRequest,
        version: Version,
        response: DiscoverVersionsResponse,
    ) -> DiscoverVersionsResponse | None:
        """A *Discover Versions*: the server asks which KMIP versions the
        client supports. `response` is the library's default intersection;
        return another `DiscoverVersionsResponse` to replace it, or None to
        keep it."""
        raise NotImplementedError

    def on_set_endpoint_role(
        self,
        request: SetEndpointRoleRequest,
        version: Version,
        response: SetEndpointRoleResponse,
    ) -> SetEndpointRoleResponse | None:
        """A *Set Endpoint Role*: the server asks to change the endpoint role.
        `response` is the library's default answer; return another
        `SetEndpointRoleResponse` to replace it, or None to keep it."""
        raise NotImplementedError

    def on_message(self, version: Version) -> None:
        """Told the KMIP `version` of each message the server sends, before
        the methods above are called for its requests: what they receive is
        written in that version. An exception in it is logged, to the logger
        `kmipkit`, and does not stop the serving."""
        raise NotImplementedError

    def on_message_extensions(
        self, operation: int, extensions: list[MessageExtension], version: Version
    ) -> Iterable[MessageExtension] | None:
        """The *Message Extensions* of a request, what vendors add to it:
        called once for each request that has any, with all of them, before
        any request of the message is performed. `operation` is that of the
        request (`Operation`). Return the *Message Extensions* to put in the
        response, or None. If it does not understand one that is critical,
        or any of them, raise `Refusal` with
        `ResultReason.UNKNOWN_MESSAGE_EXTENSION`: they are ignored if none is
        critical, and the whole message is refused if one is, as KMIP asks.
        Any other refusal refuses the whole message, of which nothing is
        performed. From 1.5.0 on."""
        raise NotImplementedError


def _defines(handler: Handler, name: str) -> bool:
    return getattr(type(handler), name) is not getattr(Handler, name)


# What the server is told when a handler fails with something other than a
# `Refusal`: the exception's text may say what the server should not know.
_FAILED = "the client failed to handle the request"


def _refusal_message(message: object) -> bytes:
    """A message for the server as a C string, whatever was given."""
    try:
        text = message if isinstance(message, str) else str(message)
    except BaseException:  # noqa: BLE001 - a __str__ that fails is still a message
        text = _FAILED
    return text.replace("\0", " ").encode("utf-8", "replace")


class _Functions:
    """The C handler of a Python one, and what its answers point to, alive
    while it serves. Each function C calls returns a defined result whatever
    happens in it: 0 to accept, said also with `kmip_refusal_accept`, and a
    *Result Reason* to refuse, said also with a message."""

    def __init__(self, handler: Handler) -> None:
        self.handler = handler
        # The last answer to Query and what it points to (its items too):
        # the library reads it after the function returns. Kept until the
        # next answer, or the end of serving.
        self.answer = _convert.Keep()
        for name in (
            "on_put",
            "on_notify",
            "on_query",
            "on_discover_versions",
            "on_set_endpoint_role",
            "on_message",
            "on_message_extensions",
        ):
            if inspect.iscoroutinefunction(getattr(handler, name)):
                raise TypeError(f"{name} of a Handler is a function, not a coroutine function")
        fields: dict[str, Any] = {name: kind for name, kind, *_ in _ffi.kmip_handler._fields_}
        self.c = _ffi.kmip_handler()
        self.c.size = sizeof(_ffi.kmip_handler)
        self.c.confirms = True
        if _defines(handler, "on_put"):
            self.c.on_put = fields["on_put"](self._put)
        if _defines(handler, "on_notify"):
            self.c.on_notify = fields["on_notify"](self._notify)
        if _defines(handler, "on_query"):
            self.c.on_query = fields["on_query"](self._query)
        if _defines(handler, "on_discover_versions"):
            self.c.on_discover_versions = fields["on_discover_versions"](self._discover_versions)
        if _defines(handler, "on_set_endpoint_role"):
            self.c.on_set_endpoint_role = fields["on_set_endpoint_role"](self._set_endpoint_role)
        if _defines(handler, "on_message"):
            self.c.on_message = fields["on_message"](self._message)
        if _defines(handler, "on_message_extensions"):
            self.c.on_message_extensions = fields["on_message_extensions"](self._extensions)

    @staticmethod
    def _refuse(refusal: int | None, error: BaseException) -> int:
        reason = int(ResultReason.GENERAL_FAILURE)
        message: object = _FAILED
        if isinstance(error, Refusal):
            given = error.reason
            if isinstance(given, int) and not isinstance(given, bool) and 0 < given < 2**32:
                reason = int(given)
            message = error.message
        else:
            _log.error("a handler failed; the request is refused", exc_info=error)
        if refusal:
            # Without a message, not even an empty one, the reason is not believed.
            _lib().kmip_refusal_set_message(refusal, _refusal_message(message or ""))
        return reason

    def _answer(self, refusal: int | None, handle: Callable[[], Any]) -> int:
        """Runs a method of the handler: 0 if it accepted, the reason if not."""
        try:
            try:
                returned = handle()
                if inspect.isawaitable(returned):
                    # Nobody awaits it: what it says was not done.
                    if inspect.iscoroutine(returned):
                        returned.close()
                    raise TypeError("a method of a Handler returned an awaitable")
            except BaseException as error:  # noqa: BLE001 - nothing may cross back into C
                return self._refuse(refusal, error)
            # What C finds when a signal ended the function before its first line may be a
            # 0 too, or any other number.
            _library.lib().kmip_refusal_accept(refusal)
            return 0
        except BaseException:  # noqa: BLE001 - not even from refusing
            return int(ResultReason.GENERAL_FAILURE)

    def _put(self, user: int | None, request: Any, refusal: int | None) -> int:
        del user
        return self._answer(
            refusal,
            lambda: self.handler.on_put(_convert.payload_from_c(PutRequest, request.contents)),
        )

    def _notify(self, user: int | None, request: Any, refusal: int | None) -> int:
        del user
        return self._answer(
            refusal,
            lambda: self.handler.on_notify(
                _convert.payload_from_c(NotifyRequest, request.contents)
            ),
        )

    def _extensions(  # noqa: PLR0917 - what C calls it with
        self,
        user: int | None,
        operation: int,
        extensions: int | None,
        version: int,
        answers: int | None,
        refusal: int | None,
    ) -> int:
        del user

        def read() -> object:
            given = self.handler.on_message_extensions(
                operation,
                [
                    MessageExtension.from_item(each)
                    for each in Item._own(_lib().kmip_item_clone(extensions))
                ],
                Version(version),
            )
            if given is None or inspect.isawaitable(given):
                return given
            for each in given:
                if not isinstance(each, MessageExtension):
                    raise TypeError(
                        "on_message_extensions returns Message Extensions, "
                        f"not {type(each).__name__}"
                    )
                _lib().kmip_item_add(answers, each.to_item()._copied())
            return None

        return self._answer(refusal, read)

    def _message(self, user: int | None, version: int) -> None:
        del user
        try:
            try:
                self.handler.on_message(Version(version))
            except BaseException as error:  # noqa: BLE001 - nothing may cross back into C
                _log.error("on_message failed", exc_info=error)
        except BaseException:  # noqa: BLE001 - not even from logging
            pass

    def _query(
        self, user: int | None, request: Any, version: int, response: Any, refusal: int | None
    ) -> int:
        del user

        def query() -> None:
            given = _convert.payload_from_c(QueryResponse, response.contents)
            answer = self.handler.on_query(
                _convert.payload_from_c(QueryRequest, request.contents), Version(version), given
            )
            if answer is None:
                return
            if not isinstance(answer, QueryResponse):
                raise TypeError(f"on_query returns a QueryResponse, not {type(answer).__name__}")
            keep = _convert.Keep()
            keep.alive.append(given)
            # Nothing of what the library proposed stays: what the answer leaves out is not sent.
            c = response.contents
            size, owner = c.size, c.owner
            memset(addressof(c), 0, min(size, sizeof(c)))
            c.size, c.owner = size, owner
            _convert.response_to_c(answer, c, keep)
            # The previous answer has been read: this one takes its place.
            self.answer.wipe()
            self.answer = keep

        return self._answer(refusal, query)

    def _discover_versions(
        self, user: int | None, request: Any, version: int, response: Any, refusal: int | None
    ) -> int:
        del user

        def handle() -> None:
            given = _convert.payload_from_c(DiscoverVersionsResponse, response.contents)
            answer = self.handler.on_discover_versions(
                _convert.payload_from_c(DiscoverVersionsRequest, request.contents),
                Version(version),
                given,
            )
            if answer is None:
                return
            if not isinstance(answer, DiscoverVersionsResponse):
                raise TypeError(
                    "on_discover_versions returns a DiscoverVersionsResponse, "
                    f"not {type(answer).__name__}"
                )
            keep = _convert.Keep()
            keep.alive.append(given)
            c = response.contents
            size, owner = c.size, c.owner
            memset(addressof(c), 0, min(size, sizeof(c)))
            c.size, c.owner = size, owner
            _convert.response_to_c(answer, c, keep)
            self.answer.wipe()
            self.answer = keep

        return self._answer(refusal, handle)

    def _set_endpoint_role(
        self, user: int | None, request: Any, version: int, response: Any, refusal: int | None
    ) -> int:
        del user

        def handle() -> None:
            given = _convert.payload_from_c(SetEndpointRoleResponse, response.contents)
            answer = self.handler.on_set_endpoint_role(
                _convert.payload_from_c(SetEndpointRoleRequest, request.contents),
                Version(version),
                given,
            )
            if answer is None:
                return
            if not isinstance(answer, SetEndpointRoleResponse):
                raise TypeError(
                    "on_set_endpoint_role returns a SetEndpointRoleResponse, "
                    f"not {type(answer).__name__}"
                )
            keep = _convert.Keep()
            keep.alive.append(given)
            c = response.contents
            size, owner = c.size, c.owner
            memset(addressof(c), 0, min(size, sizeof(c)))
            c.size, c.owner = size, owner
            _convert.response_to_c(answer, c, keep)
            self.answer.wipe()
            self.answer = keep

        return self._answer(refusal, handle)


def _serve_with(handler: Handler, serve: Callable[[Any, Any, Any], int]) -> ServeEnd:
    functions = _Functions(handler)
    how = c_uint32()
    error = c_void_p()
    try:
        status = serve(byref(functions.c), byref(how), byref(error))
    finally:
        functions.answer.wipe()
    check(status, error)
    return ServeEnd(how.value)


def respond(
    handler: Handler,
    request: bytes,
    *,
    time_stamp: int | None = None,
    max_message_size: int = 0,
    max_depth: int = 0,
    max_message_items: int = 0,
) -> tuple[bytes, EndpointRole]:
    """The answer to one request message of a server (TTLV), for who carries
    the messages on its own: the response message, and the role the client
    has after it.

    `time_stamp` is the *Time Stamp* of the response, in seconds since the
    Unix epoch (None: now). `max_message_size` and `max_depth` are the largest
    request read, in bytes, and its deepest nesting (0: 16 MiB and 64 levels):
    one over them is answered with *Invalid Message*. The three are from 1.5.0
    on. `max_message_items`, from 1.6.0 on, is its most items, counting each
    structure and each field (0: 262,144, or one for each 64 bytes of
    `max_message_size` if that is more)."""
    functions = _Functions(handler)
    keep = _convert.Keep()
    given = keep.data(request, True, "request")
    reply = _new_buffer()
    role = c_uint32()
    error = c_void_p()
    try:
        time = (
            None
            if time_stamp is None
            else byref(c_int64(_convert._number(time_stamp, c_int64, "time_stamp")))
        )
        status = _library.lib().kmip_respond_within(
            byref(functions.c),
            given,
            time,
            _convert._number(max_message_size, c_size_t, "max_message_size"),
            _convert._number(max_depth, c_size_t, "max_depth"),
            _convert._number(max_message_items, c_size_t, "max_message_items"),
            byref(reply),
            byref(role),
            byref(error),
        )
    finally:
        keep.wipe()
        functions.answer.wipe()
    check(status, error)
    return _take_buffer(reply), EndpointRole(role.value)


def message_length(header: bytes, max_message_size: int = 0) -> int:
    """The size in bytes, header included, of the TTLV message that starts
    with `header`, its first 8 bytes or more: for a transport that reads its
    messages from a stream. A `KmipError` if they do not start a KMIP
    message, or it is larger than `max_message_size` (0: 16 MiB). From 1.4.0
    on."""
    lib = _library.lib()
    keep = _convert.Keep()
    length = c_size_t()
    error = c_void_p()
    try:
        given = keep.data(header, True, "header")
        limit = _convert._number(max_message_size, c_size_t, "max_message_size")
        status = lib.kmip_message_length(given.data, given.len, limit, byref(length), byref(error))
    finally:
        keep.wipe()
    check(status, error)
    return length.value


@dataclass(kw_only=True)
class ListenerOptions:
    """Where servers connect to.

    Attributes:
        address: The address to listen at: `"0.0.0.0:5697"`, `"127.0.0.1:0"`...
        certificate_file: The listener's certificate (and its chain), a PEM file.
        key_file: Its private key, a PEM file.
        certificate_pem: The certificate, in memory.
        key_pem: The private key, in memory.
        pkcs12: Certificate and key as a PKCS #12 archive.
        pkcs12_password: The password of the archive.
        key_passphrase: The passphrase of the private key of `key_file` or
            `key_pem`, if it is encrypted. None: an encrypted key is a
            `ConfigurationError` of `Listener(options)`; nothing asks for
            it on the terminal.
        ca_file: A file with the CAs whose servers are accepted, in PEM. EVERY
            certificate of those CAs is accepted, also the one of another
            client of the KMS, unless `server_names` says which. A revocation
            list in it is refused: it goes in `crl_file`.
        ca_files: More files like it: those of all of them are accepted. From
            1.5.0 on.
        ca_pem: The same as `ca_file`, in memory.
        insecure_accept_anyone: Accept whoever connects, with or without a
            certificate. For tests.
        encoding: `Encoding`. 0: TTLV.
        https: Expect the messages in HTTPS POST requests.
        https_path: The path of those requests. None: `/kmip`. It turns
            `https` on by itself.
        timeout_ms: How long to wait for a server to speak, in milliseconds.
            None: the default, 30 seconds; negative: for ever. 0 is refused, as
            in `handshake_timeout_ms`, the limit of its TLS handshake, and
            `message_timeout_ms`.
        accept_timeout_ms: How long `Listener.accept` waits for a server to
            connect, in milliseconds, before it raises `TimeoutFailure`
            (no other failure of `accept` does); the listener is still
            usable: a loop that serves accepts again. None, the default: 5
            minutes; 0: it does not wait, and takes a server that has already
            connected; negative: for as long as it takes. `Listener.close`
            interrupts the wait either way.
        handshake_timeout_ms: How long the whole TLS handshake with a
            server that connected may take, in milliseconds, however its
            reads and writes are spread: past it, the handshake fails and
            the connection is closed. None: the default, `timeout_ms`, and 30
            seconds at most; negative: no bound beyond `timeout_ms` for each
            read and write, and then `Listener.accept` makes one handshake after
            another: a server that says nothing holds the rest.
        message_timeout_ms: How long a whole message may take on a
            connection, from its first byte to its last, in milliseconds,
            however its bytes are spread: what is received, and the answer
            sent. Past it, `Connection.serve` raises `TimeoutFailure` and
            the connection is closed. The wait for the next message is not
            in it: that is `timeout_ms`, which is also the longest between
            two bytes. None: the default, 120 seconds, or `timeout_ms` if that
            is longer or for ever; negative: no bound beyond `timeout_ms` for
            each read and write. From 1.2.0 on.
        minimum_tls_version: The oldest TLS accepted from whoever connects,
            `TlsVersion.TLS_1_2` or `TLS_1_3`: one that offers only older
            versions fails the handshake. 0, the default: TLS 1.2. From
            1.2.0 on, as `message_timeout_ms`.
        cipher_list: The TLS 1.2 ciphers accepted, in OpenSSL's syntax
            (`"ECDHE-RSA-AES256-GCM-SHA384:AES256-SHA256"`). Whoever
            connects and shares none fails the handshake; a list OpenSSL
            does not accept is a `ConfigurationError` of
            `Listener(options)`. None, the default: those of Mozilla's
            "intermediate" configuration for servers (ECDHE and DHE with
            AES-GCM or ChaCha20-Poly1305). The suites of TLS 1.3 are
            another setting, `cipher_suites`. From 1.2.0 on, as
            `message_timeout_ms`.
        cipher_suites: The TLS 1.3 cipher suites accepted, in OpenSSL's
            syntax (`"TLS_AES_256_GCM_SHA384"`). None, the default:
            `TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256`.
            From 1.2.0 on, as `message_timeout_ms`.
        max_message_size: The largest message accepted, in bytes. 0: the
            default, 16 MiB.
        max_depth: The deepest nesting accepted. 0: the default, 64 levels.
            At most 128: more is taken as 128.
        naming: How the responses are written in JSON and XML, how strictly
            the requests are read, and which products' names are understood
            (`Naming`). None: the forms of the standard, KMIP's names only.
        hand_over_unreadable: Whether the program is told of a request over
            HTTPS whose JSON or XML cannot be read. False, the default: it is
            not, and whoever sent it is answered `400 Bad Request`. True:
            `Connection.receive` raises `InvalidResponse`, as it does without
            HTTPS, and the connection goes on: the program answers with
            `Connection.reply`, which writes in the encoding of the request
            (`Connection.encoding`), and receives again. From 1.5.0 on.
        server_names: The names of the servers accepted, host names or IP
            addresses: only one whose certificate is for any of them is, as a
            client looks for the name of its server (in the *Subject Alternative
            Name*, or in the *Common Name* of a certificate that has no host name
            there). The rest fail the handshake, although a CA of these options
            signed their certificate. Empty, the default: every certificate of
            those CAs is accepted, which is enough only if they sign nothing but
            the certificates of the servers. From 1.6.0 on.
        crl_file: A PEM file with the certificate revocation lists (CRL) that
            the certificate of whoever connects, and every one of its chain, is
            looked for in, as `ConnectOptions.crl_file` says for a client. It is
            read again for each connection, and the CAs with it. WHILE IT CANNOT
            BE USED, OR ITS *Next Update* HAS PASSED, NOBODY IS ACCEPTED: each
            handshake fails, and says why. None, the default: nothing is
            checked. From 1.6.0 on.
        crl_files: More files like it, each read again as it is: the lists of
            all of them count. From 1.6.0 on.
        crl_pem: The same lists as those of `crl_file`, in memory: they are those
            of the listener while it lives. With both, every list counts. From
            1.6.0 on.
        max_handshakes: How many servers may be between connecting and the end of
            their TLS handshake at once: those of `Listener.accept`, and each
            `Incoming` until its handshake ends or it is closed. Who connects past
            it is closed at once. 0: the default, 64. From 1.6.0 on.
        max_handshakes_per_address: How many of them may come from one address, or
            from one network of 64 bits of IPv6. Behind a balancer or a NAT every
            server may come from the same: raise it there. 0: the default, 16.
            From 1.6.0 on.
        max_message_items: The most items a request may have, counting each
            structure and each field. 0: the default, 262,144, or one for each 64
            bytes of `max_message_size` if that is more. From 1.6.0 on.
    """

    address: str
    certificate_file: str | os.PathLike[str] | None = None
    key_file: str | os.PathLike[str] | None = None
    certificate_pem: bytes | None = None
    key_pem: bytes | None = field(default=None, repr=False)
    pkcs12: bytes | None = field(default=None, repr=False)
    pkcs12_password: str | None = field(default=None, repr=False)
    key_passphrase: str | None = field(default=None, repr=False)
    ca_file: str | os.PathLike[str] | None = None
    ca_files: Sequence[str | os.PathLike[str]] = field(default_factory=tuple)
    ca_pem: bytes | None = None
    insecure_accept_anyone: bool = False
    encoding: int = 0
    https: bool = False
    https_path: str | None = None
    timeout_ms: int | None = None
    accept_timeout_ms: int | None = None
    handshake_timeout_ms: int | None = None
    minimum_tls_version: int = 0
    cipher_list: str | None = None
    cipher_suites: str | None = None
    max_message_size: int = 0
    max_depth: int = 0
    naming: Naming | None = None
    message_timeout_ms: int | None = None
    hand_over_unreadable: bool = False
    server_names: Sequence[str] = field(default_factory=tuple)
    crl_file: str | os.PathLike[str] | None = None
    crl_files: Sequence[str | os.PathLike[str]] = field(default_factory=tuple)
    crl_pem: bytes | None = None
    max_handshakes: int = 0
    max_handshakes_per_address: int = 0
    max_message_items: int = 0

    @property
    def verifies_clients(self) -> bool:
        """Whether a listener with these options asks whoever connects for a
        certificate that its authorities sign: true unless
        `insecure_accept_anyone` is set. For a program that takes its options
        from elsewhere and must not start open to anyone. From 1.4.0 on."""
        return not self.insecure_accept_anyone

    def __repr__(self) -> str:
        shown = []
        for each in fields(self):
            value = getattr(self, each.name)
            if each.name == "https_path" and isinstance(value, str):
                value = value.split("?")[0]  # a query may have a token
            if each.repr:
                shown.append(f"{each.name}={value!r}")
        return f"{type(self).__qualname__}({', '.join(shown)})"


def _listener_options(options: ListenerOptions, keep: _convert.Keep) -> Any:
    from .client import _path, _paths

    if not isinstance(options, ListenerOptions):
        raise TypeError(f"expected ListenerOptions, not {type(options).__name__}")
    c = _ffi.kmip_listener_options()
    c.size = sizeof(_ffi.kmip_listener_options)
    c.address = keep.text(options.address, "ListenerOptions.address")
    for name in ("certificate_file", "key_file", "ca_file", "crl_file"):
        setattr(c, name, _path(getattr(options, name), keep, f"ListenerOptions.{name}"))
    c.ca_files = _paths(options.ca_files, keep, "ListenerOptions.ca_files")
    c.crl_files = _paths(options.crl_files, keep, "ListenerOptions.crl_files")
    what = "ListenerOptions.server_names"
    names = [keep.text(name, what) for name in _convert._sequence(options.server_names, what)]
    if names:
        c.server_names.items = keep.array(c_char_p, names)
        c.server_names.count = len(names)
    for name, secret in (
        ("certificate_pem", False),
        ("key_pem", True),
        ("pkcs12", True),
        ("ca_pem", False),
        ("crl_pem", False),
    ):
        value = getattr(options, name)
        if value is not None:
            setattr(c, name, keep.data(value, secret, f"ListenerOptions.{name}"))
    for name in (
        "pkcs12_password",
        "key_passphrase",
        "https_path",
        "cipher_list",
        "cipher_suites",
    ):
        value = getattr(options, name)
        if value is not None:
            setattr(c, name, keep.text(value, f"ListenerOptions.{name}"))
    for name in (
        "insecure_accept_anyone",
        "encoding",
        "https",
        "minimum_tls_version",
        "max_message_size",
        "max_depth",
        "max_handshakes",
        "max_handshakes_per_address",
        "max_message_items",
    ):
        set_field(c, name, getattr(options, name), f"ListenerOptions.{name}")
    for name in ("timeout_ms", "handshake_timeout_ms", "message_timeout_ms"):
        setattr(c, name, limit(getattr(options, name), f"ListenerOptions.{name}"))
    if options.accept_timeout_ms == 0:
        c.accept_timeout_ms = -(2**63)  # KMIP_NO_WAIT
    elif options.accept_timeout_ms is not None:
        set_field(
            c, "accept_timeout_ms", options.accept_timeout_ms, "ListenerOptions.accept_timeout_ms"
        )
    if options.hand_over_unreadable:
        set_field(c, "hand_over_unreadable", True, "ListenerOptions.hand_over_unreadable")
    if options.naming is not None:
        if not isinstance(options.naming, Naming):
            kind = type(options.naming).__name__
            raise TypeError(f"ListenerOptions.naming is a Naming, not {kind}")
        naming = options.naming._c(keep.alive)
        keep.alive.append(naming)
        c.naming = pointer(naming)
    return c


class Connection(Uncopied):
    """A server that connected to a `Listener`. Several threads may use it,
    one call at a time; a handler cannot serve with it while it serves
    (`RuntimeError`), but it can close it."""

    _life: Life
    _finalizer: weakref.finalize[..., Any]
    _listener: Listener

    def __init__(self) -> None:
        raise TypeError("a Connection is made with Listener.accept()")

    @classmethod
    def _own(cls, handle: int, listener: Listener) -> Connection:
        connection = cls.__new__(cls)
        connection._life = Life(
            handle, _lib().kmip_connection_free, "connection", one_at_a_time=True
        )
        connection._finalizer = weakref.finalize(connection, connection._life.finalize)
        connection._listener = listener
        # Read once, now: `serve` has the connection for as long as it lasts.
        _ = connection.peer, connection.peer_certificate
        return connection

    @cached_property
    def peer(self) -> str | None:
        """The address of the server (`"192.0.2.1:40312"`), if it can be known.
        This and `peer_certificate` answer in any thread, in a handler too,
        and also once the connection is closed."""
        with self._life.call() as handle:
            return _take_string(_lib().kmip_connection_peer(handle))

    @cached_property
    def peer_certificate(self) -> bytes | None:
        """The certificate the server presented, in DER, or None."""
        out = _new_buffer()
        with self._life.call() as handle:
            _lib().kmip_connection_peer_certificate(handle, byref(out))
        found = _take_buffer(out)
        return found or None

    @property
    def encoding(self) -> Encoding:
        """The encoding of the last request that was received, or that could
        not be read: the one its response goes in. Over HTTPS each request
        chooses it, and it is TTLV before the first; without HTTPS it is that
        of the listener's options. It answers in any thread, in a handler too,
        until the connection is closed. From 1.5.0 on."""
        lib = _library.lib()
        return Encoding(self._life.peek(lib.kmip_connection_encoding))

    def serve(self, handler: Handler) -> ServeEnd:
        """Answers what the server sends until it closes the connection or
        gives the roles back: which, is returned.

        With `ListenerOptions.hand_over_unreadable`, a request over HTTPS that
        cannot be read ends it with `InvalidResponse`, unanswered: the
        connection goes on, `reply` answers it, and this can be called again.

        Raises `ConnectionFailure`, with `closed_here`, if this program
        closes the connection (`close`), and `TimeoutFailure` if a message
        takes longer than `ListenerOptions.message_timeout_ms`."""
        try:
            with self._life.call() as handle:
                return _serve_with(
                    handler,
                    lambda c, how, error: _lib().kmip_connection_serve(handle, c, how, error),
                )
        finally:
            if self._life.closed:  # by a method of the handler, perhaps
                self.close()

    def receive(self) -> bytes | None:
        """Waits for the next request message of the server, for a program that
        answers them one by one instead of with `serve`: with `respond` and
        `reply`. In TTLV whatever the encoding of the connection; None if the
        server closed the connection. The times and the limits are those of
        the listener's options. After an exception the connection is of no
        more use, but for a request that cannot be read with
        `ListenerOptions.hand_over_unreadable`: `reply` answers that one. Over
        HTTPS, one whose head cannot be read, or that is too large, is answered
        `400 Bad Request` or `413 Content Too Large` before this raises
        `HttpError`, and the next call gives None. From 1.5.0 on."""
        lib = _library.lib()
        request = _new_buffer()
        error = c_void_p()
        with self._life.call() as handle:
            status = lib.kmip_connection_receive(handle, byref(request), byref(error))
        check(status, error)
        return _take_buffer(request) if request.data else None

    def reply(self, response: bytes) -> None:
        """Sends the response to the request `receive` gave, in TTLV: it is
        written in the encoding of the connection. What `respond` says of the
        roles is for the program to follow. From 1.5.0 on."""
        lib = _library.lib()
        keep = _convert.Keep()
        error = c_void_p()
        try:
            given = keep.data(response, True, "response")
            with self._life.call() as handle:
                status = lib.kmip_connection_reply(handle, given, byref(error))
        finally:
            keep.wipe()
        check(status, error)

    @property
    def closed(self) -> bool:
        """Whether `close` was called. From 1.3.0 on."""
        return self._life.closed

    def close(self) -> None:
        """Closes the connection. A `serve` in another thread, whatever it
        waits for, raises `ConnectionFailure` at once, or as soon as the
        handler's method it is in returns, and this waits for that. A method
        of the handler may call it for its own connection: it returns at
        once, and `serve` raises when that method has returned."""
        if self._life.end_inside(lambda h: _lib().kmip_connection_close(h)):
            return
        self._life.while_open(lambda h: _lib().kmip_connection_close(h))
        self._life.close()
        self._finalizer.detach()

    def __enter__(self) -> Connection:
        return self

    def __exit__(self, *exception: object) -> None:
        self.close()


class Incoming(Uncopied):
    """A server that connected to a `Listener`, before the TLS handshake
    (`Listener.incoming`). Any thread may make the handshake, not only the one
    that accepted it. From 1.4.0 on."""

    peer: str | None
    """The address of the server (`"192.0.2.1:40312"`), if it can be known. It
    answers also once this is closed."""
    _life: Life
    _finalizer: weakref.finalize[..., Any]
    _listener: Listener

    def __init__(self) -> None:
        raise TypeError("an Incoming is made with Listener.incoming()")

    @classmethod
    def _own(cls, handle: int, listener: Listener) -> Incoming:
        incoming = cls.__new__(cls)
        incoming._life = Life(handle, _lib().kmip_incoming_free, "incoming connection")
        incoming._finalizer = weakref.finalize(incoming, incoming._life.finalize)
        incoming._listener = listener
        incoming.peer = _take_string(_lib().kmip_incoming_peer(handle))
        return incoming

    def fileno(self) -> int:
        """The socket of the connection, for an option of it that the listener
        has no setting for: a file descriptor or, on Windows, a `SOCKET`. It
        stays the library's: do not close, read nor write it, and do not use it
        once this is closed or has made the handshake.
        `socket.socket(fileno=socket.dup(incoming.fileno()))` has the methods for
        its options. From 1.6.0 on."""
        with self._life.call() as handle:
            number: int = _library.lib().kmip_incoming_socket(handle)
        return number

    def read_exactly(self, length: int) -> bytes:
        """The next `length` bytes of what comes before the TLS handshake: the
        header by which a balancer tells who connected (the PROXY protocol).
        It takes that many from the connection, and none beyond. Call it as
        many times as the header needs, and ask for no byte that is not of it:
        ONE BYTE TOO MANY AND THE HANDSHAKE FAILS. A length that comes in the
        header is of whoever sent it: put a bound on it first.

        The first of these reads starts the time of the handshake
        (`ListenerOptions.handshake_timeout_ms`), which is for all of them and
        the handshake together. For one thread at a time; `close` in another
        waits for the read. From 1.5.0 on.

        Raises `TimeoutFailure` if the bytes do not come in time and
        `ConnectionFailure` if the other end closes the connection before:
        after either the connection is of no use. `ClosedError` if this is
        closed."""
        lib = _library.lib()
        size = _convert._number(length, c_size_t, "length")
        data = create_string_buffer(length)
        error = c_void_p()
        with self._life.call() as handle:
            status = lib.kmip_incoming_read_exactly(handle, data, size, byref(error))
        check(status, error)
        return data.raw

    def handshake(self) -> Connection:
        """Makes the TLS handshake, within `ListenerOptions.handshake_timeout_ms`;
        the listener may be closed meanwhile. This is closed from then on,
        whether it fails or not.

        Raises `TlsError` if the server is not accepted, or not in time, and
        `ClosedError` if this is closed."""
        error = c_void_p()
        with received(_lib().kmip_connection_free) as connection:
            # All that can fail comes before the handle is taken: from then on only the
            # library frees it.
            lib, out, failure = _lib(), byref(connection), byref(error)
            handle = self._life.take()
            if handle is None:
                raise ClosedError("the incoming connection is closed")
            status = lib.kmip_incoming_handshake(handle, out, failure)
            self._finalizer.detach()
            check(status, error)
            return Connection._own(taken(connection), self._listener)

    @property
    def closed(self) -> bool:
        """Whether it was closed, or its handshake made."""
        return self._life.closed

    def close(self) -> None:
        """Closes the connection if its handshake was not made; nothing
        otherwise."""
        self._life.close()
        self._finalizer.detach()

    def __enter__(self) -> Incoming:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class Listener(Uncopied):
    """A port servers connect to. Several threads may use it at once.

    `accept` waits for `ListenerOptions.accept_timeout_ms` (5 minutes unless
    told otherwise) and then raises `TimeoutFailure`: nothing is wrong, and a
    loop that serves accepts again. So it does after a `TlsError`: who connected
    is not accepted, or did not finish its handshake in time, which anybody who
    reaches the port can cause, and the listener is still usable. `close`, from
    any thread, interrupts an
    `accept` that waits within a few milliseconds: it raises
    `ListenerClosed`, and so does every `accept` after it, which is where
    such a loop ends. What fails in `Connection.serve` is that connection, not
    the listener::

        while True:
            try:
                connection = listener.accept()
            except kmipkit.TimeoutFailure:
                continue  # nobody connected in the accept timeout: accept again
            except kmipkit.TlsError as error:
                print("not accepted:", error)
                continue  # of that connection: the listener goes on
            except kmipkit.ListenerClosed:
                break  # another thread closed it: the end
            with connection:
                try:
                    connection.serve(handler)
                except kmipkit.KmipError as error:
                    print("a connection failed:", error)
    """

    def __init__(self, options: ListenerOptions) -> None:
        keep = _convert.Keep()
        error = c_void_p()
        with received(_lib().kmip_listener_free) as handle:
            try:
                c = _listener_options(options, keep)
                status = _lib().kmip_listener_bind(byref(c), byref(handle), byref(error))
            finally:
                keep.wipe()
            check(status, error)
            self._life = Life(taken(handle), _lib().kmip_listener_free, "listener")
        with self._life.call() as listening:
            self._port: int = _lib().kmip_listener_port(listening)
            self._address = _take_string(_lib().kmip_listener_address(listening))
        self._finalizer = weakref.finalize(self, self._life.finalize)

    @property
    def port(self) -> int:
        """The port it listens at (useful when the address asked for port 0).
        Also after it is closed."""
        return self._port

    @property
    def address(self) -> str | None:
        """The whole address it listens at (`"127.0.0.1:5697"`), with the port
        the system chose if the options asked for port 0. Also after it is
        closed. From 1.4.0 on."""
        return self._address

    def accept(self) -> Connection:
        """Waits for a server to connect and does the TLS handshake with it. The
        handshakes of several go on beside each other, and the first that ends is
        the one given: a server that connects and says nothing holds no other
        (from 1.6.0 on).

        Raises `TimeoutFailure` if no server connected within
        `ListenerOptions.accept_timeout_ms` (5 minutes by default), and
        `TlsError` if a server is not accepted, or does not finish its handshake
        within `ListenerOptions.handshake_timeout_ms`. After either the
        listener is still usable: accept again. Raises `ListenerClosed` once
        the listener is closed, before or while this waits: the end of
        accepting."""
        # Called here, and not only named: `_names.py` is made from the calls.
        with self._next(
            lambda *given: _lib().kmip_listener_accept(*given), _lib().kmip_connection_free
        ) as connection:
            return Connection._own(taken(connection), self)

    def incoming(self) -> Incoming:
        """Waits for a server to connect, as `accept` does, and gives it
        before the TLS handshake: look at who connected (`Incoming.peer`) and
        make the handshake (`Incoming.handshake`) in a thread of the
        connection's own. From 1.4.0 on."""
        lib = _library.lib()
        with self._next(
            lambda *given: _lib().kmip_listener_incoming(*given), lib.kmip_incoming_free
        ) as incoming:
            return Incoming._own(taken(incoming), self)

    @contextlib.contextmanager
    def _next(self, accept: Any, free: Callable[[int], None]) -> Iterator[c_void_p]:
        error = c_void_p()
        with received(free) as out:
            try:
                with self._life.call() as handle:
                    status = accept(handle, byref(out), byref(error))
            except ValueError:
                # The only ValueError here is the ClosedError of a closed listener.
                raise _closed() from None
            check(status, error)
            yield out

    @property
    def closed(self) -> bool:
        """Whether `close` was called. From 1.3.0 on."""
        return self._life.closed

    def close(self) -> None:
        """Stops listening: an `accept` that waits, in any thread, is
        interrupted within a few milliseconds (it raises `ListenerClosed`),
        this waits for it to return, and the port is released. Every
        `accept` after it raises the same. The connections already accepted
        are not touched. Closing twice does nothing."""
        try:
            with self._life.call() as handle:
                # Interrupts the accepts in progress, so that closing, which
                # waits for them, does not wait long.
                _lib().kmip_listener_close(handle)
        except ValueError:
            pass  # closed already, or being closed
        self._life.close()
        self._finalizer.detach()

    def __enter__(self) -> Listener:
        return self

    def __exit__(self, *exception: object) -> None:
        self.close()


def _closed() -> ListenerClosed:
    """What an accept on a closed listener raises, as the library says it."""
    from .constants import Status

    return ListenerClosed(
        LIBRARY_PREFIX + "the listener was closed",
        kind=Status.LISTENER_CLOSED,
        hint="the listener was closed (`Listener.close`): stop accepting. "
        "To accept again, bind a new listener.",
        nothing_was_sent=True,
    )


__all__ = [
    "Connection",
    "Handler",
    "Incoming",
    "Listener",
    "ListenerOptions",
    "Refusal",
    "respond",
]
