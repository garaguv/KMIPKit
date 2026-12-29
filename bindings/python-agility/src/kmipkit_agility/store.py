"""The store: policies kept outside the program, read again while it runs."""

from __future__ import annotations

import contextlib
import dataclasses
import os
import threading
from collections.abc import Callable, Iterator, Sequence
from ctypes import addressof, byref, c_char_p, c_void_p, sizeof
from dataclasses import KW_ONLY, dataclass
from datetime import timedelta
from enum import IntEnum
from typing import Any

from kmipkit import Client, Item, Options
from kmipkit._convert import Keep
from kmipkit.client import options_to_c, reason_of
from kmipkit.constants import Tag, Version

from . import _ffi
from ._ffi import lib
from ._owned import Called, Listening, Owned, called, encoded, expect, known, made, tell, whole
from ._owned import c_text as _c
from ._owned import ms as _ms
from .errors import INVALID_ARGUMENT, AgilityError, check
from .guard import Guard, Mode, _text
from .policy import Policy, TrustedKey, keys_array, signers

#: The shortest interval of a store or a central server: one above zero and under
#: it is it.
SHORTEST_INTERVAL = timedelta(milliseconds=10)
#: The shortest and the longest wait of a store before it opens a lost connection to
#: a central server again, unless told otherwise.
DEFAULT_RECONNECT = (timedelta(seconds=1), timedelta(minutes=5))


@dataclass(frozen=True)
class Connection:
    """How a store reaches a KMS or a central server: always mutual TLS, in
    TTLV, to `host` on `port` (0 is 5696), with the program's
    `certificate_file` and `key_file`, both required. `ca_file`: the
    authority that signed the server's certificate (None: the system's);
    `version` None is the library's default; `profile` is the server
    profile's product and, if it has one, version (docs/profiles.md);
    `timeout`: how long a request may take (None: 30 seconds).

    For any other connection (HTTPS, JSON, XML, a certificate from memory or
    in PKCS#12, a user name and a password...), the `kmipkit.Options` of a
    client are given in its place."""

    host: str
    _: KW_ONLY
    certificate_file: str | os.PathLike[str]
    key_file: str | os.PathLike[str]
    port: int = 5696
    ca_file: str | os.PathLike[str] | None = None
    version: Version | None = None
    profile: tuple[str, str | None] | None = None
    timeout: timedelta | None = None

    def __post_init__(self) -> None:
        if self.certificate_file is None or self.key_file is None:
            raise ValueError(
                "a Connection needs certificate_file and key_file: every connection is mutual TLS"
            )
        if isinstance(self.port, bool) or not isinstance(self.port, int):
            raise TypeError(f"port is a whole number, not {type(self.port).__name__}")
        if not 0 <= self.port <= 65535:
            raise ValueError(f"port must be from 0 to 65535, not {self.port}")

    def _c(self) -> _ffi.Connection:
        product, version = self.profile if self.profile is not None else (None, None)
        return _ffi.Connection(
            size=sizeof(_ffi.Connection),
            host=_c(self.host),
            port=self.port,
            ca_file=_c(self.ca_file),
            certificate_file=_c(self.certificate_file),
            key_file=_c(self.key_file),
            version=0 if self.version is None else whole(self.version, "version"),
            profile_product=_c(product),
            profile_version=_c(version),
            timeout_ms=_ms(self.timeout),
        )


#: What says a connection: itself, or a function called for each connection the
#: store opens, which gives the one of that moment. For a password, a certificate
#: in memory or a host that changes while the store lives.
#:
#: The function runs on the thread that opens the connection: the program's
#: (`refresh()`, the first `guard()`) or the store's, maybe two at once. If it
#: raises, the store does not connect, and says why with the text of the exception,
#: in its error and in the logs: it must hold no password. The store waits for it,
#: also to close: give a limit to what it waits for. Inside it, its store cannot be
#: read nor closed (`AgilityError` with `INVALID_ARGUMENT`). From 1.5.0 on.
#:
#: From 1.6.0 on it may give a `kmipkit.Client`, connected already: any, also one
#: over a transport of the program (`Client.over`), with its trace, its request hook
#: and its credentials. The client is the store's from then on, which closes it: it
#: has to be a new one each time, and to the program it is closed. For a central
#: server it is one that `Client.serve` would take: not over HTTPS, nor with a
#: connection for each request. `Options` with a trace or a request hook are such a
#: function: a client is made of them each time.
Reached = Connection | Options | Callable[[], Connection | Options | Client]


#: Whether this thread is in a function that gives a connection: `now`.
_asking = threading.local()


def _ask(number: int | None, connecting: int) -> None:
    """Answers the library, which is about to connect."""
    try:
        function = called(number)
        if function is None or function.call is None:
            return  # No answer is no connection.
        _asking.now, outer = True, getattr(_asking, "now", False)
        try:
            with function.running():
                connection: Any = function.call()
        finally:
            _asking.now = outer
        if isinstance(connection, Options) and _is_of_a_client(connection):
            connection = Client(connection)
        if isinstance(connection, Client):
            connection._relay(
                lambda relay: check(
                    lambda error: lib().kmip_agility_connecting_relay(connecting, relay, error)
                )
            )
            return
        with _described(connection) as given:
            check(lambda error: lib().kmip_agility_connecting_use(connecting, given, error))
    except BaseException as error:
        # Nothing may cross back into C.
        why = b"the function that gives the connection failed: " + reason_of(error)
        lib().kmip_agility_connecting_fail(connecting, why, None)
        if not isinstance(error, Exception):
            raise


#: The function every source and store gives the library, alive as long as the module.
_ASK = _ffi.ConnectFunction(_ask)


def _is_of_a_client(options: Options) -> bool:
    """Whether they have what only a client of the core calls."""
    return options.trace is not None or options.request_hook is not None


@contextlib.contextmanager
def _reached(connection: Reached) -> Iterator[tuple[Any, Called | None]]:
    """The `kmip_agility_connection` of `connection`, which lives until the end
    of the block, and the function to keep while the library may call it."""
    if isinstance(connection, Options) and _is_of_a_client(connection):
        options = connection
        connection = lambda: options  # noqa: E731 - a function that gives them each time
    if isinstance(connection, (Connection, Options)) or not callable(connection):
        with _described(connection) as given:
            yield given, None
        return
    function = Called(connection, threading.local())
    c = _ffi.Connection(size=sizeof(_ffi.Connection), connect=_ASK, connect_user=function.number)
    yield byref(c), function


@contextlib.contextmanager
def _described(connection: Connection | Options) -> Iterator[Any]:
    """The same of one that is not a function."""
    if isinstance(connection, Connection):
        yield byref(connection._c())
        return
    if not isinstance(connection, Options):
        raise TypeError(f"expected Connection or Options, not {type(connection).__name__}")
    keep = Keep()
    try:
        given = _ffi.Connection(size=sizeof(_ffi.Connection))
        if connection.credentials:
            # Items of the other library: this one takes them in TTLV.
            array = encoded(Item.structure(Tag.AUTHENTICATION, *connection.credentials))
            keep.secrets.append(array)
            given.credentials = _ffi.Bytes(addressof(array), len(array))
            connection = dataclasses.replace(connection, credentials=())
        options, _ = options_to_c(connection, keep)
        given.options = addressof(options)
        yield byref(given)
    finally:
        keep.wipe()


def load_profile(path: str | os.PathLike[str]) -> None:
    """Loads the server profile in the file at `path`
    (docs/profiles/format.md) into the agility library, so that a
    `Connection` may name it, as the core's `Profile.load` loads it into the
    core's: each library has its own profiles, and a program that needs one
    in both loads it in both. `AgilityError` with `INVALID_ARGUMENT` says
    why it is refused."""
    check(lambda error: lib().kmip_agility_profile_load_file(_c(path), error))


def load_profile_text(text: str) -> None:
    """Loads a server profile from its text, as `load_profile` does from a file."""
    check(lambda error: lib().kmip_agility_profile_load_text(_c(text), error))


def load_vendor(path: str | os.PathLike[str]) -> None:
    """Loads what a vendor's product adds to KMIP from the file at `path`, a
    `vendor.yaml` (vendors/README.md), into the agility library, so that the
    `vendors` of the `Options` of a store may name it, as `kmipkit.load_vendor`
    loads it into the core's: each library has its own, and a program that needs
    one in both loads it in both. `AgilityError` with `INVALID_ARGUMENT` says all
    that is wrong with it. From 1.6.0 on."""
    check(lambda error: lib().kmip_agility_vendor_load_file(_c(path), error))


def load_vendor_text(text: str) -> None:
    """Loads it from the text of a `vendor.yaml`, as `load_vendor` does from a file."""
    check(lambda error: lib().kmip_agility_vendor_load_text(_c(text), error))


class Source(Owned):
    """Where a store reads its policies. A store takes it: it is used once."""

    #: The function that gives its connections, which its store keeps.
    _asked: Called | None

    def __init__(self) -> None:
        raise TypeError("a Source is made with Source.folder(), kmip() or central()")

    @classmethod
    def _own(cls, handle: int, asked: Called | None = None) -> Source:
        source = cls.__new__(cls)
        source._asked = asked
        Owned.__init__(source, handle, "kmip_agility_source_free")
        return source

    @classmethod
    def folder(cls, path: str | os.PathLike[str]) -> Source:
        """Every `*.yaml` / `*.yml` file of the folder `path`, one policy each."""
        return cls._own(made(lib().kmip_agility_source_folder, _c(path)))

    @classmethod
    def kmip(cls, connection: Reached, names: Sequence[str]) -> Source:
        """The policies `names`, kept as Opaque Objects of that name in a KMS.
        `connection` may be a function that gives it each time
        (docs/python/agility.md)."""
        texts = [_c(name) for name in names]
        array = (c_char_p * len(texts))(*texts)
        with _reached(connection) as (kms, asked):
            return cls._own(made(lib().kmip_agility_source_kmip, kms, array, len(texts)), asked)

    @classmethod
    def central(cls, connection: Reached) -> Source:
        """The policies a central server gives this program's certificate,
        pushed to it as they change (docs/agility/central-server.md).
        `connection` may be a function that gives it each time
        (docs/python/agility.md)."""
        with _reached(connection) as (server, asked):
            return cls._own(made(lib().kmip_agility_source_central, server), asked)


class Unavailable(IntEnum):
    """What a store does while a policy cannot be had."""

    #: Keep the last valid one in force (the default).
    KEEP_LAST = 0
    #: Refuse every request of its guards until it can be had.
    REFUSE = 1


class ChangeKind(IntEnum):
    """What happened to a policy of a store."""

    #: A new version was read, checked whole and put in force.
    APPLIED = 1
    #: A new version is invalid, or below the floor: the previous one stays.
    INVALID = 2
    #: The policy cannot be had, or the serial of its new version cannot be written.
    UNAVAILABLE = 3
    #: It can be had again, unchanged.
    AVAILABLE = 4
    #: A new version says `deprecated: true`: it is no longer applied.
    DEPRECATED = 5
    #: The source no longer gives it, and it is no longer applied.
    WITHDRAWN = 6
    #: The source no longer gives it, and it stays in force: with signatures,
    #: or because another needs it.
    KEPT = 7


@dataclass(frozen=True)
class Change:
    """What happened to the policy `policy` of a store, and why."""

    #: Its name; empty for a file of the folder that does not say it.
    policy: str
    #: A number for a kind of a later library.
    kind: ChangeKind | int
    message: str


@dataclass(frozen=True)
class Stored:
    """A policy of a store, and the fingerprint of the text it was read from."""

    policy: Policy
    fingerprint: str


def _change(change: _ffi.Change) -> Change:
    return Change(
        _text(change.policy),
        known(ChangeKind, change.kind),
        _text(change.message),
    )


def _told(number: int | None, pointer: Any) -> None:
    tell(
        number,
        lambda: _change(pointer.contents),
        "a listener of changes failed; the store goes on",
    )


#: The function every store gives the library, alive as long as the module.
_TOLD = _ffi.ChangeListener(_told)


class Store(Owned):
    """The policies of a source, read by the first `guard()` and again on
    `refresh()`, every `every`, or as a central server pushes them, each
    checked whole before it is put in force; its guards follow it, and keep
    it alive. Its methods may be called from any thread. Close it when done:
    one whose listener refers to it, and its thread, would otherwise last
    until the garbage collector finds them.

        with Store(Source.folder("policies")) as store, store.guard(Mode.ENFORCE) as guard:
            ...
    """

    def __init__(
        self,
        source: Source,
        *,
        every: timedelta | None = None,
        floor: Policy | None = None,
        signed_by: Sequence[TrustedKey] | None = None,
        reconnect: tuple[timedelta, timedelta] | None = None,
        remember_serials: str | os.PathLike[str] | None = None,
        when_unavailable: Unavailable = Unavailable.KEEP_LAST,
    ) -> None:
        """A store of `source`, which it takes, even if this fails.

        `every`: how often it reads, on a thread of its own (at least 10 ms;
        None or zero: never, the program calls `refresh`; a central source
        is pushed to). `floor`: what no version may be weaker than.
        `signed_by`: the keys every policy must be signed by (None: no signature
        is asked for; an empty list is a `ValueError`). `reconnect`:
        the shortest and longest wait before connecting again to a central
        server (1 second and 5 minutes). `remember_serials`: with
        `signed_by`, a file (JSON) where the highest serial of each policy
        is kept, so that none goes down across restarts; from 1.6.0 on the
        processes of one program may give the same file; two programs, two files.
        `when_unavailable`: what it does while a policy cannot be had.

        Nothing is read yet: the first `guard()` raises `AgilityError` with
        `UNAVAILABLE` if the source cannot give its policies."""
        expect(Source, source, "source")
        self._listening = Listening()
        # Whether this thread is in a function that gives one of its connections.
        self._connecting = threading.local()
        # Kept as long as the library may call them.
        self._asked = source._asked
        self._checks: dict[str, Called] = {}
        self._changing = threading.Lock()
        if self._asked is not None:
            self._asked.inside = self._connecting
        # Closing the source does nothing once the library has it.
        with source:
            if floor is not None:
                expect(Policy, floor, "floor")
            shortest, longest = reconnect if reconnect is not None else (None, None)
            options = _ffi.StoreOptions(
                size=sizeof(_ffi.StoreOptions),
                every_ms=_ms(every),
                reconnect_shortest_ms=_ms(shortest),
                reconnect_longest_ms=_ms(longest),
                remember_serials=_c(remember_serials),
                when_unavailable=whole(when_unavailable, "when_unavailable"),
            )
            super().__init__(
                self._made(source, options, floor, signed_by), "kmip_agility_store_free"
            )

    @staticmethod
    def _made(
        source: Source,
        options: _ffi.StoreOptions,
        floor: Policy | None,
        signed_by: Sequence[TrustedKey] | None,
    ) -> int | None:
        with (
            keys_array(signers(signed_by)) as (options.signed_by, options.signed_by_count),
            contextlib.nullcontext() if floor is None else floor._use() as options.floor,
        ):
            handle = source._give_away()
            out = c_void_p()
            check(
                lambda error: lib().kmip_agility_store_new(
                    handle, byref(options), byref(out), error
                )
            )
            return out.value

    def guard(self, mode: Mode) -> Guard:
        """A guard of every policy of the store, in `mode`, which follows it."""
        number = whole(mode, "mode")
        with self._use() as handle:
            return Guard._of(made(lib().kmip_agility_store_guard, handle, number), self)

    def policies(self) -> list[Stored]:
        """Every policy it holds, with its fingerprint: copies, for the caller to close."""
        with self._use() as handle:
            stored = c_void_p(made(lib().kmip_agility_store_policies, handle))
        try:
            return [
                Stored(
                    Policy._copy(lib().kmip_agility_stored_policy(stored, index)),
                    lib().kmip_agility_stored_fingerprint(stored, index).decode("utf-8"),
                )
                for index in range(lib().kmip_agility_stored_count(stored))
            ]
        finally:
            lib().kmip_agility_stored_free(stored)

    def refresh(self) -> list[Change]:
        """Reads the source now, as it does every `every`: what changed."""
        with self._use() as handle:
            changes = c_void_p(made(lib().kmip_agility_store_refresh, handle))
        try:
            return [
                _change(lib().kmip_agility_changes_at(changes, index).contents)
                for index in range(lib().kmip_agility_changes_count(changes))
            ]
        finally:
            lib().kmip_agility_changes_free(changes)

    def check_with(self, name: str, connection: Reached) -> None:
        """Lets a central server ask whether the KMS of `connection` can make
        the keys of a policy (`CentralServer.check`). The store opens the
        connection for each check; the server is told `name`, what the KMS
        says it is and what it can do. The same name again replaces it. Only
        a store of `Source.central` is ever asked. `connection` may be a
        function that gives it each time: to replace it waits for a call of it
        in progress, so it cannot be done inside one."""
        given = _c(name)
        with _reached(connection) as (kms, asked), self._use() as handle:
            if asked is not None:
                asked.inside = self._connecting
            # The library refuses it too, but the lock may be of a thread that
            # waits there for this function to end.
            if getattr(_asking, "now", False):
                raise AgilityError(
                    INVALID_ARGUMENT,
                    "kmipkit-agility: a function that gives a connection cannot register one",
                )
            # One at a time: the function kept is the one the library has.
            with self._changing:
                check(lambda error: lib().kmip_agility_store_check_with(handle, given, kms, error))
                if asked is not None:
                    self._checks[name] = asked
                else:
                    self._checks.pop(name, None)

    def on_change(self, listener: Callable[[Change], None] | None) -> None:
        """Calls `listener(change)` with every change from now on, on the
        store's thread (or the one that calls `refresh`); None stops it, and
        once that returns it is called no more. What it raises is logged. It
        may use its store (a refresh tells its changes on the same thread) and
        close it, but not change any listener, its own or another's
        (`AgilityError` with `INVALID_ARGUMENT`)."""

        def give(number: int) -> None:
            with self._use() as handle:
                check(
                    lambda error: lib().kmip_agility_store_on_change(handle, _TOLD, number, error)
                )

        self._listening.set(listener, give)

    def close(self) -> None:
        """Stops it and frees it, once the calls in progress on it end; its
        listener is called no more. Its guards keep the policies they had.
        From inside its listener, from 1.5.0 on, nothing is waited for. From
        inside a function that gives one of its connections, `AgilityError`
        with `INVALID_ARGUMENT`."""
        if getattr(self._connecting, "depth", 0):
            raise AgilityError(
                INVALID_ARGUMENT,
                "kmipkit-agility: a function that gives a connection cannot close its store",
            )
        if self._listening.is_inside():
            self._held.leave()
        elif not self._held.free("Store"):
            return
        self._listening.forget()
        self._asked = None
        self._checks.clear()
