"""What the library does between the program and the server, against a real one:
pools, cancelling, batches, what is sent again, hooks, the log and the errors
(docs/decisions/0082, suite `client`). Nothing here is of KMIP: a failure is of
the library, or says what a program meets with this server.

The counterpart of verifications/rust/src/checks/client.rs: the same checks, in
the same order, with the same rows, variants and texts.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import logging
import socket
import threading
import time
from collections.abc import Awaitable, Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any, TypeVar

import kmipkit
from kmipkit import (
    AsyncClient,
    AsyncPool,
    Attributes,
    Batch,
    Client,
    Envelope,
    Event,
    Fill,
    Handler,
    Id,
    Item,
    KmipError,
    Listener,
    ListenerOptions,
    Pool,
    Profile,
    Refuse,
    RevocationReason,
    Send,
    TimeoutFailure,
    Verdict,
    tag_in_version,
)
from kmipkit.constants import (
    BatchErrorContinuationOption,
    CryptographicUsageMask,
    EventKind,
    KeyFormatType,
    ObjectType,
    Operation,
    ResultStatus,
    RevocationReasonCode,
    State,
    Status,
    Tag,
)
from kmipkit.errors import ClosedError
from kmipkit.operations import (
    DestroyRequest,
    GetAttributesRequest,
    GetRequest,
    NotifyRequest,
    PutRequest,
    create_aes_key_request,
)

from .. import kit
from ..catalogue import Area
from ..harness import Reach, Session
from ..kit import CIPHER_USAGE
from ..options import listen_address, number, option
from .envelope import Stop, checked, ensure, need, step
from .objects import password_object

_T = TypeVar("_T")

# What making a key, reading it and destroying it needs.
KEYS = ("Create", "Get", "Destroy")

# An object no server has.
NO_SUCH = "kmipkit-no-such-object"


def _concurrency() -> int:
    """How many threads, or calls at once."""
    return number("concurrency", 8)


def _fail(s: Session, what: str) -> Stop:
    s.fail_wrong(what)
    return Stop()


@contextlib.contextmanager
def _named(s: Session, name: str) -> Iterator[None]:
    """What a step that does not go through the session is called if it fails."""
    try:
        yield
    except KmipError as error:
        s.fail_step(name, error)
        raise Stop from None


# ---- Pools -----------------------------------------------------------------------


def _shared_by_threads(s: Session) -> None:
    threads = _concurrency()
    made: list[str | Id] = []

    def work() -> None:
        for _ in range(3):
            with pool.get() as client:
                identifier = client.create_aes_key(256).unique_identifier
                # Destroyed by its thread, and by the check if that failed.
                s.track(identifier)
                made.append(identifier)
                # The client compares: an answer of another thread is an error.
                client.get(identifier)
                client.destroy(identifier)

    with Pool(s.options(), 2) as pool:
        with ThreadPoolExecutor(threads) as executor:
            ended = [executor.submit(work) for _ in range(threads)]
        for one in ended:
            with _named(s, "a thread of the pool"):
                one.result()
        _all_other(s, made, threads * 3)
        ensure(
            s,
            pool.in_use == 0 and pool.idle <= 2,
            f"{pool.in_use} connections in use and {pool.idle} idle",
        )


def _closed_with_one_lent(s: Session) -> None:
    with Pool(s.options(), 2) as pool:
        with _named(s, "connect"):
            client = pool.get()
        pool.close()
        _closed(s, "a request of the client that was lent", client.discover_versions)
        _closed(s, "asking the pool for another", pool.get)


def _closed(s: Session, what: str, use: Callable[[], object], of: str = "the pool") -> None:
    try:
        use()
    except ClosedError:
        return
    except KmipError as error:
        raise _fail(s, f'{what} says "{error}", and not that {of} is closed') from None
    raise _fail(s, f"{what} works with {of} closed")


def _all_other(s: Session, identifiers: Iterable[str | Id], expected: int) -> None:
    other = len({str(one) for one in identifiers})
    ensure(s, other == expected, f"{other} other keys, not {expected}")


# ---- The asynchronous pool ---------------------------------------------------------


async def _all(s: Session, name: str, calls: Iterable[Awaitable[_T]]) -> list[_T]:
    """Starts every call at once, and waits for all."""
    answers = await asyncio.gather(*calls, return_exceptions=True)
    with _named(s, name):
        for answer in answers:
            if isinstance(answer, BaseException):
                raise answer
    return [answer for answer in answers if not isinstance(answer, BaseException)]


async def _at_rest(s: Session, pool: AsyncPool) -> None:
    """Waits for the pool to have nothing in use: a connection that was abandoned
    is closed by a thread of its own."""
    for _ in range(3000):
        if pool.in_use == 0:
            return
        await asyncio.sleep(0.01)
    raise _fail(s, f"{pool.in_use} connections in use, 30 seconds later")


def _with_a_pool(
    size: int, work: Callable[[Session, AsyncPool], Awaitable[None]]
) -> Callable[[Session], None]:
    async def main(s: Session) -> None:
        with _named(s, "connect"):
            pool = await AsyncPool.connect(s.options(), size)
        async with pool:
            await work(s, pool)

    return lambda s: asyncio.run(main(s))


async def _many_at_once(s: Session, pool: AsyncPool) -> None:
    made: list[str | Id] = []

    async def create() -> None:
        created = await pool.create_aes_key(256)
        # Before the failure of another ends the check.
        s.track(created.unique_identifier)
        made.append(created.unique_identifier)

    await _all(s, "Create", (create() for _ in range(_concurrency())))
    found = await _all(s, "Get", (pool.get(one) for one in made))
    ensure(
        s,
        [str(got.unique_identifier) for got in found] == [str(one) for one in made],
        "a Get has the key that another asked for",
    )
    await _all(s, "Destroy", (pool.destroy(one) for one in made))
    await _at_rest(s, pool)
    ensure(s, pool.idle <= 2, f"{pool.idle} idle connections")
    _all_other(s, made, _concurrency())


async def _one_client_kept(s: Session, pool: AsyncPool) -> None:
    client: AsyncClient
    with _named(s, "connect"):
        client = await pool.acquire()
    async with client:
        with _named(s, "Create"):
            identifier = (await client.create_aes_key(256)).unique_identifier
        s.track(identifier)
        with _named(s, "Get"):
            await client.get(identifier)
        ensure(
            s,
            (pool.in_use, pool.idle) == (1, 0),
            f"{pool.in_use} connections in use and {pool.idle} idle",
        )
        with _named(s, "Destroy"):
            await client.destroy(identifier)
    await _at_rest(s, pool)


async def _cancelled(s: Session, pool: AsyncPool) -> None:
    # It only reads: what is cancelled may have been done.
    tasks = [asyncio.create_task(pool.discover_versions()) for _ in range(6)]
    # Each is on its way when it is cancelled.
    await asyncio.sleep(0)
    for task in tasks[::2]:
        task.cancel()
    await asyncio.wait(tasks)
    for index, task in enumerate(tasks):
        if task.cancelled():
            # One that was cancelled may have ended before.
            ensure(s, index % 2 == 0, "a request that nobody cancelled ended so: cancelled")
            continue
        with _named(s, "Discover Versions"):
            task.result()
    with _named(s, "Discover Versions after the cancelled ones"):
        await pool.discover_versions()
    await _at_rest(s, pool)


# ---- Batches -------------------------------------------------------------------------


def _each_its_answer(s: Session) -> None:
    client = s.client()
    if client is None:
        return
    batch = Batch(client, error_continuation=BatchErrorContinuationOption.CONTINUE)
    first = batch.add(create_aes_key_request(256))
    none = batch.add(GetRequest(unique_identifier=NO_SUCH))
    last = batch.add(create_aes_key_request(128))
    results = step(s, "send the batch", lambda c: c.send_batch(batch))
    made: list[str | KmipError] = []
    for receipt in (first, last):
        try:
            identifier = results.get(receipt).unique_identifier
        except KmipError as error:
            made.append(error)
        else:
            s.track(identifier)
            made.append(str(identifier))
    try:
        results.get(none)
    except KmipError as error:
        if error.kind != Status.SERVER:
            s.fail_step("the Get between them", error)
            raise Stop from None
    else:
        raise _fail(s, "a Get of what is not there has an object")
    for one, bits in zip(made, (256, 128), strict=True):
        if isinstance(one, KmipError):
            s.fail_step("Create in the batch", one)
            raise Stop
        size = 8 * len(need(kit.get_bytes(s, one)))
        ensure(s, size == bits, f"the key of {bits} bits has {size}")


# ---- Connections that are lost ----------------------------------------------------------


class _Relay:
    """A relay of this program, on its own machine, between the client and the
    server: it passes the bytes as they are, and closes the connection when a
    check says. No server is asked to misbehave, and a Create is cut before the
    server has it, so that no key is left that nobody knows of."""

    def __init__(self, host: str, port: int) -> None:
        self._to = (host, port)
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port: int = self._listener.getsockname()[1]
        # How many connections it has had.
        self.connections = 0
        # Set, the next bytes of the client, or of the server, are not passed and
        # the connection is closed: the other end gets nothing.
        self.cut_request = threading.Event()
        self.cut_answer = threading.Event()
        self._lock = threading.Lock()
        self._open: list[socket.socket] = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                client, _ = self._listener.accept()
            except OSError:
                return  # closed: the check ended
            try:
                server = socket.create_connection(self._to)
            except OSError:
                client.close()
                continue
            self.connections += 1
            with self._lock:
                self._open += [client, server]
            for ends in ((client, server, self.cut_request), (server, client, self.cut_answer)):
                threading.Thread(target=self._pass, args=ends, daemon=True).start()

    @staticmethod
    def _pass(source: socket.socket, target: socket.socket, cut: threading.Event) -> None:
        with contextlib.suppress(OSError):
            while data := source.recv(1 << 14):
                if cut.is_set():
                    cut.clear()
                    break
                target.sendall(data)
        _shut(source, target)

    def close_all(self) -> None:
        """Closes every connection it has now."""
        with self._lock:
            ends, self._open = self._open, []
        _shut(*ends)

    def __enter__(self) -> _Relay:
        return self

    def __exit__(self, *_: object) -> None:
        # A thread that waits in accept() is not woken by close() alone.
        _shut(self._listener)
        self._listener.close()
        self.close_all()


def _shut(*ends: socket.socket) -> None:
    for end in ends:
        with contextlib.suppress(OSError):
            end.shutdown(socket.SHUT_RDWR)


@contextlib.contextmanager
def _through(s: Session) -> Iterator[tuple[_Relay, str]]:
    """A client through a relay, and a key made with it."""
    # A connection for each request has none to lose between two.
    if option("connection") == "per-request":
        s.fail_not_run("needs --connection persistent")
        raise Stop
    with _Relay(option("host") or "", s.config.transport.port()) as relay:
        s.reach(Reach(address="127.0.0.1", port=relay.port))
        identifier = need(kit.create_aes(s, 256, CIPHER_USAGE))
        need(kit.get(s, identifier))
        if relay.connections != 1:
            s.fail_not_run("the server closes the connection after each answer")
            raise Stop
        yield relay, identifier


def _connections(s: Session, relay: _Relay, expected: int) -> None:
    had = relay.connections
    ensure(s, had == expected, f"the client opened {had} connections, not {expected}")


def _opened_again(s: Session) -> None:
    with _through(s) as (relay, identifier):
        relay.close_all()
        need(kit.get(s, identifier))
        _connections(s, relay, 2)


def _get_again(s: Session) -> None:
    with _through(s) as (relay, identifier):
        relay.cut_answer.set()
        need(kit.get(s, identifier))
        _connections(s, relay, 2)


def _create_once(s: Session) -> None:
    with _through(s) as (relay, identifier):
        relay.cut_request.set()
        # Not through the session, which would open another connection.
        client = need(s.client())
        try:
            made = client.create_aes_key(256)
        except KmipError as error:
            ensure(
                s,
                error.is_connection_failure,
                f"it is not told as a connection that was lost: {error}",
            )
            ensure(s, not error.nothing_was_sent, "the error says that nothing was sent")
        else:
            s.track(made.unique_identifier)
            raise _fail(s, "the Create was sent again")
        _connections(s, relay, 1)
        # The client is as good as before.
        need(kit.get(s, identifier))
        _connections(s, relay, 2)


# ---- Hooks, events and the log ---------------------------------------------------------------


def _operations(message: Item) -> list[int | None]:
    asked = [item.child(Tag.OPERATION) for item in message.children(Tag.BATCH_ITEM)]
    return [one.get_enumeration() for one in asked if one is not None]


def _hook_refuses(s: Session) -> None:
    identifier = need(kit.create_aes(s, 256, CIPHER_USAGE))
    client = need(s.client())

    def hook(message: Item) -> Verdict:
        if Operation.DESTROY in _operations(message):
            return Refuse("not on a friday")
        return Send()

    client.set_request_hook(hook)
    try:
        client.destroy(identifier)
    except KmipError as error:
        ensure(
            s,
            error.kind == Status.REFUSED and "not on a friday" in str(error),
            f"the error is not of the hook: {error}",
        )
        ensure(s, error.nothing_was_sent, "the error does not say that nothing was sent")
    else:
        raise _fail(s, "the Destroy was sent")
    finally:
        client.set_request_hook(None)
    need(s.go("Destroy", DestroyRequest(unique_identifier=identifier)))


def _with(item: Item, given: Item) -> Item:
    """A copy of a Create with an attribute more."""
    if item.tag == Tag.ATTRIBUTES:
        return Item.structure(item.tag, *item, given)
    if item.tag in (Tag.REQUEST_MESSAGE, Tag.BATCH_ITEM, Tag.REQUEST_PAYLOAD):
        return Item.structure(item.tag, *(_with(child, given) for child in item))
    return item


def _hook_fills(s: Session) -> None:
    name = s.new_name()
    # What a hook gives goes as it is: here nobody writes it as the version has it.
    structured = tag_in_version(Tag.NAME_VALUE, s.version)
    given = kit.make_name(name) if structured else Item.text(Tag.NAME, name)

    def hook(message: Item) -> Verdict:
        if _operations(message) != [Operation.CREATE]:
            return Send()
        return Fill(_with(message, given))

    client = need(s.client())
    client.set_request_hook(hook)
    try:
        with _named(s, "Create"):
            identifier = client.create_aes_key(256, usage=CIPHER_USAGE).unique_identifier
    finally:
        client.set_request_hook(None)
    s.track(identifier)
    has = kit.attribute(s, str(identifier), Tag.NAME)
    if isinstance(has, kit.Failed):
        raise Stop
    ensure(
        s,
        has is not None and kit.name_text(has) == name,
        f"the key has the name {kit.item_line(has)}, and not the one of the hook",
    )


@contextlib.contextmanager
def _traced(s: Session, kind: EventKind) -> Iterator[tuple[Client, list[Event]]]:
    """A client, and its events of a kind but those of the connection itself, which
    are not of the program."""
    events: list[Event] = []

    def trace(event: Event) -> None:
        if event.kind == kind:
            events.append(event)

    settings = s.options()
    settings.trace = trace
    with _named(s, "connect"):
        client = Client(settings)
    with client:
        events.clear()
        yield client, events


def _an_event_each(s: Session) -> None:
    with _traced(s, EventKind.CALL) as (client, seen):
        with _named(s, "Create"):
            identifier = client.create_aes_key(256).unique_identifier
        s.track(identifier)
        with _named(s, "Get"):
            client.get(identifier)
        with _named(s, "Destroy"):
            client.destroy(identifier)
        try:
            client.get(NO_SUCH)
        except KmipError:
            pass
        else:
            raise _fail(s, "a Get of what is not there works")
        events = [(event.operation, event.error_kind is None) for event in seen]
    expected = [("Create", True), ("Get", True), ("Destroy", True), ("Get", False)]
    ensure(s, events == expected, f"the events are {events}")


# A made-up password: the check looks for it in what is logged. SonarCloud S2068.
PASSWORD = b"kmipkit-hunter2-hunter2"  # NOSONAR


class _Lines(logging.Handler):
    """The lines of the library's log while a check looks at them."""

    def __init__(self) -> None:
        super().__init__()
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(record.getMessage())


def _no_secret_logged(s: Session) -> None:
    if kmipkit.logging_level() is not None:
        s.fail_not_run("the log of this run goes where KMIPKIT_LOG says")
        raise Stop
    logger, handler = logging.getLogger("kmipkit"), _Lines()
    logger.addHandler(handler)
    kmipkit.enable_logging(kmipkit.TRACE)
    try:
        _password(s)
    finally:
        kmipkit.disable_logging()
        logger.removeHandler(handler)
    ensure(s, bool(handler.lines), "the library logged nothing")
    secrets = (PASSWORD.decode(), PASSWORD.hex(), base64.b64encode(PASSWORD).decode().rstrip("="))
    shown = any(secret.lower() in line.lower() for line in handler.lines for secret in secrets)
    # Not which: the report must not show it either.
    ensure(s, not shown, "a line of the log has the password")


def _password(s: Session) -> None:
    """Registers a password, reads it and destroys it."""
    usage = Attributes().add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.DERIVE_KEY)
    identifier = need(kit.register(s, password_object(KeyFormatType.RAW, PASSWORD), usage))
    read = need(kit.bytes_of(s, identifier, ObjectType.SECRET_DATA))
    ensure(s, read == PASSWORD, "the password read is not the one registered")
    need(s.go("Destroy", DestroyRequest(unique_identifier=identifier)))


# ---- Errors ------------------------------------------------------------------------------------


def _error_of_the_server(s: Session) -> None:
    try:
        need(s.client()).get(NO_SUCH)
    except KmipError as failed:
        error = failed
    else:
        raise _fail(s, "a Get of what is not there works")
    ensure(s, not error.nothing_was_sent, "the error says that nothing was sent")
    if error.kind != Status.SERVER:
        s.fail_step("Get", error)
        raise Stop
    status = s.enum_name(Tag.RESULT_STATUS, error.result_status)
    ensure(
        s,
        error.result_status == ResultStatus.OPERATION_FAILED,
        f"the Result Status is {status}",
    )
    ensure(s, error.result_reason != 0, "the error has no Result Reason")
    # KMIP lets a server leave it out.
    if not error.result_message:
        s.note("the server gives no Result Message")


def _what_was_closed(s: Session) -> None:
    with _named(s, "connect"):
        client = Client(s.options())
    pool = Pool(s.options(), 1)
    envelope = Envelope("a-key")
    for one in (client, pool, envelope):
        one.close()
        one.close()
    _closed(s, "a request of the client", client.discover_versions, "it")
    _closed(s, "asking the pool for a client", pool.get, "it")
    other = need(s.client())
    _closed(s, "sealing with the envelope", lambda: envelope.seal(other, b"", b""), "it")

    async def asynchronous() -> None:
        with _named(s, "connect"):
            pool = await AsyncPool.connect(s.options(), 1)
        await pool.aclose()
        await pool.aclose()
        try:
            await pool.discover_versions()
        except ClosedError:
            return
        except KmipError as error:
            raise _fail(
                s, f'a request of the asynchronous pool says "{error}", and not that it is closed'
            ) from None
        raise _fail(s, "a request of the asynchronous pool works with it closed")

    asyncio.run(asynchronous())


# ---- Calls written by the program ----------------------------------------------------------------


def _shown_is_sent(s: Session) -> None:
    with _traced(s, EventKind.REQUEST) as (client, seen):
        request = create_aes_key_request(256, usage=CIPHER_USAGE)
        with _named(s, "validate the request"):
            client.validate_request(request)
        with _named(s, "show the request"):
            shown = client.preview_request(request)
        ensure(s, not seen, "showing it sent it")
        with _named(s, "Create"):
            created = client.send(request)
        s.track(created.unique_identifier)
        sent = [event.message for event in seen]
    ensure(s, sent == [shown], f"what was shown is not what was sent: {shown} / {sent}")


def _already_encoded(s: Session) -> None:
    major, minor = (int(part) for part in str(kmipkit.constants.Version(s.version)).split("."))
    header = Item.structure(
        Tag.REQUEST_HEADER,
        Item.structure(
            Tag.PROTOCOL_VERSION,
            Item.integer(Tag.PROTOCOL_VERSION_MAJOR, major),
            Item.integer(Tag.PROTOCOL_VERSION_MINOR, minor),
        ),
    )
    if tag_in_version(Tag.BATCH_COUNT, s.version):
        header.add(Item.integer(Tag.BATCH_COUNT, 1))
    message = Item.structure(
        Tag.REQUEST_MESSAGE,
        header,
        Item.structure(
            Tag.BATCH_ITEM,
            Item.enumeration(Tag.OPERATION, Operation.DISCOVER_VERSIONS),
            Item.structure(Tag.REQUEST_PAYLOAD),
        ),
    )
    answer = Item.decode(step(s, "send the message", lambda c: c.exchange(message.encode())))
    items = answer.children(Tag.BATCH_ITEM)
    statuses = [kit.child_enumeration(item, Tag.RESULT_STATUS) for item in items]
    ensure(
        s,
        statuses == [ResultStatus.SUCCESS],
        f"the answer is not one Success: {kit.items_line(items)}",
    )


def _as_the_server_wrote_it(s: Session) -> None:
    identifier = need(kit.create_aes(s, 256, CIPHER_USAGE))
    request = GetAttributesRequest(unique_identifier=identifier)
    payload = step(s, "Get Attributes", lambda c: c.send_raw(request))
    ensure(
        s,
        payload.child(Tag.UNIQUE_IDENTIFIER) is not None,
        "the payload has no Unique Identifier",
    )


def _retired(s: Session) -> None:
    identifier = need(kit.active_aes(s, 256, CIPHER_USAGE))
    reason = RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION)
    step(s, "retire the key", lambda c: c.retire(identifier, reason.to_item()))
    # Gone, or known only as destroyed.
    state = kit.state(s, identifier)
    if state is None:
        if not s.was_refused():
            raise Stop
        s.forgive()
        return
    ensure(
        s,
        state in (State.DESTROYED, State.DESTROYED_COMPROMISED),
        f"the key that was retired is {s.enum_name(Tag.STATE, state)}",
    )


# ---- What the server sends ------------------------------------------------------------------------

# How long the server has to send something, in seconds.
WAIT = 30


class _Told(Handler):
    """Keeps what the server tells of."""

    def __init__(self) -> None:
        self.told: list[str] = []

    def on_put(self, request: PutRequest) -> None:
        self.told.append(f"Put of {request.unique_identifier}")

    def on_notify(self, request: NotifyRequest) -> None:
        one = request.unique_identifier
        self.told.append("Notify of None" if one is None else f'Notify of Some(Id("{one}"))')


def _notified(s: Session) -> None:
    host, port = need(listen_address())
    options = ListenerOptions(
        address=f"[{host}]:{port}" if ":" in host else f"{host}:{port}",
        certificate_file=option("cert"),
        key_file=option("key"),
        ca_file=option("ca"),
        accept_timeout_ms=1000,
        # A server may keep its connection open after what it said.
        timeout_ms=5000,
    )
    try:
        listener = Listener(options)
    except KmipError as error:
        raise _fail(s, f"the listener of this program: {error}") from None
    with listener:
        identifier = need(kit.active_aes(s, 256, CIPHER_USAGE))
        kit.revoke(s, identifier, RevocationReasonCode.CESSATION_OF_OPERATION)
        s.forgive()
        need(s.go("Destroy", DestroyRequest(unique_identifier=identifier)))
        until = time.monotonic() + WAIT
        handler = _Told()
        last = ""
        while not handler.told and time.monotonic() < until:
            try:
                connection = listener.accept()
            except TimeoutFailure:
                continue
            except KmipError as error:
                last = f"the last connection failed: {error}"
                continue
            with connection:
                try:
                    connection.serve(handler)
                except KmipError as error:
                    last = f"the last connection ended so: {error}"
    for told in handler.told:
        s.note(told)
    if handler.told:
        return
    nothing = f"the server sent nothing in {WAIT} seconds"
    # KMIP does not say when a server tells: one that was silent did nothing
    # wrong. One that came and could not be served did.
    if last:
        s.fail_wrong(f"{nothing}; {last}")
    else:
        s.fail_not_run(nothing)
    raise Stop


# ---- The profile of the server ------------------------------------------------------------------------


def _profile_of(s: Session) -> Profile:
    """The profile there is for this server, or why the check is not run."""
    detected = step(s, "Query", lambda c: c.detect_profile())
    s.note(str(detected))
    if detected.profile is None:
        if detected.product is None:
            s.fail_not_run("KMIPKit has no profile of its own for this server")
        else:
            s.fail_not_run("KMIPKit has no profile for that version of this server")
        raise Stop
    return detected.profile


def _key_with_the_profile(s: Session) -> None:
    settings = s.options()
    settings.profile = _profile_of(s)
    with _named(s, "connect with the profile"):
        client = Client(settings)
    with client:
        with _named(s, "Create"):
            identifier = client.create_aes_key(256).unique_identifier
        s.track(identifier)
        with _named(s, "Get"):
            client.get(identifier)
        with _named(s, "Destroy"):
            client.destroy(identifier)


def run(s: Session) -> None:
    def check(
        area: Area,
        row: str,
        variant: str,
        sent: str,
        body: Callable[[Session], Any],
        needs: tuple[str, ...] = KEYS,
    ) -> None:
        s.check(area, row, variant, sent, checked(body), needs=needs)

    check(
        Area.POOL,
        "Pool: shared by threads",
        "--concurrency threads over 2 connections, 3 keys each",
        "Create; Get; Destroy (each thread, 3 times)",
        _shared_by_threads,
    )
    check(
        Area.POOL,
        "Pool: closed with a client lent",
        "a pool of 2 connections",
        "Discover Versions, which must not be sent",
        _closed_with_one_lent,
        (),
    )
    check(
        Area.ASYNC,
        "Asynchronous pool: many calls at once",
        "--concurrency calls over 2 connections",
        "Create (all at once); Get (all at once); Destroy (all at once)",
        _with_a_pool(2, _many_at_once),
    )
    check(
        Area.ASYNC,
        "Asynchronous pool: one client kept for several calls",
        "a key made, read and destroyed",
        "Create; Get; Destroy",
        _with_a_pool(2, _one_client_kept),
    )
    check(
        Area.CANCEL,
        "Cancel: the pool goes on after it",
        "3 of 6 requests over 1 connection",
        "Discover Versions (6 at once, 3 of them cancelled); Discover Versions",
        _with_a_pool(1, _cancelled),
        (),
    )
    check(
        Area.BATCHES,
        "Batch: each request has its answer",
        "two keys of other lengths and, between them, an object that is not there",
        "Create (AES-256), Get and Create (AES-128) in a message (Batch Error Continuation "
        "Option: Continue); Get (each key)",
        _each_its_answer,
    )
    check(
        Area.RETRY,
        "Retry: a connection that was closed is opened again",
        "closed by the other end between two requests",
        "Create; Get, over a new connection",
        _opened_again,
    )
    check(
        Area.RETRY,
        "Retry: a Get whose answer was lost is sent again",
        "closed once the server has answered",
        "Create; Get (twice: the first answer is lost)",
        _get_again,
    )
    check(
        Area.RETRY,
        "Retry: a Create that may have arrived is not sent again",
        "closed when it is sent, before the server has it",
        "Create; Create, which is lost; Get (the first key)",
        _create_once,
    )
    check(
        Area.HOOKS,
        "Hook: refuses a request",
        "every Destroy",
        "Create; Destroy, which is refused here; Destroy",
        _hook_refuses,
    )
    check(
        Area.HOOKS,
        "Hook: fills a field",
        "a Name in every Create",
        "Create, without a Name; Get Attributes (Name)",
        _hook_fills,
        ("Create", "Get Attributes", "Destroy"),
    )
    check(
        Area.HOOKS,
        "Telemetry: an event for each call",
        "4 calls, one of them refused",
        "Create; Get; Destroy; Get, which fails",
        _an_event_each,
    )
    check(
        Area.HOOKS,
        "Log: no secret in it",
        "a password registered and read, with everything logged",
        "Register (Secret Data); Get; Destroy",
        _no_secret_logged,
        ("Register", "Get", "Destroy"),
    )
    check(
        Area.ERRORS,
        "Error: what the server refuses",
        "an object that is not there",
        "Get",
        _error_of_the_server,
        ("Get",),
    )
    check(
        Area.ERRORS,
        "Error: what was closed",
        "a client, a pool, an asynchronous pool and an envelope, closed twice",
        "nothing",
        _what_was_closed,
        (),
    )
    check(
        Area.CALLS,
        "Call: what is shown is what is sent",
        "a Create",
        "Create; Destroy",
        _shown_is_sent,
    )
    check(
        Area.CALLS,
        "Call: a message already encoded",
        "written by the program in TTLV",
        "Discover Versions",
        _already_encoded,
        (),
    )
    check(
        Area.CALLS,
        "Call: the answer as the server wrote it",
        "the payload of a Get Attributes",
        "Create; Get Attributes (State)",
        _as_the_server_wrote_it,
        ("Create", "Get Attributes", "Destroy"),
    )
    check(
        Area.CALLS,
        "Call: an object retired",
        "an Active key",
        "Create; Activate; Get Attributes (State); Revoke, or Deactivate in KMIP 3.0; Destroy",
        _retired,
        ("Create", "Activate", "Get Attributes", "Destroy"),
    )
    check(
        Area.LISTENER,
        "Listener: a Notify or a Put of the server",
        "at --listen, 30 seconds after a key changes",
        "Create; Activate; Revoke; Destroy, and the server sends Notify or Put",
        _notified,
        ("--listen", "--cert", "--key", "--ca"),
    )
    check(
        Area.PROFILE,
        "Profile: the one that fits",
        "by what the server says it is",
        "Query (Query Server Information)",
        _profile_of,
        (),
    )
    check(
        Area.PROFILE,
        "Profile: a key with it",
        "a key made, read and destroyed",
        "Query (Query Server Information); Create; Get; Destroy",
        _key_with_the_profile,
    )
