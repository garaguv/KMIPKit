"""Keys by name, their rotation, the inventory and the migration
(docs/agility.md): the library says each request and what the answers mean,
and the program's client sends it (decisions 0039 and 0040). The certificates
(`renewal`) are done the same way."""

from __future__ import annotations

import asyncio
import json
import signal
from collections.abc import Callable, Coroutine, Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from ctypes import byref, c_uint32, c_void_p, pointer, sizeof, string_at
from dataclasses import dataclass, field
from datetime import timedelta
from enum import Enum
from typing import TYPE_CHECKING, Any, Protocol, TypeVar

from kmipkit import (
    Attributes,
    Batch,
    Call,
    Client,
    DataSource,
    Id,
    Item,
    KmipError,
    Request,
    Response,
)
from kmipkit.aio import AsyncPool
from kmipkit.batch import AsyncBatch
from kmipkit.constants import (
    CryptographicAlgorithm,
    CryptographicUsageMask,
    ObjectType,
    Operation,
    State,
    Tag,
    Version,
)
from kmipkit.errors import Left
from kmipkit.operations import (
    ActivateRequest,
    AddAttributeRequest,
    CertifyRequest,
    CreateKeyPairRequest,
    CreateRequest,
    DecryptRequest,
    DeleteAttributeRequest,
    EncryptRequest,
    GetAttributesRequest,
    GetRequest,
    LocateRequest,
    ModifyAttributeRequest,
    QueryRequest,
    ReCertifyRequest,
    ReKeyKeyPairRequest,
    ReKeyRequest,
    SignatureVerifyRequest,
    SignRequest,
)

from . import _ffi
from ._ffi import identifier, identifier_of, lib
from ._owned import Owned, bare, c_text, known, made, ms, owned_text, read_item, whole
from .errors import INTERNAL, SENDING, AgilityError, SignatureCheck, check, checks_of, left_of
from .migration import Encrypted, KeySignature, encrypted_of, signature_of
from .steps import Asked, ByHand, Step, Steps

if TYPE_CHECKING:
    from .renewal import CertificateInventory


_T = TypeVar("_T")
_R = TypeVar("_R", bound=Response)


class Sender(Protocol):
    """What sends the requests of a task: an `AsyncPool`, or a client in `Now`."""

    @property
    def version(self) -> Version: ...

    async def send(self, request: Request[_R]) -> _R: ...

    async def send_raw(self, request: Request[Any], call: Call | None = None) -> Item: ...

    def batch(self) -> Batch | AsyncBatch: ...


class Now:
    """A client as a `Sender` that never waits for an event loop: a task with
    it ends at once, in `now`."""

    def __init__(self, client: Client) -> None:
        self._client = client

    @property
    def version(self) -> Version:
        return self._client.version

    async def send(self, request: Request[_R]) -> _R:
        return self._client.send(request)

    async def send_raw(self, request: Request[Any], call: Call | None = None) -> Item:
        return self._client.send_raw(request, call)

    def batch(self) -> Batch:
        return self._client.batch()


def now(task: Coroutine[Any, Any, _T]) -> _T:
    """What `task`, whose `Sender` is a `Now`, gives."""
    try:
        task.send(None)
    except StopIteration as ended:
        value: _T = ended.value
        return value
    raise AssertionError("a task of a client waited")


@dataclass(frozen=True)
class Created:
    """The key `Guard.create_key` or `Guard.rotate` made: its *Unique
    Identifier* (of a pair, the private key's), and of a pair, the public
    key's. Each is as the server wrote it: an `Id.reference` if as a
    *Reference* of KMIP 3.0."""

    unique_identifier: str | Id
    public_key: str | Id | None = None


@dataclass(frozen=True)
class KeyInUse:
    """What `Guard.key_or_create` gives. From 2.0.0 on.

    Attributes:
        key: The key, *Active* and compared with the recipe; as the server wrote it:
            an `Id.reference` if as a *Reference* of KMIP 3.0.
        created: Whether this call made it.
        left: What this call may have made besides, when its *Create* had no answer
            and the key of another was found.
    """

    key: str | Id
    created: bool
    left: tuple[Left, ...] = ()


class RotationProblemKind(Enum):
    """What a `RotationProblem` is, and so what the program does
    (docs/agility.md, "Rotating a key")."""

    #: A new key does not have the name: another program rotated the key
    #: first, or the server does not move names. A migration that stopped
    #: before its end always has it: call it again.
    NAME_NOT_MOVED = "name not moved"
    #: A new key is not *Active*, and does not wait for an *Offset*.
    NOT_ACTIVE = "not active"
    #: A date of a new key ends its use, or will before its next rotation.
    DATES = "dates"
    #: With an *Offset*, a replaced key was not left *Active*: no key
    #: protects data until it passes.
    REPLACED_NOT_ACTIVE = "replaced not active"
    #: A new key does not have the mark of the policies in force.
    NOT_MARKED = "not marked"
    #: Something could not be read, so it is not known to be right.
    UNREAD = "unread"
    #: The server made a key that is not what the recipe says, or answered
    #: with the one to replace. A rotation neither activates nor marks it; a
    #: migration does not move the name to it.
    NOT_AS_RECIPE = "not as recipe"
    #: Of a migration: the links between the two keys could not be written,
    #: or one has another: another program replaces the key too. The name was
    #: not moved.
    NOT_LINKED = "not linked"
    #: Of a migration: the replaced key has other names, which lead to it.
    OTHER_NAMES = "other names"
    #: Of a renewal: the new certificate is not for the subject, the names or
    #: the key it had to be, or the server answered with the one to replace.
    #: Do not install it. From 1.3.0 on.
    NOT_AS_REPLACED = "not as replaced"
    #: Of a migration: the trial of the new pair could not be made, as when the
    #: program may not sign (`trial=False`). The name was not moved. From 2.0.0 on.
    NOT_TRIED = "not tried"
    #: Of a migration: in the trial, the server did not say *Valid* of what the new
    #: pair signed, or said it of another text. The name was not moved. From 2.0.0 on.
    WRONG_ANSWER = "wrong answer"
    #: A kind of a newer library that this package does not know.
    OTHER = "other"

    @classmethod
    def _missing_(cls, value: object) -> RotationProblemKind:
        del value
        return cls.OTHER


@dataclass(frozen=True)
class RotationProblem:
    """Something that is not as it should be although the new key, or the new
    certificate, was made: its `kind`, and the `message`, with its identifier."""

    kind: RotationProblemKind
    message: str


@dataclass(frozen=True)
class Rotated:
    """What `Guard.rotate` or `Guard.migrate` did: the key `created` and the one it `replaced`,
    the state of each, and of their public keys in a pair, read afterwards
    (None if it could not be read; a number for a state KMIP does not have),
    and the `problems`, empty if all is as it should be."""

    created: Created
    state: State | int | None
    public_state: State | int | None
    replaced: Created
    replaced_state: State | int | None
    replaced_public_state: State | int | None
    problems: list[RotationProblem]


@dataclass(frozen=True)
class PlannedKey:
    """A key of a `MigrationPlan`. What is None, the server or the recipe did not
    say; `unique_identifier` and `state` are None too if it is still to be made.
    From 2.0.0 on."""

    unique_identifier: str | Id | None
    algorithm: CryptographicAlgorithm | int | None
    length: int | None
    usage: CryptographicUsageMask | None
    state: State | int | None


@dataclass(frozen=True)
class MigrationPlan:
    """What `Guard.migrate` would do to the key `name`, by the `recipe`, as the
    server was when it was asked. It is advice: `migrate` looks at everything
    again. Its text (`str`) says it all, for a person. From 2.0.0 on.

    `replaced` loses the name and stays in the server, and `replacement` gets it (of
    a pair, the private keys); `goes_on` says that an earlier migration made the
    `replacement` and did not end, and that this one makes no other. The
    `certificates` are of the replaced public key, as its *Certificate Link* says:
    the new one needs its own. `other_operation` is the usages of the replaced keys that
    the new ones do not have: 0 if none. `trial`: whether the new pair is tried before it
    gets the name, unless that is turned off. Each of the three is None if the server did
    not let it be known."""

    recipe: str
    name: str
    replaced: PlannedKey
    replaced_public: PlannedKey | None
    replacement: PlannedKey
    replacement_public: PlannedKey | None
    goes_on: bool
    certificates: list[str | Id] | None
    other_operation: CryptographicUsageMask | None
    trial: bool | None
    text: str

    def __str__(self) -> str:
        return self.text


class MadeUnder(Enum):
    """Which policies a key was made under, as its mark says."""

    #: Those in force.
    IN_FORCE = "in force"
    #: Another version, or another set of policies.
    OTHER = "other"
    #: It has no mark.
    UNMARKED = "unmarked"
    #: Its mark cannot be read; or an answer of a newer library that this
    #: package does not know.
    UNKNOWN = "unknown"
    #: Not looked at: an `inventory` without policies (from 1.4.0 on).
    NOT_ASKED = "not asked"

    @classmethod
    def _missing_(cls, value: object) -> MadeUnder:
        del value
        return cls.UNKNOWN


class Rules(Enum):
    """What the rules in force say of a key."""

    #: It could be made today.
    ALLOWED = "allowed"
    #: A rule refuses it.
    REFUSED = "refused"
    #: Something is not known; or an answer of a newer library that this
    #: package does not know.
    UNKNOWN = "unknown"
    #: They were not asked: an `inventory` without policies (from 1.4.0 on).
    NOT_ASKED = "not asked"

    @classmethod
    def _missing_(cls, value: object) -> Rules:
        del value
        return cls.UNKNOWN


@dataclass(frozen=True)
class RulesToday:
    """Whether the rules would allow a key to be made today: refused, by
    which `rule` of which `policy`, and `why`; unknown, `why`."""

    rules: Rules
    policy: str | None = None
    rule: str | None = None
    why: str | None = None


@dataclass(frozen=True)
class MarkedPolicy:
    """A policy that the mark of a key names."""

    name: str
    version: str
    serial: int


@dataclass(frozen=True)
class InventoryKey:
    """A key of the inventory. What the server does not say is None, and a
    value of an enumeration KMIP does not have, its number. `policies` and
    `recipe` are those of its mark; `due` says whether its recipe's
    `rotate_every` has passed (None: not known); `error`, why the key could
    not be read; `quantum_safe`, whether it resists a quantum computer, from
    its algorithm and length (None: not known; from 1.2.0 on). The texts
    come from the server: escape them before a terminal sees them.

    In an `inventory` without policies nothing is said of them: `made_under`
    and `today` are NOT_ASKED, `policies` is empty, and `recipe` and `due`
    are None. There `error` also says which attribute the server gave and
    cannot be read."""

    unique_identifier: str | Id
    object_type: ObjectType | int
    names: list[str]
    state: State | int | None
    algorithm: CryptographicAlgorithm | int | None
    length: int | None
    made_under: MadeUnder
    policies: list[MarkedPolicy]
    recipe: str | None
    today: RulesToday
    due: bool | None
    error: str | None
    #: Not compared: it follows from the algorithm and the length.
    quantum_safe: bool | None = field(default=None, compare=False)


@dataclass(frozen=True)
class Inventory:
    """The `keys` a client sees; not `complete` if the server did not give
    every key it says it has. `csv()` and `cbom()` write the `keys` there are
    now, those a program left out or changed too (`dataclasses.replace`);
    `json` is the library's JSON of it, as it was read (from 1.2.0 on)."""

    keys: list[InventoryKey]
    complete: bool
    #: Not compared nor shown: it says the same as the other two again.
    json: str | None = field(default=None, compare=False, repr=False)

    def csv(self) -> str:
        """The inventory as CSV: a header, then a row for each key. No
        request is sent. From 1.2.0 on."""
        return self._export(1)

    def cbom(self, certificates: CertificateInventory | None = None) -> str:
        """The inventory as a CycloneDX 1.6 CBOM in JSON, with the
        `certificates` of the same server if they are given (from 1.4.0 on;
        docs/agility.md, "The certificates in the CBOM"). No request is
        sent. From 1.2.0 on."""
        if certificates is None:
            return self._export(2)
        from .renewal import (  # Here: it imports this module.
            CertificateInventory,
            certificates_json,
        )

        if not isinstance(certificates, CertificateInventory):
            raise TypeError(
                f"certificates is a CertificateInventory, not {type(certificates).__name__}"
            )
        out, keys, others = c_void_p(), c_text(self._now()), c_text(certificates_json(certificates))
        check(lambda error: lib().kmip_agility_inventory_cbom(keys, others, byref(out), error))
        return owned_text(out)

    def _export(self, format: int) -> str:
        out, given = c_void_p(), c_text(self._now())
        check(lambda error: lib().kmip_agility_inventory_export(given, format, byref(out), error))
        return owned_text(out)

    def _now(self) -> str:
        """The JSON the library reads, of the keys there are now."""
        return json.dumps(
            {"complete": self.complete, "keys": [_key_json(key) for key in self.keys]}
        )


def inventory(
    client: Client, page_size: int = 500, *, time_limit: timedelta | None = None
) -> Inventory:
    """The keys `client` sees, compared with nothing: for a program without
    policies that wants to know what is in the server. No `Guard` is needed.

    It only reads: a *Locate* for each page of `page_size` keys, then a *Get
    Attributes* for each key. It fails only if they cannot be listed: a key
    that cannot be read has its `error`. From 1.4.0 on.

    `time_limit`: how long it may take in all (None or
    zero: an hour; negative: for as long as it takes). If the server has not
    ended its list by then, it fails; if it has, those left have their `error`
    (from 1.6.0 on)."""
    return now(read_inventory(Now(client), page_size, time_limit))


async def inventory_async(
    pool: AsyncPool, page_size: int = 500, *, time_limit: timedelta | None = None
) -> Inventory:
    """`inventory` over the connections of `pool`, without blocking the event loop."""
    return await read_inventory(pool, page_size, time_limit)


def inventory_steps(
    version: Version, page_size: int = 500, *, time_limit: timedelta | None = None
) -> Steps[Inventory]:
    """`inventory` a request at a time, which the program sends with a client of
    KMIP `version`. From 1.6.0 on."""
    return Steps(version, lambda by: read_inventory(by, page_size, time_limit))


def inventory_options(page_size: int, time_limit: timedelta | None) -> _ffi.InventoryOptions:
    """How an inventory, or the certificates, are read, for the library."""
    return _ffi.InventoryOptions(
        size=sizeof(_ffi.InventoryOptions),
        page_size=whole(page_size, "page_size"),
        time_limit_ms=ms(time_limit, for_ever=True),
    )


async def read_inventory(
    client: Sender, page_size: int, time_limit: timedelta | None, guard: Owned | None = None
) -> Inventory:
    """The inventory of `guard`, or one without policies."""
    options = inventory_options(page_size, time_limit)
    start = lib().kmip_agility_inventory_start
    done = await run_steps(
        client,
        lambda handle, version: made(start, handle or None, byref(options), version),
        None,
        guard,
    )
    return inventory_of(done.answer)


KEY, ROTATE, ROTATE_IF_DUE = 1, 2, 3
MIGRATE, REENCRYPT, SIGN_DUAL, VERIFY_DUAL, KEY_OR_CREATE = 5, 6, 7, 8, 9
PLAN_MIGRATION = 10
WITHOUT_TRIAL = 16
#: The tasks that make a key, whose identifier no failure may lose.
_MAKE = (ROTATE, ROTATE_IF_DUE, MIGRATE, KEY_OR_CREATE)


@dataclass(frozen=True)
class Done:
    """What a task gave: each field, of the tasks that have it."""

    key: str | Id | None
    answer: Any
    encrypted: Encrypted | None
    signatures: tuple[KeySignature, KeySignature] | None
    checks: tuple[SignatureCheck, SignatureCheck]
    created: bool = False
    left: tuple[Left, ...] = ()

    def in_use(self) -> KeyInUse | None:
        """Of `KEY_OR_CREATE`."""
        return None if self.key is None else KeyInUse(self.key, self.created, self.left)


async def run(
    guard: Owned,
    client: Sender,
    kind: int,
    *,
    recipe: str | None = None,
    name: str | None = None,
    offset: int | None = None,
    **fields: Any,
) -> Done:
    """Does a task of the library with `client`; `fields` are those of the C
    task that only some have. An order to stop is raised once the request
    under way has its answer, with the rotation or the migration, if the new
    key was made, in its attribute `rotated`, or with the key of
    `KEY_OR_CREATE` in `found`."""
    after = None if offset is None else pointer(c_uint32(whole(offset, "offset")))
    task = _ffi.Task(
        size=sizeof(_ffi.Task),
        kind=kind,
        recipe=c_text(recipe),
        name=c_text(name),
        offset=after,
        **fields,
    )
    keeps: tuple[str, Callable[[Done], Any]] | None = None
    if kind == KEY_OR_CREATE:
        keeps = ("found", Done.in_use)
    elif kind in _MAKE:
        keeps = ("rotated", lambda done: done.answer and rotated_of(done.answer))
    return await run_steps(
        client,
        lambda handle, version: made(lib().kmip_agility_guard_start, handle, byref(task), version),
        keeps,
        guard,
    )


async def run_steps(
    client: Sender,
    start: Callable[[int, int], int],
    keeps: tuple[str, Callable[[Done], Any]] | None,
    guard: Owned | None = None,
) -> Done:
    """Does the task `start` begins, given the pointer of `guard` (0 without
    one) and the version. `keeps`, of a task that makes an object: the
    attribute of an order to stop that says what was made, and what reads it."""

    def read(done: Done | None) -> tuple[str, Any] | None:
        made = None if done is None or keeps is None else keeps[1](done)
        return None if made is None or keeps is None else (keeps[0], made)

    done = await stopping(
        client, lambda stops: _run(client, start, keeps is not None, guard, stops), read
    )
    assert done is not None
    return done


async def stopping(
    client: Sender,
    work: Callable[[list[BaseException]], Coroutine[Any, Any, _T]],
    keeps: Callable[[_T], tuple[str, Any] | None],
) -> _T:
    """What `work` gives. An order to stop, which is what a signal raises, or
    the end of the asyncio task, does not interrupt a request: `work` finds it
    in its list, and it is raised at the end, with the attribute `keeps` says
    of what was made."""
    done: list[_T] = []
    ended: Exception | None = None
    # The signals are those of the event loop with a pool, and come where it waits.
    holding: AbstractContextManager[list[BaseException]]
    holding = stops_held() if isinstance(client, Now) else nullcontext([])
    with holding as stops:
        try:
            done.append(await work(stops))
        except Exception as why:  # noqa: BLE001 - raised below, or the cause of a stop
            ended = why
    if stops:
        stop = stops[0]
        kept = keeps(done[0]) if done else None
        if kept is not None:
            setattr(stop, *kept)
        if ended is not stop:
            # The failure told to the library was the stop itself: not a circle.
            if ended is not None and ended.__cause__ is stop:
                ended.__cause__ = None
            stop.__cause__ = ended
        raise stop
    if ended is not None:
        raise ended
    return done[0]


@contextmanager
def stops_held() -> Iterator[list[BaseException]]:
    """The handlers of the signals run as ever, but what they raise, as Ctrl+C
    does, is left in the list: raised where Python raises it, after any line,
    it would lose the answer of the request that makes a key. In a thread where Python raises
    none of them, it does nothing."""
    stops: list[BaseException] = []

    def holding(handler: Callable[..., Any]) -> Callable[..., Any]:
        def held(*signaled: Any) -> None:
            try:
                handler(*signaled)
            except BaseException as why:  # noqa: BLE001 - raised by `run`
                stops.append(why)

        return held

    before: dict[int, tuple[Any, Any]] = {}
    try:
        for number in sorted(signal.valid_signals()):
            handler = signal.getsignal(number)
            if callable(handler):
                before[number] = (holding(handler), handler)
                try:
                    signal.signal(number, before[number][0])
                except ValueError:  # Not the main thread.
                    break
        yield stops
    finally:
        # SIGINT, the lowest there is as a rule, is held until the last.
        for held_number, (held, handler) in reversed(before.items()):
            if signal.getsignal(held_number) is held:
                signal.signal(held_number, handler)


async def _run(
    client: Sender,
    start: Callable[[int, int], int],
    makes: bool,
    guard: Owned | None,
    stops: list[BaseException],
) -> Done | None:
    """The task, a request at a time. Every failure of one is told to the
    library, which knows whether a new key was made: only then does it not
    end the task. Nothing is sent once there is something in `stops`."""
    version = int(client.version)
    # Not until the task ends: a function of the client may close the guard.
    with nullcontext(0) if guard is None else guard._use() as handle:
        steps = c_void_p(start(handle, version))
    failures: list[BaseException] = []
    sent = False  # whether the server may have a request of the task
    try:
        if isinstance(client, ByHand):
            await client.begun()
        while True:
            step = _next(steps, failures)
            try:
                if step.operation == 0:
                    return _done(step)
                if not stops:
                    failure = await _exchange(client, steps, step, stops, makes)
                    if isinstance(failure, KmipError) and failure.nothing_was_sent:
                        failure.nothing_was_sent = not sent
                    else:
                        sent = True
                    if failure is not None:
                        failures.append(failure)
                        if not isinstance(failure, Exception):
                            stops.append(failure)
                elif makes:
                    failures.append(stops[0])
                    _tell(steps, None, stops[0], stopped=True)
                else:
                    return None
            finally:
                lib().kmip_agility_step_free(byref(step))
    finally:
        lib().kmip_agility_steps_free(steps)


def _done(step: _ffi.Step) -> Done:
    """What a task gave, copied: the step is freed."""
    text = _text(step.json)
    one, other = step.signatures
    return Done(
        identifier_of(step.unique_identifier),
        None if text is None else json.loads(text),
        encrypted_of(step.encrypted),
        (signature_of(one), signature_of(other)) if one and other else None,
        checks_of(step.checks, step.check_whys),
        step.created,
        tuple(left_of(step.left[index]) for index in range(step.left_count)),
    )


async def answered(
    client: Sender,
    kind: str,
    sent: Any,
    stops: list[BaseException],
    makes: bool = True,
    *,
    call: Call | None = None,
) -> Any:
    """What `client.send` (`kind` is "") or `send_raw` ("_raw") gives for `sent`,
    as `call` says, or what `sent` gives, if it is a batch. The end of the
    asyncio task waits for it in `stops`, as a signal does, if the task `makes`
    an object: the answer may name a new key. If not, it ends the request."""
    given = (sent,) if call is None else (sent, call)
    if isinstance(sent, Batch):
        return sent.send()
    if isinstance(sent, AsyncBatch) and not makes:
        return await sent.send()
    if isinstance(client, Now) or not makes:
        return await getattr(client, "send" + kind)(*given)
    # The future of the pool, and not a task made for it: who cancels every
    # task, as the end of `asyncio.run` does, would cancel the request too,
    # and its answer would be lost.
    answer: asyncio.Future[Any] = (
        sent._answer()
        if isinstance(sent, AsyncBatch)
        else getattr(client, "_answer" + kind)(*given)
    )
    while not answer.done():
        try:
            await asyncio.wait([answer])
        # Sonar wants it raised here (S7497): `run` raises it, once the answer is kept.
        except asyncio.CancelledError as why:  # NOSONAR
            stops.append(why)
    return answer.result()


async def _exchange(
    client: Sender, steps: c_void_p, step: _ffi.Step, stops: list[BaseException], makes: bool
) -> BaseException | None:
    """Sends the request of `step`, or all in one message if there are
    several, and tells the library their answers, or what was raised instead:
    that of the first that failed is returned."""
    if isinstance(client, ByHand):
        return await _by_hand(steps, step)
    try:
        if not step.next and not step.ephemeral:
            call = Call(_send_once=True) if step.send_once else None
            answer = await answered(client, "_raw", _request(step), stops, makes, call=call)
            _tell(steps, answer.encode(), None)
            return None
        batch = client.batch()
        receipts = []
        part = pointer(step)
        while part:
            if part.contents.operation not in (Operation.DECRYPT, Operation.ENCRYPT):
                raise _unknown(part.contents.operation)  # `_payload` would lose its answer.
            receipts.append(batch.add(_request(part.contents)))
            if part.contents.ephemeral:
                batch.ephemeral(receipts[-1])
            if part.contents.send_once:
                batch._send_once = True
            part = part.contents.next
        results = await answered(client, "", batch, stops, makes)
        failures = [results.error(receipt) for receipt in receipts]
        payloads = [
            None if failure is not None else _payload(results.get(receipt))
            for receipt, failure in zip(receipts, failures, strict=True)
        ]
    except BaseException as why:  # noqa: BLE001 - told to the library, and raised by `run`
        _tell(steps, None, why)
        return why
    for payload, failure in zip(payloads, failures, strict=True):
        _tell(steps, payload, failure)
    return next(filter(None, failures), None)


async def _by_hand(steps: c_void_p, step: _ffi.Step) -> BaseException | None:
    """`_exchange` with a program that sends the requests itself (`Steps`)."""
    try:
        asked = []
        part = pointer(step)
        while part:
            its = part.contents
            asked.append(Step(_request(its), its.ephemeral, its.send_once))
            part = part.contents.next
        given = [
            (None, one)
            if isinstance(one, BaseException)
            else (one.encode() if isinstance(one, Item) else _payload(one), None)
            for one in await Asked(asked)
        ]
    except BaseException as why:  # noqa: BLE001 - told to the library, and raised by `run`
        _tell(steps, None, why)
        return why
    for payload, failure in given:
        _tell(steps, payload, failure)
    return next((failure for _, failure in given if failure is not None), None)


def _payload(response: Any) -> bytes:
    """The answer of a *Decrypt* or an *Encrypt* of a batch as a payload: what
    the library reads of it, which is all but the identifier it asked with."""
    fields = (
        (Tag.DATA, response.data),
        (Tag.IV_COUNTER_NONCE, getattr(response, "iv_counter_nonce", None)),
        (
            Tag.AUTHENTICATED_ENCRYPTION_TAG,
            getattr(response, "authenticated_encryption_tag", None),
        ),
    )
    items = [Item.bytes(tag, value) for tag, value in fields if value is not None]
    return Item.structure(Tag.RESPONSE_PAYLOAD, *items).encode()


def _tell(
    steps: c_void_p,
    payload: bytes | None,
    failure: BaseException | None,
    stopped: bool = False,
) -> None:
    """Gives the library an answer, or why there is none. After the failure of
    a connection, or an order to stop before the request was sent (`stopped`), it
    asks for nothing more than it has to."""
    told = None
    if failure is not None:
        try:
            text = str(failure) or type(failure).__name__
        except BaseException:  # noqa: BLE001 - the library has to be told all the same
            text = type(failure).__name__
        told = _ffi.Failure(
            size=sizeof(_ffi.Failure),
            message=text.replace("\0", "").encode("utf-8", "replace"),
            connection_lost=stopped,
            nothing_was_sent=stopped,
        )
        if isinstance(failure, KmipError) and not stopped:
            told.status = failure.kind
            told.result_status = failure.result_status or 0
            told.result_reason = failure.result_reason or 0
            told.connection_lost = failure.is_connection_failure
            told.nothing_was_sent = failure.nothing_was_sent
            value = failure.correlation_value
            if value:
                told.correlation_value = _ffi.Bytes(value, len(value))
    lib().kmip_agility_steps_answer(
        steps, payload, len(payload or b""), None if told is None else byref(told)
    )


def _next(steps: c_void_p, failures: list[BaseException]) -> _ffi.Step:
    """The next request, or the end; that of the `failures` itself, if the task
    ends with it."""
    step = _ffi.Step(size=sizeof(_ffi.Step))
    try:
        check(lambda error: lib().kmip_agility_steps_next(steps, byref(step), error))
    except AgilityError as error:
        # Counted from the last one.
        cause = failures[-error._cause] if 0 < error._cause <= len(failures) else None
        if error.status == SENDING and cause is not None:
            raise cause from None
        raise error from cause
    return step


def _request(step: _ffi.Step) -> Request[Any]:
    """The request of `step`, typed. A field this package does not know is an
    error: without it the request would ask for something else."""
    operation, key = step.operation, identifier_of(step.unique_identifier)
    offset = step.offset if step.has_offset else None
    items = list(read_item(step.items, step.items_len))
    fields = {field.tag: field for field in read_item(step.fields, step.fields_len)}

    def taken(tag: Tag) -> bytes | None:
        # One of another type is left, and so is not known.
        data = fields[tag].get_bytes() if tag in fields else None
        if data is not None:
            del fields[tag]
        return data

    def enumeration(tag: Tag) -> int:
        value = fields[tag].get_enumeration() if tag in fields else None
        if value is not None:
            del fields[tag]
        return value or 0

    def listed(tag: Tag) -> Attributes | None:
        field = fields.pop(tag, None)
        return None if field is None else Attributes(*field)

    request: Request[Any] | None = None
    if operation == Operation.LOCATE:
        mask = (
            fields[Tag.STORAGE_STATUS_MASK].get_integer()
            if Tag.STORAGE_STATUS_MASK in fields
            else None
        )
        if mask is not None:
            del fields[Tag.STORAGE_STATUS_MASK]
        request = LocateRequest(
            storage_status_mask=mask,
            maximum_items=step.maximum_items or None,
            offset_items=step.offset_items or None,
            attributes=Attributes(*items),
        )
    elif operation == Operation.GET_ATTRIBUTES:
        request = GetAttributesRequest(unique_identifier=key, attribute_references=items)
    elif operation == Operation.QUERY:
        request = QueryRequest(query_functions=[enumeration(Tag.QUERY_FUNCTION)])
    elif operation == Operation.ACTIVATE:
        request = ActivateRequest(unique_identifier=key)
    elif operation == Operation.RE_KEY:
        request = ReKeyRequest(unique_identifier=key, offset=offset)
    elif operation == Operation.RE_KEY_KEY_PAIR:
        request = ReKeyKeyPairRequest(private_key_unique_identifier=key, offset=offset)
    elif operation == Operation.ADD_ATTRIBUTE:
        request = AddAttributeRequest(unique_identifier=key, new_attribute=items[0])
    elif operation == Operation.MODIFY_ATTRIBUTE:
        request = ModifyAttributeRequest(
            unique_identifier=key, new_attribute=items[0], current_attribute=items[1]
        )
    elif operation == Operation.DELETE_ATTRIBUTE:
        request = DeleteAttributeRequest(unique_identifier=key, current_attribute=items[0])
    elif operation == Operation.CREATE and Tag.OBJECT_TYPE in fields:
        kind = fields.pop(Tag.OBJECT_TYPE).get_enumeration() or 0
        request = CreateRequest(object_type=kind, attributes=Attributes(*items))
    elif operation == Operation.CREATE_KEY_PAIR:
        request = CreateKeyPairRequest(
            common_attributes=listed(Tag.COMMON_ATTRIBUTES),
            private_key_attributes=listed(Tag.PRIVATE_KEY_ATTRIBUTES),
            public_key_attributes=listed(Tag.PUBLIC_KEY_ATTRIBUTES),
        )
    elif operation == Operation.GET:
        request = GetRequest(unique_identifier=key)
    elif operation == Operation.CERTIFY:
        request = CertifyRequest(
            unique_identifier=key,
            certificate_request_type=enumeration(Tag.CERTIFICATE_REQUEST_TYPE),
            certificate_request_value=taken(Tag.CERTIFICATE_REQUEST_VALUE),
            attributes=listed(Tag.ATTRIBUTES),
        )
    elif operation == Operation.RE_CERTIFY:
        request = ReCertifyRequest(
            unique_identifier=key,
            certificate_request_type=enumeration(Tag.CERTIFICATE_REQUEST_TYPE),
            certificate_request_value=taken(Tag.CERTIFICATE_REQUEST_VALUE),
            offset=offset,
            attributes=listed(Tag.ATTRIBUTES),
        )
    elif operation in _WITH_DATA and Tag.DATA in fields:
        of = fields[Tag.DATA].get_enumeration()
        if of is not None:
            del fields[Tag.DATA]
        data = taken(Tag.DATA) if of is None else DataSource.output_of(of)
        kind_of, names = _WITH_DATA[operation]
        request = kind_of(
            unique_identifier=key,
            cryptographic_parameters=fields.pop(Tag.CRYPTOGRAPHIC_PARAMETERS, None),
            data=data,
            **{name: taken(Tag[name.upper()]) for name in names},
        )
    if request is None or fields:
        raise _unknown(operation)
    return request


def _unknown(operation: int) -> AgilityError:
    return AgilityError(
        INTERNAL, f"kmipkit-agility: a request this package does not know ({operation})"
    )


#: The requests that have data, and what else each may have.
_WITH_DATA: dict[int, tuple[Any, tuple[str, ...]]] = {
    Operation.ENCRYPT: (
        EncryptRequest,
        ("iv_counter_nonce", "authenticated_encryption_additional_data"),
    ),
    Operation.DECRYPT: (
        DecryptRequest,
        (
            "iv_counter_nonce",
            "authenticated_encryption_additional_data",
            "authenticated_encryption_tag",
        ),
    ),
    Operation.SIGN: (SignRequest, ()),
    Operation.SIGNATURE_VERIFY: (SignatureVerifyRequest, ("signature_data",)),
}


def _text(address: int | None) -> str | None:
    """A text of a step, which is not freed: the step is."""
    return string_at(address).decode("utf-8") if address else None


def state_of(number: int | None) -> State | int | None:
    return None if number is None else known(State, number)


def _key(value: dict[str, Any]) -> Created:
    return Created(
        identifier(value["unique_identifier"], value.get("unique_identifier_kind")),
        identifier_in(value, "public_key"),
    )


def identifier_in(value: dict[str, Any], name: str) -> str | Id | None:
    """The identifier `name` of the library's JSON, of the kind next to it."""
    return None if value[name] is None else identifier(value[name], value.get(name + "_kind"))


def rotated_of(value: dict[str, Any]) -> Rotated:
    """The rotation the library's JSON says."""
    created, replaced = value["created"], value["replaced"]
    return Rotated(
        _key(created),
        state_of(created["state"]),
        state_of(created["public_state"]),
        _key(replaced),
        state_of(replaced["state"]),
        state_of(replaced["public_state"]),
        problems_of(value["problems"]),
    )


def plan_of(value: dict[str, Any]) -> MigrationPlan:
    """The plan the library's JSON says."""
    replaced, replacement = _planned(value["replaced"]), _planned(value["replacement"])
    return MigrationPlan(
        value["recipe"],
        value["name"],
        replaced,
        value["replaced_public"] and _planned(value["replaced_public"]),
        replacement,
        value["replacement_public"] and _planned(value["replacement_public"]),
        value["goes_on"],
        None
        if value["certificates"] is None
        else [
            identifier(one["unique_identifier"], one["unique_identifier_kind"])
            for one in value["certificates"]
        ],
        _usage(value["other_operation"]),
        value["trial"],
        value["text"],
    )


def _planned(value: dict[str, Any]) -> PlannedKey:
    algorithm = value["algorithm"]
    return PlannedKey(
        identifier_in(value, "unique_identifier"),
        None if algorithm is None else known(CryptographicAlgorithm, algorithm),
        value["length"],
        _usage(value["usage"]),
        state_of(value["state"]),
    )


def _usage(bits: int | None) -> CryptographicUsageMask | None:
    return None if bits is None else CryptographicUsageMask(bits)


def problems_of(value: list[dict[str, Any]]) -> list[RotationProblem]:
    return [
        RotationProblem(RotationProblemKind(problem["kind"]), problem["message"])
        for problem in value
    ]


def inventory_of(value: dict[str, Any]) -> Inventory:
    """The inventory the library's JSON says."""
    return Inventory(
        [_inventory_key(key) for key in value["keys"]], value["complete"], json.dumps(value)
    )


def _key_json(key: InventoryKey) -> dict[str, Any]:
    # No export says the kind of the identifier.
    said = {**vars(key), "unique_identifier": bare(key.unique_identifier)}
    if key.made_under is MadeUnder.NOT_ASKED:
        for name in ("made_under", "policies", "recipe", "today", "due"):
            del said[name]
        return said
    said["made_under"] = key.made_under.value
    said["policies"] = [vars(policy) for policy in key.policies]
    said["today"] = {**vars(key.today), "rules": key.today.rules.value}
    return said


def _inventory_key(key: dict[str, Any]) -> InventoryKey:
    # Without policies, what is said of them is not there.
    today, algorithm = key.get("today", {"rules": "not asked"}), key["algorithm"]
    return InventoryKey(
        identifier(key["unique_identifier"], key.get("unique_identifier_kind")),
        known(ObjectType, key["object_type"]),
        key["names"],
        state_of(key["state"]),
        None if algorithm is None else known(CryptographicAlgorithm, algorithm),
        key["length"],
        MadeUnder(key.get("made_under", "not asked")),
        [
            MarkedPolicy(one["name"], one["version"], one["serial"])
            for one in key.get("policies", [])
        ],
        key.get("recipe"),
        RulesToday(Rules(today["rules"]), today.get("policy"), today.get("rule"), today.get("why")),
        key.get("due"),
        key["error"],
        key.get("quantum_safe"),
    )
