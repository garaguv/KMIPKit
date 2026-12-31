"""Keys by name, their rotation and the inventory, with the client of the
core's package: what is asked, what fails, and that no failure after the
*Re-key* loses the new key."""

from __future__ import annotations

import json
import signal
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from ctypes import byref, c_void_p
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest
from kmipkit import Batch, BatchResults, Call, Client, Id, Item, KmipError, Refuse, Request, Verdict
from kmipkit.constants import CryptographicAlgorithm, ObjectType, Operation, State, Tag

import kmipkit_agility as agility
from kmipkit_agility import (
    AgilityError,
    Guard,
    Inventory,
    MadeUnder,
    Mode,
    Policy,
    Rotated,
    RotationProblemKind,
    Rules,
    Steps,
)
from kmipkit_agility._ffi import lib
from kmipkit_agility._owned import owned_text
from kmipkit_agility.rotation import inventory_of, rotated_of

from .conftest import Server
from .test_agility import options

POLICY = """\
format: 1
name: orders
serial: 1
recipes:
  dek:
    object_type: Symmetric Key
    rotate_every: 90 days
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
  short:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 128}
  signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}
"""


class Between:
    """A client that calls `before(request)` before each request, and may
    change the payload of the answer: what the guard uses of a `Client`."""

    def __init__(
        self,
        client: Client,
        before: Callable[[Request[Any]], None] = lambda request: None,
        after: Callable[[Item], Item] = lambda payload: payload,
    ) -> None:
        self._client, self._before, self._after = client, before, after
        self.version = client.version
        self.sent: list[int] = []

    def send_raw(self, request: Request[Any], call: Call | None = None) -> Item:
        self._before(request)
        self.sent.append(request.OPERATION)
        return self._after(self._client.send_raw(request, call))

    def batch(self) -> Batch:
        batch = self._client.batch()
        send = batch.send

        def told() -> BatchResults:
            for request in batch.requests:
                self._before(request)
                self.sent.append(request.OPERATION)
            return send()

        batch.send = told  # type: ignore[method-assign]
        return batch


def by_hand(steps: Steps[Any], client: Client) -> Any:
    """Does the task to its end with `client`."""
    while asked := steps.next():
        if len(asked) == 1:
            try:
                steps.answer(client.send_raw(asked[0].request))
            except KmipError as why:
                steps.fail(why)  # The server may have to refuse it.
            continue
        batch = client.batch()
        receipts = [batch.add(step.request) for step in asked]
        for step, receipt in zip(asked, receipts, strict=True):
            if step.ephemeral:
                batch.ephemeral(receipt)
        results = batch.send()
        for receipt in receipts:
            steps.answer(results.get(receipt))
    return steps.result()


def make(guard: Guard, client: Client, recipe: str, name: str) -> str | Id:
    """An Active key, or pair, of `recipe`: its identifier."""
    made = guard.create_key(client, recipe, name)
    client.activate(made.unique_identifier)
    if made.public_key is not None:
        client.activate(made.public_key)
    return str(made.unique_identifier)


@contextmanager
def connected(server: Server, port: int = 0) -> Iterator[tuple[Guard, Client]]:
    with (
        Policy.from_yaml(POLICY) as policy,
        Guard(policy, Mode.ENFORCE) as guard,
        Client(options(server, port=port or server.port, request_hook=guard.hook)) as client,
    ):
        yield guard, client


def test_a_key_is_rotated_and_found_by_its_name(server: Server) -> None:
    with connected(server) as (guard, client):
        old = make(guard, client, "dek", "python-orders")
        assert guard.key(client, "python-orders") == old
        assert guard.rotate_if_due(client, "dek", "python-orders") is None

        rotated = guard.rotate(client, "dek", "python-orders")
        new = rotated.created.unique_identifier
        assert new != old and rotated.replaced.unique_identifier == old
        assert (rotated.state, rotated.replaced_state) == (State.ACTIVE, State.ACTIVE)
        assert (rotated.public_state, rotated.created.public_key) == (None, None)
        assert rotated.problems == []
        assert guard.key(client, "python-orders") == new

        # Old enough, it is due.
        client.set_attribute(new, Item.date_time(Tag.INITIAL_DATE, int(time.time()) - 100 * 86400))
        due = guard.rotate_if_due(client, "dek", "python-orders")
        assert due is not None and due.replaced.unique_identifier == new

        # With an Offset the name leads to no Active key until it passes.
        later = guard.rotate(client, "dek", "python-orders", offset=3600)
        assert later.state == State.PRE_ACTIVE and later.problems == []
        with pytest.raises(AgilityError) as waits:
            guard.key(client, "python-orders")
        assert waits.value.status == agility.NOT_FOUND
        assert str(later.created.unique_identifier) in str(waits.value)
        for wrong in (-1, 1 << 32):
            with pytest.raises(ValueError):
                guard.rotate(client, "dek", "python-orders", offset=wrong)


def test_a_pair_is_rotated_whole_and_marked_again(server: Server) -> None:
    with connected(server, server.pairs) as (guard, client):
        make(guard, client, "signing", "python-signer")
        # Another version in force: the mark of both new keys is modified.
        with Policy.from_yaml(POLICY.replace("serial: 1", "serial: 2")) as policy:
            guard.set_policy(policy)
        watched: Any = Between(client)
        rotated = guard.rotate(watched, "signing", "python-signer")
        assert rotated.problems == []
        assert watched.sent.count(Operation.RE_KEY_KEY_PAIR) == 1
        assert watched.sent.count(Operation.MODIFY_ATTRIBUTE) == 2
        assert (rotated.state, rotated.public_state) == (State.ACTIVE, State.ACTIVE)
        assert (rotated.replaced_state, rotated.replaced_public_state) == (2, 2)
        public = rotated.created.public_key
        assert public is not None and public != rotated.replaced.public_key
        assert guard.key(client, "python-signer-public") == public
        marks = {key.unique_identifier: key for key in guard.inventory(client).keys}
        assert marks[public].made_under is MadeUnder.IN_FORCE
        assert marks[rotated.replaced.unique_identifier].made_under is MadeUnder.OTHER


def test_each_kind_of_error(server: Server) -> None:
    def status(task: Callable[[], object]) -> int:
        with pytest.raises(AgilityError) as failed:
            task()
        assert str(failed.value)
        return failed.value.status

    # A server which takes a name twice.
    with connected(server, server.forgets) as (guard, client):
        assert status(lambda: guard.key(client, "python-nobody")) == agility.NOT_FOUND
        for _ in range(2):
            make(guard, client, "dek", "python-twice")
        assert status(lambda: guard.key(client, "python-twice")) == agility.SEVERAL
        key = make(guard, client, "short", "python-errors")

        def rotate(recipe: str, through: Any = client) -> int:
            return status(lambda: guard.rotate(through, recipe, "python-errors"))

        assert rotate("dek") == agility.NOT_AS_RECIPE
        assert rotate("nothing") == agility.REFUSED
        hides: Any = Between(client, after=without_length)
        assert rotate("short", hides) == agility.NOT_KNOWN
        client.set_attribute(key, Item.date_time(Tag.PROTECT_STOP_DATE, int(time.time()) - 60))
        assert rotate("short") == agility.EXPIRED
        assert Operation.RE_KEY not in hides.sent


def without_length(payload: Item) -> Item:
    """The payload without any *Cryptographic Length*."""
    if not payload.child(Tag.ATTRIBUTES):
        return payload
    fields = [
        Item.structure(Tag.ATTRIBUTES, *(a for a in field if a.tag != Tag.CRYPTOGRAPHIC_LENGTH))
        if field.tag == Tag.ATTRIBUTES
        else field
        for field in payload
    ]
    return Item.structure(payload.tag, *fields)


class Stopped(Exception):
    """Of the program, not of the library."""


class Unsayable(Stopped):
    def __str__(self) -> str:
        raise LookupError("it has no text")


def test_no_failure_after_the_re_key_loses_the_new_key(server: Server) -> None:
    with connected(server) as (guard, client):

        def from_request(number: int, name: str) -> tuple[Any, Any]:
            make(guard, client, "dek", name)
            count = iter(range(1000))

            def stop(request: Request[Any]) -> None:
                del request
                if next(count) >= number:
                    raise (Unsayable if number % 2 else Stopped)("the program stopped")

            through: Any = Between(client, stop)
            try:
                return guard.rotate(through, "dek", name), through.sent
            except Stopped as raised:  # the program's own exception, not a copy
                return raised, through.sent

        before = after = 0
        for number in range(100):
            result, sent = from_request(number, f"python-stopped-{number}")
            if Operation.RE_KEY not in sent:
                before += 1
                assert isinstance(result, Stopped)
                continue
            assert result.created.unique_identifier
            if not result.problems:
                break
            after += 1
            assert result.problems[0].kind is RotationProblemKind.UNREAD
            said = "Unsayable" if number % 2 else "the program stopped"
            assert said in result.problems[0].message
        assert before >= 2 and after >= 2


def test_what_the_program_closes_or_stops_under_way(server: Server) -> None:
    def rotate(name: str, act: Callable[[Guard, Client], None]) -> Rotated:
        """A rotation during which `act` runs, right after the Re-key."""
        with connected(server) as (guard, client):
            make(guard, client, "dek", name)

            def after(payload: Item) -> Item:
                if through.sent[-1] == Operation.RE_KEY:
                    act(guard, client)
                return payload

            through: Any = Between(client, after=after)
            return guard.rotate(through, "dek", name)

    # The guard closed: what is under way has its own.
    assert rotate("python-guard", lambda guard, client: guard.close()).created.unique_identifier
    # The client closed.
    closed = rotate("python-client", lambda guard, client: client.close())
    assert closed.state is None and "closed" in closed.problems[0].message

    # The hook refuses from then on.
    def no_more(message: Item) -> Verdict:
        del message
        return Refuse("no more")

    refused = rotate("python-hook", lambda guard, client: client.set_request_hook(no_more))
    assert "no more" in refused.problems[0].message


@pytest.fixture
def ctrl_c() -> Iterator[Callable[[], None]]:
    """What Ctrl+C does, on every system, in the line that calls it."""
    before = signal.signal(signal.SIGINT, signal.default_int_handler)
    yield lambda: signal.raise_signal(signal.SIGINT)
    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler
    signal.signal(signal.SIGINT, before)


def test_ctrl_c_while_the_re_key_is_answered_carries_the_new_key(
    server: Server, ctrl_c: Callable[[], None]
) -> None:
    with connected(server) as (guard, client):
        make(guard, client, "dek", "python-ctrl-c")

        def answered(payload: Item) -> Item:
            if through.sent[-1] == Operation.RE_KEY:
                ctrl_c()
                ctrl_c()  # The second one changes nothing.
            return payload

        through: Any = Between(client, after=answered)
        with pytest.raises(KeyboardInterrupt) as interrupted:
            guard.rotate(through, "dek", "python-ctrl-c")
        rotated: Rotated = interrupted.value.rotated  # type: ignore[attr-defined]
        assert through.sent[-1] == Operation.RE_KEY, "nothing is sent after it"
        assert rotated.created.unique_identifier == guard.key(client, "python-ctrl-c")

        # In the hook of the client: the request goes on.
        def hook(message: Item) -> Verdict:
            operation = message.find(Tag.OPERATION)
            if operation is not None and operation.get_enumeration() == Operation.RE_KEY:
                ctrl_c()
            return guard.decide(message)

        client.set_request_hook(hook)
        with pytest.raises(KeyboardInterrupt) as interrupted:
            guard.rotate(client, "dek", "python-ctrl-c")
        rotated = interrupted.value.rotated  # type: ignore[attr-defined]
        assert rotated.created.unique_identifier == guard.key(client, "python-ctrl-c")

        # The Re-key fails: what became of it is the cause.
        def fails(request: Request[Any]) -> None:
            if request.OPERATION == Operation.RE_KEY:
                ctrl_c()
                raise TimeoutError("no answer")

        failing: Any = Between(client, fails)
        with pytest.raises(KeyboardInterrupt) as interrupted:
            guard.rotate(failing, "dek", "python-ctrl-c")
        assert not hasattr(interrupted.value, "rotated")
        assert isinstance(interrupted.value.__cause__, TimeoutError)


def test_ctrl_c_is_not_taken_for_another_failure(
    server: Server, ctrl_c: Callable[[], None]
) -> None:
    with connected(server) as (guard, client):
        make(guard, client, "dek", "python-one")
        make(guard, client, "dek", "python-two")

        def stopping(operation: int) -> Any:
            def answered(payload: Item) -> Item:
                if through.sent[-1] == operation:
                    ctrl_c()
                return payload

            through: Any = Between(client, after=answered)
            return through

        # It would be NOT_FOUND: the library asks twice when no key is Active.
        for task in (
            lambda through: guard.key(through, "python-nobody"),
            lambda through: guard.rotate(through, "dek", "python-nobody"),
        ):
            through = stopping(Operation.LOCATE)
            with pytest.raises(KeyboardInterrupt):
                task(through)
            assert len(through.sent) == 1
        # And this an inventory whose keys could not be read.
        through = stopping(Operation.GET_ATTRIBUTES)
        with pytest.raises(KeyboardInterrupt):
            guard.inventory(through)
        assert through.sent.count(Operation.GET_ATTRIBUTES) == 1


def test_the_handler_of_a_signal_runs_at_once(server: Server) -> None:
    asked: list[int] = []
    before = signal.signal(signal.SIGINT, lambda *signaled: asked.append(len(through.sent)))
    try:
        with connected(server) as (guard, client):
            make(guard, client, "dek", "python-handler")

            def answered(payload: Item) -> Item:
                if through.sent[-1] == Operation.RE_KEY:
                    signal.raise_signal(signal.SIGINT)
                    assert asked == [len(through.sent)]
                return payload

            through: Any = Between(client, after=answered)
            # One that raises nothing stops nothing.
            assert guard.rotate(through, "dek", "python-handler").problems == []
    finally:
        signal.signal(signal.SIGINT, before)


def test_an_interruption_after_the_re_key_carries_the_new_key(server: Server) -> None:
    with connected(server) as (guard, client):
        make(guard, client, "dek", "python-interrupted")

        def interrupt(request: Request[Any]) -> None:
            del request
            # Once: a second request would be sent.
            if Operation.RE_KEY in through.sent and not asked:
                asked.append(True)
                raise KeyboardInterrupt

        asked: list[bool] = []

        through: Any = Between(client, interrupt)
        with pytest.raises(KeyboardInterrupt) as interrupted:
            guard.rotate(through, "dek", "python-interrupted")
        rotated: Rotated = interrupted.value.rotated  # type: ignore[attr-defined]
        assert through.sent[-1] == Operation.RE_KEY, "nothing is sent after it"
        assert rotated.created.unique_identifier == guard.key(client, "python-interrupted")
        assert "KeyboardInterrupt" in rotated.problems[0].message


def test_the_inventory(server: Server) -> None:
    with connected(server) as (guard, client):
        mine = make(guard, client, "dek", "python-inventory")
        whole = guard.inventory(client)
        assert whole.complete
        (key,) = [key for key in whole.keys if key.unique_identifier == mine]
        assert key.object_type is ObjectType.SYMMETRIC_KEY and key.state is State.ACTIVE
        assert key.algorithm is CryptographicAlgorithm.AES and key.length == 256
        assert key.names == ["python-inventory"]
        assert (key.recipe, key.due, key.error) == ("dek", False, None)
        assert key.made_under is MadeUnder.IN_FORCE and key.today.rules is Rules.ALLOWED
        assert [(one.name, one.serial) for one in key.policies] == [("orders", 1)]
        assert key.quantum_safe is True
        assert whole.csv().startswith("unique_identifier,object_type,names,")
        assert ",python-inventory,Active,AES,256,yes," in whole.csv()
        assert '"specVersion": "1.6"' in whole.cbom()
        assert f'"bom-ref": "key:{mine}"' in whole.cbom()
        # What is written is the keys there are now: those of a server as it said
        # them, and what a program left out or changed.
        left, right = c_void_p(), c_void_p()
        for form, out in ((1, left), (2, right)):
            assert whole.json is not None
            text = whole.json.encode()
            assert lib().kmip_agility_inventory_export(text, form, byref(out), None) == 0
        assert (whole.csv(), whole.cbom()) == (owned_text(left), owned_text(right))
        renamed = replace(whole, keys=[replace(key, names=["another"], state=State.COMPROMISED)])
        assert renamed.csv().splitlines()[1:] == [
            line.replace("python-inventory,Active", "another,Compromised")
            for line in whole.csv().splitlines()
            if "python-inventory" in line
        ]
        assert len(json.loads(renamed.cbom())["components"]) == 2  # and its algorithm
        assert len(Inventory([], True).csv().splitlines()) == 1
        # The JSON it came with is not one more thing to compare.
        assert Inventory(whole.keys, True) == whole
        paged: Any = Between(client)
        assert guard.inventory(paged, page_size=1) == whole
        assert paged.sent.count(Operation.LOCATE) > len(whole.keys)

        with Policy.from_yaml(
            "format: 1\nname: orders\nrules:\n  - rule: no-aes\n    operations: [Create]\n"
            "    field: Cryptographic Algorithm\n    deny: AES\n"
        ) as stricter:
            guard.set_policy(stricter)
        (key,) = [key for key in guard.inventory(client).keys if key.unique_identifier == mine]
        assert key.made_under is MadeUnder.OTHER
        today = key.today
        assert (today.rules, today.policy, today.rule) == (Rules.REFUSED, "orders", "no-aes")
        assert today.why

        # Without a list there is no inventory: the client's own error.
        client.set_request_hook(lambda message: Refuse("no more"))
        with pytest.raises(KmipError, match="no more"):
            guard.inventory(client)


def test_a_newer_library_is_read() -> None:
    """Words and numbers this package does not know, and a key added."""
    half = {"unique_identifier": "a", "public_key": None, "state": 99, "public_state": None}
    rotated = rotated_of(
        {"created": half, "replaced": half, "problems": [{"kind": "new", "message": "m"}], "x": 1}
    )
    assert rotated.state == 99
    assert rotated.problems[0].kind is RotationProblemKind.OTHER
    key = {
        "unique_identifier": "a",
        "object_type": 77,
        "names": [],
        "state": None,
        "algorithm": 0x80000001,
        "length": None,
        "made_under": "new",
        "policies": [{"name": "n", "version": "v", "serial": 2**64 - 1}],
        "recipe": None,
        "today": {"rules": "new"},
        "due": None,
        "error": "why",
    }
    (read,) = inventory_of({"complete": False, "keys": [key]}).keys
    assert (read.object_type, read.algorithm, read.state) == (77, 0x80000001, None)
    assert read.made_under is MadeUnder.UNKNOWN and read.today.rules is Rules.UNKNOWN
    assert read.policies[0].serial == 2**64 - 1


def test_a_request_this_package_does_not_know() -> None:
    from ctypes import addressof, create_string_buffer

    from kmipkit_agility import _ffi
    from kmipkit_agility.rotation import _request

    items = Item.structure(Tag.ATTRIBUTES).encode()
    buffer = create_string_buffer(items, len(items))
    step = _ffi.Step(operation=0x7F, items=addressof(buffer), items_len=len(items))
    (step.fields, step.fields_len) = (step.items, step.items_len)
    with pytest.raises(AgilityError) as unknown:
        _request(step)
    assert unknown.value.status == agility.INTERNAL
    # A request it knows, with a field it does not.
    fields = Item.structure(
        Tag.REQUEST_PAYLOAD,
        Item.bytes(Tag.DATA, b"data"),
        Item.enumeration(Tag.OBJECT_TYPE, 2),
        Item.text(Tag.COMMENT, "new"),
    ).encode()
    held = create_string_buffer(fields, len(fields))
    (step.fields, step.fields_len) = (addressof(held), len(fields))
    for operation in (
        Operation.CREATE,
        Operation.CREATE_KEY_PAIR,
        Operation.ENCRYPT,
        Operation.DECRYPT,
        Operation.SIGN,
        Operation.SIGNATURE_VERIFY,
    ):
        step.operation = operation
        with pytest.raises(AgilityError) as unknown:
            _request(step)
        assert unknown.value.status == agility.INTERNAL
    # One it knows, of a type it does not.
    step.operation = Operation.ENCRYPT
    for tag in (Tag.DATA, Tag.IV_COUNTER_NONCE):
        wrong = [Item.integer(tag, 1)]
        if tag != Tag.DATA:
            wrong.append(Item.bytes(Tag.DATA, b"data"))
        fields = Item.structure(Tag.REQUEST_PAYLOAD, *wrong).encode()
        held = create_string_buffer(fields, len(fields))
        (step.fields, step.fields_len) = (addressof(held), len(fields))
        with pytest.raises(AgilityError) as unknown:
            _request(step)
        assert unknown.value.status == agility.INTERNAL
    # No Maximum Items is not a limit of 0.
    step.operation = Operation.LOCATE
    (step.fields, step.fields_len) = (step.items, step.items_len)
    assert _request(step).maximum_items is None  # type: ignore[attr-defined]


def test_several_requests_whose_answers_cannot_all_be_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ctypes import addressof, c_void_p, create_string_buffer, pointer

    from kmipkit_agility import _ffi, rotation

    items = Item.structure(Tag.ATTRIBUTES).encode()
    buffer = create_string_buffer(items, len(items))
    where = {"items": addressof(buffer), "items_len": len(items)}
    where |= {"fields": addressof(buffer), "fields_len": len(items)}
    last = _ffi.Step(operation=Operation.LOCATE, **where)
    step = _ffi.Step(operation=Operation.LOCATE, next=pointer(last), **where)
    told: list[object] = []
    monkeypatch.setattr(rotation, "_tell", lambda steps, payload, why: told.append(why))
    # Nothing is added to the batch, nor sent.
    client: Any = SimpleNamespace(batch=lambda: None)
    exchange = rotation._exchange(client, c_void_p(), step, [], True)
    failure = rotation.now(exchange)
    assert isinstance(failure, AgilityError)
    assert failure.status == agility.INTERNAL
    assert told == [failure]


def test_every_word_of_the_library_is_known() -> None:
    """Those of `crates/kmipkit-agility/src/steps.rs`."""
    half = {"unique_identifier": "a", "public_key": None, "state": None, "public_state": None}
    kinds = {
        "name not moved": RotationProblemKind.NAME_NOT_MOVED,
        "not active": RotationProblemKind.NOT_ACTIVE,
        "dates": RotationProblemKind.DATES,
        "replaced not active": RotationProblemKind.REPLACED_NOT_ACTIVE,
        "not marked": RotationProblemKind.NOT_MARKED,
        "unread": RotationProblemKind.UNREAD,
        "not as recipe": RotationProblemKind.NOT_AS_RECIPE,
        "not linked": RotationProblemKind.NOT_LINKED,
        "other names": RotationProblemKind.OTHER_NAMES,
        "not as replaced": RotationProblemKind.NOT_AS_REPLACED,
        "not tried": RotationProblemKind.NOT_TRIED,
        "wrong answer": RotationProblemKind.WRONG_ANSWER,
    }
    problems = [{"kind": word, "message": word} for word in kinds]
    rotated = rotated_of({"created": half, "replaced": half, "problems": problems})
    assert {problem.message: problem.kind for problem in rotated.problems} == kinds

    marks = {
        "in force": MadeUnder.IN_FORCE,
        "other": MadeUnder.OTHER,
        "unmarked": MadeUnder.UNMARKED,
        "unknown": MadeUnder.UNKNOWN,
    }
    rules = {"allowed": Rules.ALLOWED, "refused": Rules.REFUSED, "unknown": Rules.UNKNOWN}
    key = dict.fromkeys(("state", "algorithm", "length", "recipe", "due", "error"))
    key |= {"unique_identifier": "a", "object_type": 2, "names": ["n"], "policies": []}
    keys = [
        key | {"made_under": mark, "today": {"rules": rule, "why": "w"}}
        for mark in marks
        for rule in rules
    ]
    read = inventory_of({"complete": True, "keys": keys})
    assert read.complete
    assert [(one.made_under, one.today.rules) for one in read.keys] == [
        (mark, rule) for mark in marks.values() for rule in rules.values()
    ]
    assert {one.today.why for one in read.keys} == {"w"}
