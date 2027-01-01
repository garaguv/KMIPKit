"""The common tests (test_common_cases.py) of rotating a key or a pair in one call."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Iterator

import pytest

from kmipkit import AnswerKept, AsyncPool, Client, Id, Item, KmipError, Refused, RotatedKey
from kmipkit.constants import KeyPurpose, ObjectType, RecommendedCurve, State, Tag, Version

from .cases import rows
from .conftest import Servers
from .test_envelope import options


class Way:
    """A server of its own, and what rotates its keys: a client or an asynchronous
    pool."""

    def __init__(
        self,
        servers: Servers,
        port: int,
        client: Client,
        pool: AsyncPool | None,
        run: Callable[..., object],
    ) -> None:
        self.servers, self.port = servers, port
        self.client, self.pool, self.run = client, pool, run

    def key(self, *, active: bool = True) -> str | Id:
        made = self.client.create_aes_key(
            256, KeyPurpose.ENCRYPT, name="rotated", active=active
        ).unique_identifier
        assert made is not None
        return made

    def pair(self) -> tuple[str | Id, str | Id]:
        pair = self.client.create_ec_key_pair(
            RecommendedCurve.P_256,
            KeyPurpose.SIGN,
            name=("rotated", "rotated-public"),
            active=True,
        )
        private, public = pair.private_key_unique_identifier, pair.public_key_unique_identifier
        assert private is not None and public is not None
        return private, public

    def rotate(self, key: str | Id) -> RotatedKey:
        if self.pool is None:
            return self.client.rotate_key(key)
        rotated = self.run(self.pool.rotate_key(key))
        assert isinstance(rotated, RotatedKey)
        return rotated


def ways(servers: Servers, script: str) -> Iterator[Way]:
    for asynchronous in (False, True):
        given = options(servers)
        given.port = port = servers.script(script)
        given.version = Version.V3_0 if script.startswith("rotates-3.0") else Version.V2_1
        with Client(given) as client:
            if not asynchronous:
                yield Way(servers, port, client, None, lambda: None)
                continue
            loop = asyncio.new_event_loop()
            pool = AsyncPool(given, 1)
            yield Way(servers, port, client, pool, loop.run_until_complete)
            loop.run_until_complete(pool.aclose())
            loop.close()


def old_of(way: Way, script: str) -> tuple[str | Id, str]:
    """The key that a line rotates, or the private one of its pair, and how."""
    if "ReKeyKeyPair" in script:
        return way.pair()[0], "ReKeyKeyPair"
    return way.key(), "ReKey"


def are_left(error: KmipError, operation: str) -> None:
    """What is left is the new key, or both of a pair, with the names of the old ones."""
    assert error.values is not None
    left = [(one.object_type, one.name) for one in error.values.left]
    if operation == "ReKey":
        assert left == [(ObjectType.SYMMETRIC_KEY, "rotated")]
    else:
        private = (ObjectType.PRIVATE_KEY, "rotated")
        assert left == [private, (ObjectType.PUBLIC_KEY, "rotated-public")]


def sure(is_sure: bool) -> str:
    return "yes" if is_sure else "no"


def said(error: KmipError) -> str:
    assert error.values is not None and error.values.interrupted
    return ",".join(f"{int(one.operation)}:{sure(one.sure)}" for one in error.values.done)


def test_common_rotate_key_takes_the_place_of_the_old(servers: Servers) -> None:
    for (script,) in rows("rotate_key_takes_the_place_of_the_old"):
        for way in ways(servers, script):
            old = way.key()
            first = way.rotate(old)
            assert str(first.replaced) == str(old) != str(first.unique_identifier)
            second = way.rotate(Id.name("rotated"))
            assert str(second.replaced) == str(first.unique_identifier)
            for rotated in (first, second):
                assert rotated.problems == ()
                assert (rotated.state, rotated.replaced_state) == (State.ACTIVE, State.ACTIVE)
                assert rotated.public_key is None and rotated.replaced_public_key is None


def test_common_rotate_key_of_a_pair(servers: Servers) -> None:
    for (script,) in rows("rotate_key_of_a_pair"):
        for way in ways(servers, script):
            private, public = way.pair()
            rotated = way.rotate(private)
            assert rotated.problems == ()
            old = {str(rotated.replaced), str(rotated.replaced_public_key)}
            assert old == {str(private), str(public)}
            new = {str(rotated.unique_identifier), str(rotated.public_key)}
            assert len(new) == 2 and not new & old
            assert (rotated.state, rotated.public_state) == (State.ACTIVE, State.ACTIVE)
            assert rotated.replaced_state == rotated.replaced_public_state == State.ACTIVE


def test_common_rotate_key_says_the_problems(servers: Servers) -> None:
    for script, kinds, state in rows("rotate_key_says_the_problems"):
        for way in ways(servers, script):
            old = way.key()
            rotated = way.rotate(old)
            assert ",".join(str(int(one.kind)) for one in rotated.problems) == kinds.strip("-")
            assert rotated.state == (None if state == "-" else int(state)), script
            for problem in rotated.problems:
                text = str(problem)
                assert str(old) in text or str(rotated.unique_identifier) in text, text


def test_common_rotate_key_refused_before(servers: Servers) -> None:
    for what, words in rows("rotate_key_refused_before"):
        for way in ways(servers, "rotates"):
            key: str | Id = Id.name("nothing")
            if what == "pre-active":
                key = way.key(active=False)
            elif what == "stopped":
                key = way.key()
                way.client.add_attribute(key, Item.date_time(Tag.PROTECT_STOP_DATE, 1))
            elif what == "public":
                _, key = way.pair()
            elif what == "several":
                way.key()
                way.key()
                key = Id.name("rotated")
            said_of, before = words.replace("_", " "), 0
            if what == "replaced":
                key = way.key()
                said_of, before = f"{said_of} {way.rotate(key).unique_identifier}", 1
            with pytest.raises(Refused) as raised:
                way.rotate(key)
            assert said_of in str(raised.value)
            assert raised.value.values is None or not raised.value.values.interrupted
            assert servers.sent(way.port, "ReKey") == before


def test_common_rotate_key_without_an_answer(servers: Servers) -> None:
    for script, during, done, is_sure, known in rows("rotate_key_without_an_answer"):
        for way in ways(servers, script):
            old, operation = old_of(way, script)
            with pytest.raises(KmipError) as raised:
                way.rotate(old)
            assert said(raised.value) == done
            values = raised.value.values
            assert values is not None and not values.may_repeat
            assert values.during == int(during)
            assert str(values.done[0].object) == str(old)
            are_left(raised.value, operation)
            for left in values.left:
                assert (sure(left.sure), sure(left.object is not None)) == (is_sure, known)
            assert servers.sent(way.port, operation) == 1


def test_common_rotate_key_cancelled_says_what_was_done(servers: Servers) -> None:
    for script, done in rows("rotate_key_cancelled_says_what_was_done"):
        for way in ways(servers, script):
            if way.pool is None:
                continue
            (old, operation), pool = old_of(way, script), way.pool

            async def cancelled(
                way: Way, pool: AsyncPool, old: str | Id, operation: str, done: str
            ) -> None:
                rotated = asyncio.ensure_future(pool.rotate_key(old))
                for _ in range(1000):
                    await asyncio.sleep(0.005)
                    if way.servers.sent(way.port, operation) == 1:
                        break
                rotated.cancel()
                with pytest.raises(asyncio.CancelledError) as raised:
                    await rotated
                error = raised.value.__cause__
                assert isinstance(error, KmipError) and said(error) == done
                are_left(error, operation)
                assert error.values is not None
                assert not any(left.sure for left in error.values.left)
                assert "before it was sent" not in str(error)

            way.run(cancelled(way, pool, old, operation, done))


def test_a_rotation_that_had_ended_is_told(servers: Servers) -> None:
    for way in ways(servers, "rotates"):
        if way.pool is None:
            continue
        old, pool = way.key(), way.pool

        async def main(pool: AsyncPool, old: str | Id) -> object:
            rotating = asyncio.ensure_future(pool.rotate_key(old))
            await asyncio.sleep(0)
            time.sleep(0.5)
            rotating.cancel()
            with pytest.raises(asyncio.CancelledError) as raised:
                await rotating
            kept = raised.value.__cause__
            assert isinstance(kept, AnswerKept)
            return kept.answer

        rotated = way.run(main(pool, old))
        assert isinstance(rotated, RotatedKey) and str(rotated.replaced) == str(old)
