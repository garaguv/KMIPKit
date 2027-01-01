"""The common tests (test_common_cases.py) of destroying an object and all trace of
it: a plan, and a purge that does what it says."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Iterator

import pytest

from kmipkit import (
    AnswerKept,
    AsyncPool,
    Client,
    Done,
    Id,
    InvalidRequest,
    KmipError,
    Name,
    PlanChanged,
    Purged,
    PurgePlan,
    RevocationReason,
)
from kmipkit.constants import KeyPurpose, Operation, RevocationReasonCode, State, Version

from .cases import rows
from .conftest import Servers
from .test_envelope import options


class Way:
    """A key named `purged`, *Active*, on a server of its own, and how it is
    planned and purged: with a client or with an asynchronous pool."""

    def __init__(self, client: Client, pool: AsyncPool | None, run: Callable[..., object]) -> None:
        self.client = client
        self.pool = pool
        self.run = run
        key = client.create_aes_key(256, KeyPurpose.ENCRYPT, name="purged").unique_identifier
        assert key is not None
        client.activate(key)
        self.key: str | Id = key

    def plan(self) -> PurgePlan:
        if self.pool is None:
            return self.client.plan_purge(self.key)
        plan = self.run(self.pool.plan_purge(self.key))
        assert isinstance(plan, PurgePlan)
        return plan

    def purge(self, plan: PurgePlan) -> Purged:
        if self.pool is None:
            return self.client.purge(plan)
        purged = self.run(self.pool.purge(plan))
        assert isinstance(purged, Purged)
        return purged

    def state(self) -> object:
        # A plan changes nothing.
        return self.client.plan_purge(self.key).state


def ways(servers: Servers, script: str) -> Iterator[Way]:
    for asynchronous in (False, True):
        given = options(servers)
        given.port = servers.script(script)
        given.version = Version.V3_0
        with Client(given) as client:
            if not asynchronous:
                yield Way(client, None, lambda: None)
                continue
            loop = asyncio.new_event_loop()
            pool = AsyncPool(given, 1)
            yield Way(client, pool, loop.run_until_complete)
            loop.run_until_complete(pool.aclose())
            loop.close()


def numbers(steps: tuple[int, ...]) -> str:
    return ",".join(str(int(step)) for step in steps)


def said(done: tuple[Done, ...]) -> str:
    return ",".join(f"{int(one.operation)}:{'yes' if one.sure else 'no'}" for one in done)


def test_common_purge_does_what_the_plan_says(servers: Servers) -> None:
    for script, steps in rows("purge_does_what_the_plan_says"):
        for way in ways(servers, script):
            plan = way.plan()
            assert (plan.kmip_version, plan.state) == ("3.0", State.ACTIVE)
            assert plan.names == ("purged",)
            assert str(way.key) in str(plan)
            assert numbers(plan.steps) == steps
            assert way.state() == State.ACTIVE
            purged = way.purge(plan)
            assert purged.confirmed and str(purged.unique_identifier) == str(way.key)
            assert numbers(tuple(done.operation for done in purged.done)) == steps
            assert all(done.sure and str(done.object) == str(way.key) for done in purged.done)
            with pytest.raises(KmipError):
                way.state()


def test_common_purge_refuses_a_changed_object(servers: Servers) -> None:
    for script, steps in rows("purge_refuses_a_changed_object"):
        for way in ways(servers, script):
            plan = way.plan()
            way.client.deactivate(unique_identifier=way.key)
            with pytest.raises(PlanChanged):
                way.purge(plan)
            assert way.state() == State.DEACTIVATED
            plan = way.plan()
            assert numbers(plan.steps) == steps
            assert way.purge(plan).confirmed
            with pytest.raises(PlanChanged):
                way.purge(plan)


def test_common_purge_of_a_key_with_a_new_name_refused(servers: Servers) -> None:
    for (script,) in rows("purge_of_a_key_with_a_new_name_refused"):
        for way in ways(servers, script):
            plan = way.plan()
            way.client.add_attribute(way.key, Name("in-use-again"))
            with pytest.raises(PlanChanged, match="in-use-again"):
                way.purge(plan)
            assert way.state() == State.ACTIVE


def test_common_purge_says_what_was_done(servers: Servers) -> None:
    for script, during, done in rows("purge_says_what_was_done"):
        for way in ways(servers, script):
            with pytest.raises(KmipError) as raised:
                way.purge(way.plan())
            values = raised.value.values
            assert values is not None and values.interrupted
            assert (values.during, values.may_repeat, values.left) == (int(during), False, ())
            assert (said(values.done) or "-") == done, script
            begins = (values.step or "").startswith("the object is destroyed; its record stays")
            assert begins == ("Obliterate:Refuses" in script)


def test_common_purge_cancelled_says_what_was_done(servers: Servers) -> None:
    for script, done, steps in rows("purge_cancelled_says_what_was_done"):
        for way in ways(servers, script):
            if way.pool is None:
                continue
            plan, pool = way.plan(), way.pool

            async def cancelled(way: Way, pool: AsyncPool, plan: PurgePlan, done: str) -> None:
                purged = asyncio.ensure_future(pool.purge(plan))
                for _ in range(1000):
                    await asyncio.sleep(0.005)
                    if way.state() == State.DESTROYED:
                        break
                purged.cancel()
                with pytest.raises(asyncio.CancelledError) as raised:
                    await purged
                error = raised.value.__cause__
                assert isinstance(error, KmipError) and error.values is not None
                assert said(error.values.done) == done
                assert "before it was sent" not in str(error)

            way.run(cancelled(way, pool, plan, done))
            left = way.plan()
            assert (left.state, numbers(left.steps)) == (State.DESTROYED, steps)


def test_a_purge_that_had_ended_is_told(servers: Servers) -> None:
    for way in ways(servers, "3.0"):
        if way.pool is None:
            continue
        plan, pool = way.plan(), way.pool

        async def main(pool: AsyncPool, plan: PurgePlan) -> object:
            purging = asyncio.ensure_future(pool.purge(plan))
            await asyncio.sleep(0)
            time.sleep(0.5)
            purging.cancel()
            with pytest.raises(asyncio.CancelledError) as raised:
                await purging
            kept = raised.value.__cause__
            assert isinstance(kept, AnswerKept)
            return kept.answer

        purged = way.run(main(pool, plan))
        assert isinstance(purged, Purged) and purged.confirmed


def test_common_purge_refused_by_an_older_version(servers: Servers) -> None:
    given = options(servers)
    given.version = Version.V2_1

    async def planned() -> None:
        async with AsyncPool(given, 1) as pool:
            await pool.plan_purge("none")

    with Client(given) as client:
        for plan in (lambda: client.plan_purge("none"), lambda: asyncio.run(planned())):
            with pytest.raises(InvalidRequest, match="Obliterate") as raised:
                plan()
            assert raised.value.nothing_was_sent
            assert "`Client.retire`" in (raised.value.hint or "")


def test_what_is_no_plan_or_no_reason_is_refused(servers: Servers) -> None:
    for way in ways(servers, "3.0"):
        reason = RevocationReason(RevocationReasonCode.KEY_COMPROMISE)
        plan = way.client.plan_purge(way.key, reason)
        assert plan.steps[0] == Operation.REVOKE
        assert plan.reason_code == RevocationReasonCode.KEY_COMPROMISE
        with pytest.raises(TypeError):
            way.purge("a plan")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            way.client.plan_purge(way.key, "a reason")  # type: ignore[arg-type]
        assert way.purge(plan).confirmed
