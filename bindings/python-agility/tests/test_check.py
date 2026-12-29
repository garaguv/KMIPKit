"""What a KMS can do of a policy: asked by the program, by a central server
and through its state folder."""

from __future__ import annotations

import asyncio
import json
import threading
import time
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from kmipkit import AsyncPool, Client, Item, Refuse, Refused, Send
from kmipkit.constants import Tag, Version
from kmipkit.operations import QueryRequest

import kmipkit_agility as agility
from kmipkit_agility import (
    AgilityError,
    Capability,
    CheckState,
    KmsReport,
    Mode,
    Policy,
    RecipeCheck,
)
from kmipkit_agility.checks import answers_of, wait_ms

from .conftest import Server
from .test_agility import central_and_store, connection, options

ASKED = """\
format: 1
name: asked
recipes:
  dek:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
  signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ML-DSA-65}
"""

LONG = timedelta(seconds=10)


def check_report(report: KmsReport | None) -> None:
    """The fake server does not say what it is: AES is not known, and KMIP
    2.1 does not have ML-DSA-65."""
    assert report is not None
    assert report.version == Version.V2_1 and report.measured is None
    found = [(recipe.recipe, recipe.can) for recipe in report.recipes]
    assert found == [("dek", Capability.UNKNOWN), ("signing", Capability.NO)]
    assert all(recipe.why for recipe in report.recipes)


def test_common_agility_cancelled_check_ends_its_request() -> None:
    class Silent:
        """A transport that never answers."""

        def __init__(self) -> None:
            self.requests = 0
            self.asked = asyncio.Event()

        async def exchange(self, request: bytes) -> bytes:
            self.requests += 1
            self.asked.set()
            await asyncio.Event().wait()
            return b""

    async def ask() -> int:
        silent = Silent()
        async with await AsyncPool.over(silent, Version.V2_1) as pool:
            with Policy.from_yaml(ASKED) as policy:
                check = asyncio.ensure_future(policy.check_async(pool))
                await asyncio.wait_for(silent.asked.wait(), 20)
                check.cancel()
                done, _ = await asyncio.wait([check], timeout=20)
                assert done and check.cancelled()
        return silent.requests

    assert asyncio.run(ask()) == 1


def test_an_answer_the_program_has(server: Server) -> None:
    """The answer of a Query the program sent itself says the same."""

    async def ask() -> tuple[Item, int, KmsReport]:
        async with await AsyncPool.connect(options(server), 1) as pool:
            query = QueryRequest(query_functions=Policy.CHECK_ASKS)
            with Policy.from_yaml(ASKED) as policy:
                checked = await policy.check_async(pool)
            with pytest.raises(ValueError, match="closed"):
                await policy.check_async(pool)
            return await pool.send_raw(query), pool.version, checked

    answer, version, checked = asyncio.run(ask())
    with Policy.from_yaml(ASKED) as policy, Client(options(server)) as client:
        report = policy.check_answer(answer, version)
        check_report(report)
        assert report == policy.check(client) == checked
        # The version is that of the call.
        assert policy.check_answer(answer, Version.V3_0).version == Version.V3_0
        with pytest.raises(AgilityError, match="not the answer of a Query"):
            policy.check_answer(Item.text(Tag.NAME_VALUE, "x"), version)
    with pytest.raises(ValueError, match="closed"):
        policy.check_answer(answer, version)


def test_whether_a_kms_can_make_the_keys(tmp_path: Path, server: Server) -> None:
    kms, gone = connection(server, server.port), connection(server, 1)  # nothing listens there
    with Policy.from_yaml(ASKED) as policy, Client(options(server)) as client:
        check_report(policy.check(client))
        # The request passes the hook of the client, and its error is the client's.
        client.set_request_hook(lambda message: Refuse("not now"))
        with pytest.raises(Refused, match="not now"):
            policy.check(client)

    # A policy closed meanwhile is checked to the end; a closed one sends nothing.
    closed = Policy.from_yaml(ASKED)
    sent: list[Item] = []

    def closes(message: Item) -> Send:
        sent.append(message)
        closed.close()
        return Send()

    with Client(options(server)) as client:
        client.set_request_hook(closes)
        check_report(closed.check(client))
        with pytest.raises(ValueError, match="closed"):
            closed.check(client)
        assert len(sent) == 1

    with central_and_store(tmp_path, server) as (central, store), store.guard(Mode.ENFORCE):
        # The program listens a moment after its first guard is made.
        for _ in range(100):
            (answer,) = central.check(ASKED, "client", LONG)
            if answer.outcome.state is not CheckState.NOT_CONNECTED:
                break
            time.sleep(0.1)
        assert answer.outcome.state is CheckState.NO_CONNECTIONS and not answer.has_trouble

        store.check_with("main", kms)
        store.check_with("gone", gone)
        state = tmp_path / ".state"
        for answers in (
            central.check(ASKED, "cli*", LONG),
            agility.check_with_server(state, ASKED, "*", LONG),
        ):
            (answer,) = answers
            assert answer.cn == "client" and answer.connection and answer.has_trouble
            assert answer.outcome.state is CheckState.CHECKED
            main, missing = answer.outcome.connections
            assert (main.name, main.error) == ("main", None)
            check_report(main.report)
            assert missing.name == "gone" and missing.report is None
            assert missing.error == "could not connect, or the connection was lost"
        assert central.check(ASKED, "nobody", timedelta(0)) == []

        # A function gives the connection of each check: the host, and whether there is one.
        turns: list[Callable[[], Any]] = [lambda: gone, lambda: kms, lambda: 1 / 0]
        waits = threading.Event()

        def of_now() -> Any:
            if not turns:
                waits.set()
                time.sleep(0.5)
                return kms
            return turns.pop(0)()

        store.check_with("gone", of_now)
        for error in ("could not connect, or the connection was lost", None, "settings"):
            (answer,) = central.check(ASKED, "client", LONG)
            _, asked = answer.outcome.connections
            assert asked.name == "gone"
            # Not what the program says of it: that is its own.
            assert (asked.error is None) if error is None else (error in str(asked.error))
            assert "division" not in str(asked)
        # Replaced while it runs: that waits, and it is called no more.
        central.check(ASKED, "client", timedelta(milliseconds=100))
        assert waits.wait(10)
        store.check_with("gone", gone)
        assert not store._checks

        with pytest.raises(AgilityError) as invalid:
            central.check("format: 2\n", "*", LONG)
        assert (invalid.value.status, invalid.value.line) == (agility.INVALID_POLICY, 1)
        with pytest.raises(AgilityError) as failed:
            agility.check_with_server(state, "format: 2\n", "*", timedelta(seconds=2))
        assert failed.value.status == agility.FAILED
        # What cannot cross is refused before C is called.
        with pytest.raises(ValueError, match="negative"):
            central.check(ASKED, "*", timedelta(seconds=-1))
        with pytest.raises(ValueError, match="negative"):
            agility.check_with_server(state, ASKED, "*", timedelta(microseconds=-1))
        with pytest.raises(ValueError, match="zero byte"):
            central.check(ASKED, "*\0", LONG)
        with pytest.raises(ValueError, match="zero byte"):
            store.check_with("main\0", kms)


def test_what_a_newer_library_answers_is_not_lost() -> None:
    silent = dict.fromkeys(("vendor", "server", "product", "server_version", "measured"))
    recipes = [{"recipe": "dek", "can": "maybe", "why": "who knows"}]
    asleep, checked = answers_of(
        [
            {"cn": "a", "connection": None, "trouble": True, "outcome": {"state": "asleep"}},
            {
                "cn": "b",
                "connection": 7,
                "trouble": False,
                "outcome": {
                    "state": "checked",
                    "connections": [{"name": "main", "kmip": "4.1", "recipes": recipes, **silent}],
                },
            },
        ]
    )
    assert asleep.outcome.state is CheckState.OTHER and asleep.has_trouble
    report = checked.outcome.connections[0].report
    assert report is not None and str(report.version) == "4.1"
    assert report.recipes == [RecipeCheck("dek", Capability.UNKNOWN, "who knows")]
    assert [wait_ms(timedelta(microseconds=us)) for us in (0, 1, 2500)] == [0, 1, 2]


def test_every_word_of_the_library_is_known() -> None:
    """Those of `crates/kmipkit-agility/src/check.rs`."""
    states = {
        "no connections": CheckState.NO_CONNECTIONS,
        "invalid": CheckState.INVALID,
        "unsupported": CheckState.UNSUPPORTED,
        "not connected": CheckState.NOT_CONNECTED,
        "no answer": CheckState.NO_ANSWER,
        "failed": CheckState.FAILED,
    }
    answers = answers_of(
        [
            {
                "cn": word,
                "connection": None,
                "trouble": True,
                "outcome": {"state": word, "why": "w"},
            }
            for word in states
        ]
    )
    assert {answer.cn: answer.outcome.state for answer in answers} == states
    assert {answer.outcome.why for answer in answers} == {"w"}

    # What a KMS says it is, and a recipe of each kind.
    words = {"yes": Capability.YES, "no": Capability.NO, "unknown": Capability.UNKNOWN}
    report = {
        "name": "main",
        "kmip": "3.0",
        "vendor": "v",
        "server": "s",
        "product": "p",
        "server_version": "1",
        "measured": {"product": "m", "version": "2"},
        "recipes": [{"recipe": word, "can": word, "why": "w"} for word in words],
    }
    outcome = {"state": "checked", "connections": [report]}
    (answer,) = answers_of([{"cn": "c", "connection": 1, "trouble": False, "outcome": outcome}])
    # Each has its own JSON: the report, without the name of the connection.
    said = {"cn": "c", "connection": 1, "trouble": False, "outcome": outcome}
    assert answer.json is not None and json.loads(answer.json) == said
    of_the_report = answer.outcome.connections[0].report
    assert of_the_report is not None and of_the_report.json is not None
    del report["name"]
    assert json.loads(of_the_report.json) == report
    assert answer.outcome.connections[0].report == KmsReport(
        "v",
        "s",
        "p",
        "1",
        Version.V3_0,
        agility.MeasuredOn("m", "2"),
        [RecipeCheck(word, can, "w") for word, can in words.items()],
    )
