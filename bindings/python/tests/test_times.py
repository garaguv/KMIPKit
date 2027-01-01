"""Every time of the package is in seconds, a number or a `timedelta`."""

from __future__ import annotations

import asyncio
import copy
import pickle
import weakref
from datetime import timedelta
from typing import Any

import pytest

from kmipkit import (
    Batch,
    Call,
    Client,
    ListenerOptions,
    Options,
    Retry,
    _convert,
)
from kmipkit._values import milliseconds, whole_seconds
from kmipkit.aio import AsyncPool
from kmipkit.client import _retry, options_to_c
from kmipkit.constants import Version
from kmipkit.serve import _listener_options

FIVE = pytest.mark.parametrize("five", [5, 5.0, timedelta(seconds=5)])


@FIVE
def test_a_number_is_of_seconds(five: Any) -> None:
    keep = _convert.Keep()
    given = Options(
        host="h", timeout=five, connect_timeout=five, exchange_timeout=five, pool_wait=five
    )
    c, _ = options_to_c(given, keep)
    assert {c.timeout_ms, c.connect_timeout_ms, c.exchange_timeout_ms, c.pool_wait_ms} == {5000}
    retry = _retry(Retry(attempts=1, delay=five, max_delay=five), "retry", keep)
    assert (retry.contents.delay_ms, retry.contents.max_delay_ms) == (5000, 5000)
    listening = ListenerOptions(
        address="127.0.0.1:0",
        timeout=five,
        accept_timeout=five,
        handshake_timeout=five,
        message_timeout=five,
    )
    c = _listener_options(listening, keep)
    assert {
        c.timeout_ms,
        c.accept_timeout_ms,
        c.handshake_timeout_ms,
        c.message_timeout_ms,
    } == {5000}
    call = _convert.call_to_c(Call(exchange_timeout=five), keep)
    assert call._obj.exchange_timeout_ms == 5000


def test_the_edges_of_a_time() -> None:
    of = [milliseconds(value, "a time") for value in (0, 1e-9, -1e-9, 0.029, float("inf"), 1e300)]
    assert of == [0, 1, -1, 29, 2**62, 2**62]
    assert milliseconds(10**400, "a time") == 2**62
    almost = (timedelta(microseconds=999_999), 0.999999, 1, 10**400, float("inf"))
    assert [whole_seconds(value, "a time") for value in almost] == [0, 0, 1, 2**62, 2**62]
    for wrong in (True, "5", None):
        with pytest.raises(TypeError, match="a time is a number of seconds"):
            milliseconds(wrong, "a time")
    with pytest.raises(ValueError, match="a time"):
        milliseconds(float("nan"), "a time")


@pytest.mark.parametrize(
    "made",
    [
        lambda: Options(host="h"),
        lambda: ListenerOptions(address="127.0.0.1:0"),
        Call,
        Retry,
    ],
)
def test_a_name_that_is_not_there_is_not_set(made: Any) -> None:
    of = made()
    with pytest.raises(AttributeError):
        of.timeout_ms = 5000
    assert copy.deepcopy(of) == of == pickle.loads(pickle.dumps(of))
    assert weakref.ref(of)() is of


@pytest.mark.parametrize("name", ["allow_common_name", "hand_over_unreadable"])
@pytest.mark.parametrize("wrong", ["false", "", 0, 1, None])
def test_a_yes_is_only_true(name: str, wrong: Any) -> None:
    given = ListenerOptions(**{"address": "127.0.0.1:0", name: wrong})
    with pytest.raises(TypeError, match=f"{name} is True or False"):
        _listener_options(given, _convert.Keep())


def test_a_batch_takes_no_other_name() -> None:
    class Silent:
        def exchange(self, request: bytes) -> bytes:
            raise AssertionError("it is not asked")

    with Client.over(Silent(), Version.V2_1) as client:
        batch = client.batch()
        batch.exchange_timeout = 5
        with pytest.raises(AttributeError, match="exchange_timeout_ms"):
            batch.exchange_timeout_ms = 5000  # type: ignore[attr-defined]

        class Mine(Batch):
            """A program's own, which keeps something in it."""

        mine = Mine(client)
        mine.exchange_timeout_ms = 1  # type: ignore[attr-defined]


def test_a_time_of_a_transport_that_nothing_reads_is_refused() -> None:
    class Own:
        exchange_timeout_ms = 1500

        async def exchange(self, request: bytes) -> bytes:
            raise AssertionError("it is not asked")

    async def over() -> None:
        await AsyncPool.over(Own(), Version.V2_1)

    with pytest.raises(TypeError, match="in seconds"):
        asyncio.run(over())
