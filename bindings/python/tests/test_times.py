"""Every time of the package is in seconds, a number or a `timedelta`."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest

from kmipkit import (
    Batch,
    Call,
    Client,
    ErrorValues,
    ListenerOptions,
    Options,
    Retry,
    _convert,
)
from kmipkit._values import milliseconds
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
    for wrong in (True, "5", None):
        with pytest.raises(TypeError, match="a time is a number of seconds"):
            milliseconds(wrong, "a time")
    with pytest.raises(ValueError, match="a time"):
        milliseconds(float("nan"), "a time")


@pytest.mark.parametrize(
    ("of", "names"),
    [
        (Options, "timeout connect_timeout exchange_timeout pool_wait"),
        (Retry, "delay max_delay"),
        (Call, "exchange_timeout"),
        (ListenerOptions, "timeout accept_timeout handshake_timeout message_timeout"),
        (ErrorValues, "waited"),
    ],
)
def test_an_old_name_says_the_new_one_and_its_number(of: Any, names: str) -> None:
    its = {Options: {"host": "h"}, ListenerOptions: {"address": "127.0.0.1:0"}}
    for name in names.split():
        said = rf"{name}_ms is gone from 2\.0\.0 on: times are in seconds, so write {name}=5$"
        with pytest.raises(TypeError, match=said):
            of(**its.get(of, {}), **{f"{name}_ms": 5000})
        made = of(**its.get(of, {}))
        assert not hasattr(made, f"{name}_ms")
        # Nothing of a value of an error is set.
        with pytest.raises(AttributeError, match=None if of is ErrorValues else said):
            setattr(made, f"{name}_ms", 5000)


def test_a_transport_with_the_times_of_before_is_refused() -> None:
    class Old:
        def exchange(self, request: bytes) -> bytes:
            raise AssertionError("it is not asked")

        def limit_next_exchange(self, timeout_ms: int) -> bool:
            return True

    with pytest.raises(TypeError, match=r"write limit_exchange\(seconds\)"):
        Client.over(Old(), Version.V2_1)


def test_a_batch_has_no_time_of_before() -> None:
    with pytest.raises(TypeError, match=r"write exchange_timeout=5$"):
        Batch(None, exchange_timeout_ms=5000)  # type: ignore[arg-type,call-arg]
