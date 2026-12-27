"""Metrics and spans of every call through the OpenTelemetry API: install
`kmipkit[otel]` (docs/python/telemetry.md). From 1.2.0 on.

`Telemetry` turns the events of a client's trace into OpenTelemetry metrics
and spans, made with the providers the program installed (or given). Without
an SDK they go nowhere and cost almost nothing::

    telemetry = Telemetry()
    pool = Pool(Options(host="kms.example.com", trace=telemetry), 4)
    telemetry.observe_pool("kms", pool)
"""

from __future__ import annotations

import threading
import time
import weakref
from collections.abc import Callable, Iterable
from typing import Any

from opentelemetry import metrics, trace
from opentelemetry.metrics import CallbackOptions, Observation

from .client import Event
from .constants import EventKind
from .item import library_version

__all__ = ["Telemetry"]

_SCOPE = "kmipkit"

# The bounds of the histograms' buckets, in seconds: those OpenTelemetry's
# conventions give for rpc.client.call.duration. The SDK's own are for
# milliseconds, and would put every call in the first bucket.
_SECONDS = (
    0.0001,
    0.00025,
    0.0005,
    0.001,
    0.0025,
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1,
    2.5,
    5,
    10,
    30,
    60,
)


class Telemetry:
    """Makes OpenTelemetry metrics and spans of a client's events. It is the
    trace function (`Options(trace=telemetry)`); a program that also wants the
    trace calls it from its own. Safe from several threads."""

    def __init__(
        self,
        meter_provider: metrics.MeterProvider | None = None,
        tracer_provider: trace.TracerProvider | None = None,
    ) -> None:
        """The instruments, made with the given providers or the global ones. The
        version of the meter and of the tracer is that of the library."""
        version = library_version()
        self._meter = metrics.get_meter(_SCOPE, version, meter_provider=meter_provider)
        self._tracer = trace.get_tracer(_SCOPE, version, tracer_provider=tracer_provider)
        self._calls = self._meter.create_histogram(
            "rpc.client.call.duration",
            unit="s",
            description="How long each KMIP call took, retries included.",
            explicit_bucket_boundaries_advisory=_SECONDS,
        )
        self._lock = threading.Lock()
        self._making = threading.Lock()
        self._pools: list[tuple[str, weakref.ref[Any]]] = []
        self._observing = False
        self._waits = self._meter.create_histogram(
            "kmip.client.connection.wait_time",
            unit="s",
            description="How long a call waited for a connection of a full pool.",
            explicit_bucket_boundaries_advisory=_SECONDS,
        )

    def __call__(self, event: Event) -> None:
        """Records one event: a call is a measure of `rpc.client.call.duration`
        and a span; a wait for a pool, a measure of
        `kmip.client.connection.wait_time`. Other events are not used."""
        if event.kind == EventKind.POOL_WAITED:
            self._waits.record(event.duration_us / 1e6)
            return
        if event.kind != EventKind.CALL:
            return
        attributes: dict[str, str] = {
            "rpc.system.name": "kmip",
            "rpc.method": event.operation or "",
        }
        if event.error_kind is not None:
            attributes["error.type"] = event.error_kind.name
        if event.result_reason is not None:
            attributes["kmip.result_reason"] = event.result_reason
        self._calls.record(event.duration_us / 1e6, attributes)
        end = time.time_ns()
        span = self._tracer.start_span(
            f"KMIP {event.operation}",
            kind=trace.SpanKind.CLIENT,
            attributes=attributes,
            start_time=end - event.duration_us * 1000,
        )
        if event.error_kind is not None:
            span.set_status(trace.Status(trace.StatusCode.ERROR, event.error_kind.name))
        span.end(end_time=end)

    def observe_pool(self, name: str, pool: Any) -> Callable[[], None]:
        """Reports the connections of `pool` (a `Pool` or an `aio.AsyncPool`)
        while it is alive and open, as `kmip.client.connection.count` (`used`
        and `idle`) and `kmip.client.connection.max`, with `kmip.pool.name`.
        The gauges do not keep the pool alive. A kmipkit_c older than 1.2.0
        does not say how many are used: the others are reported. A pool is
        reported once: observed again, under its last name. Returns the
        function that stops the reports."""
        # The instruments are made once; each reads every pool observed. Not
        # under the lock their callbacks take.
        with self._making:
            if not self._observing:
                self._make_gauges()
                self._observing = True
        entry = (name, weakref.ref(pool))
        with self._lock:
            self._pools = [one for one in self._pools if one[1]() not in (None, pool)] + [entry]

        def stop() -> None:
            with self._lock:
                self._pools = [one for one in self._pools if one is not entry]

        return stop

    def _make_gauges(self) -> None:
        self._meter.create_observable_up_down_counter(
            "kmip.client.connection.count",
            callbacks=[
                self._observe(
                    lambda name, now: [
                        Observation(
                            count, {"kmip.pool.name": name, "kmip.client.connection.state": state}
                        )
                        for state, count in (("used", now[0]), ("idle", now[1]))
                        if count is not None
                    ]
                )
            ],
            unit="{connection}",
            description="Connections of a pool, used or idle.",
        )
        self._meter.create_observable_up_down_counter(
            "kmip.client.connection.max",
            callbacks=[
                self._observe(lambda name, now: [Observation(now[2], {"kmip.pool.name": name})])
            ],
            unit="{connection}",
            description="The most connections a pool opens.",
        )

    def _observe(
        self, read: Callable[[str, tuple[int | None, int, int]], Iterable[Observation]]
    ) -> Callable[[CallbackOptions], Iterable[Observation]]:
        def observe(options: CallbackOptions) -> Iterable[Observation]:
            del options
            observations: list[Observation] = []
            with self._lock:
                self._pools = [entry for entry in self._pools if entry[1]() is not None]
                pools = list(self._pools)
            for name, weak in pools:
                pool = weak()
                if pool is None:
                    continue
                try:
                    used = pool.in_use
                except NotImplementedError:  # a kmipkit_c older than 1.2.0
                    used = None
                except ValueError:  # closed
                    continue
                try:
                    now = (used, pool.idle, pool.size)
                except ValueError:  # closed
                    continue
                observations.extend(read(name, now))
            return observations

        return observe
