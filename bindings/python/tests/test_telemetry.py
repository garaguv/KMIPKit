"""The events of a call and the OpenTelemetry adapter (docs/telemetry.md),
read back from the SDK's in-memory reader and exporter."""

from __future__ import annotations

import asyncio
import gc
from ctypes import byref, sizeof
from dataclasses import replace

import pytest

pytest.importorskip("opentelemetry.sdk")

from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import HistogramDataPoint, InMemoryMetricReader
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

import kmipkit
from kmipkit import AsyncPool, Client, Envelope, Event, Pool, _ffi, aio
from kmipkit.client import _trace_function
from kmipkit.constants import EventKind, Status, Version
from kmipkit.operations import QueryRequest
from kmipkit.telemetry import Telemetry

from .conftest import Servers
from .test_async_changes import Held, InMemory
from .test_envelope import kms_key
from .test_envelope import options as acme
from .test_server import options


def points(reader: InMemoryMetricReader, name: str) -> list[tuple[dict[str, object], object]]:
    data = reader.get_metrics_data()
    assert data is not None
    found: list[tuple[dict[str, object], object]] = []
    for resource in data.resource_metrics:
        for scope in resource.scope_metrics:
            for metric in scope.metrics:
                if metric.name == name:
                    for point in metric.data.data_points:
                        if isinstance(point, HistogramDataPoint):
                            # In seconds, not the SDK's bounds for milliseconds.
                            assert (point.explicit_bounds[0], point.explicit_bounds[-1]) == (
                                1e-4,
                                60,
                            )
                        value = getattr(point, "count", None)
                        found.append((dict(point.attributes or {}), getattr(point, "value", value)))
    return found


def test_every_call_is_an_event_a_measure_and_a_span(servers: Servers) -> None:
    reader = InMemoryMetricReader()
    spans = InMemorySpanExporter()
    tracers = TracerProvider()
    tracers.add_span_processor(SimpleSpanProcessor(spans))
    telemetry = Telemetry(MeterProvider(metric_readers=[reader]), tracers)
    calls: list[Event] = []

    def trace(event: Event) -> None:
        if event.kind == EventKind.CALL:
            calls.append(event)
        telemetry(event)

    with Pool(options(servers, trace=trace), 2) as pool:
        telemetry.observe_pool("kms", pool)
        with pool.acquire() as client:
            assert pool.in_use == 1
            client.discover_versions()
            with pytest.raises(kmipkit.KmipError):
                client.get(unique_identifier="no-such-object")
            used = sorted(
                (str(attributes["kmip.client.connection.state"]), value)
                for attributes, value in points(reader, "kmip.client.connection.count")
            )
            assert used == [("idle", 0), ("used", 1)]
        assert pool.in_use == 0
    # Closed: it still says its size, and is not reported.
    assert pool.size == 2 and not points(reader, "kmip.client.connection.max")

    systems = {
        attributes["rpc.system.name"]
        for attributes, _ in points(reader, "rpc.client.call.duration")
    }
    measured = sorted(
        (str(attributes["rpc.method"]), str(attributes.get("error.type")), count)
        for attributes, count in points(reader, "rpc.client.call.duration")
    )
    assert measured == [("Discover Versions", "None", 1), ("Get", "SERVER", 1)]
    assert systems == {"kmip"}
    scopes = {span.instrumentation_scope for span in spans.get_finished_spans()}
    assert [(scope.name, scope.version) for scope in scopes if scope] == [
        ("kmipkit", kmipkit.library_version())
    ]
    assert [call.operation for call in calls] == ["Discover Versions", "Get"]
    assert calls[0].error_kind is None
    assert calls[1].error_kind == Status.SERVER
    assert calls[1].result_reason
    assert calls[1].duration_us > 0
    names = sorted(
        f"{span.name} {span.status.status_code.name}" for span in spans.get_finished_spans()
    )
    assert names == ["KMIP Discover Versions UNSET", "KMIP Get ERROR"]


def test_a_reason_kmip_does_not_name_is_one_value_of_the_measure() -> None:
    """The server chooses the number: the span says it, and the measure, whose
    attributes a backend keeps, does not."""
    reader = InMemoryMetricReader()
    spans = InMemorySpanExporter()
    tracers = TracerProvider()
    tracers.add_span_processor(SimpleSpanProcessor(spans))
    telemetry = Telemetry(MeterProvider(metric_readers=[reader]), tracers)
    reasons = ["0x80000001", "0x80000002", "Item Not Found"]
    for reason in reasons:
        telemetry(
            Event(
                EventKind.CALL, "", operation="Get", error_kind=Status.SERVER, result_reason=reason
            )
        )
    key = "kmip.result_reason"
    measured = sorted(
        (str(attributes[key]), count)
        for attributes, count in points(reader, "rpc.client.call.duration")
    )
    assert measured == [("Item Not Found", 1), ("_OTHER", 2)]
    said = [(span.attributes or {})[key] for span in spans.get_finished_spans()]
    assert said == reasons


def test_a_pool_that_is_gone_is_not_kept(servers: Servers) -> None:
    reader = InMemoryMetricReader()
    telemetry = Telemetry(MeterProvider(metric_readers=[reader]))
    for _ in range(3):
        with Pool(options(servers), 1) as pool:
            telemetry.observe_pool("short", pool)
        del pool
        gc.collect()
        reader.get_metrics_data()
    assert telemetry._pools == []


class APool:
    """What the gauges read of a pool."""

    in_use, idle, size, closed = 2, 1, 4, False


def test_a_pool_is_observed_until_it_is_stopped() -> None:
    reader = InMemoryMetricReader()
    telemetry = Telemetry(MeterProvider(metric_readers=[reader]))
    first, second = APool(), APool()
    stop = telemetry.observe_pool("kms", first)
    count = "kmip.client.connection.count"
    state = "kmip.client.connection.state"
    now = [
        ({"kmip.pool.name": "kms", state: "used"}, 2),
        ({"kmip.pool.name": "kms", state: "idle"}, 1),
    ]
    assert points(reader, count) == now
    assert points(reader, "kmip.client.connection.max") == [({"kmip.pool.name": "kms"}, 4)]
    stop()
    stop()
    # Another pool under the name: it is not added to the first.
    telemetry.observe_pool("kms", second)
    assert points(reader, count) == now
    # Observed again: under its last name only.
    telemetry.observe_pool("other", second)
    assert points(reader, "kmip.client.connection.max") == [({"kmip.pool.name": "other"}, 4)]


def test_gauges_that_cannot_be_made_are_tried_again() -> None:
    reader = InMemoryMetricReader()
    telemetry = Telemetry(MeterProvider(metric_readers=[reader]))
    pool, meter = APool(), telemetry._meter
    telemetry._meter = None  # type: ignore[assignment]
    with pytest.raises(AttributeError):
        telemetry.observe_pool("kms", pool)
    telemetry._meter = meter
    telemetry.observe_pool("kms", pool)
    assert points(reader, "kmip.client.connection.max") == [({"kmip.pool.name": "kms"}, 4)]


def test_a_kind_of_error_of_a_newer_library_is_internal() -> None:
    told: list[Event] = []
    called = _trace_function(told.append)
    event = _ffi.kmip_event(size=sizeof(_ffi.kmip_event), kind=EventKind.CALL, error_kind=0x7F)
    called(None, byref(event))
    assert [event.error_kind for event in told] == [Status.INTERNAL]


def traced() -> tuple[Telemetry, TracerProvider, InMemorySpanExporter]:
    spans = InMemorySpanExporter()
    tracers = TracerProvider()
    tracers.add_span_processor(SimpleSpanProcessor(spans))
    return Telemetry(MeterProvider(), tracers), tracers, spans


def under(spans: InMemorySpanExporter) -> dict[int | None, list[str]]:
    """The spans of the library, by the identifier of their parent."""
    found: dict[int | None, list[str]] = {}
    for span in spans.get_finished_spans():
        if span.name.startswith("KMIP "):
            parent = None if span.parent is None else span.parent.span_id
            error = (span.attributes or {}).get("error.type", "")
            found.setdefault(parent, []).append(f"{span.name[5:]} {error}".strip())
    return {parent: sorted(names) for parent, names in found.items()}


def test_the_span_of_a_call_of_a_client_is_under_that_of_the_program(servers: Servers) -> None:
    telemetry, tracers, spans = traced()
    with Client(replace(acme(servers), trace=telemetry)) as client:
        key = kms_key(client)
        spans.clear()
        with tracers.get_tracer("program").start_as_current_span("task") as task:
            client.query()
            batch = client.batch()
            batch.add(QueryRequest())
            client.send_batch(batch)
            with Envelope(key) as envelope:
                envelope.seal(client, b"data", b"")
    assert under(spans) == {task.get_span_context().span_id: ["Batch", "Encrypt", "Query"]}


def test_the_span_of_a_request_of_an_async_pool_is_under_where_it_was_made(
    servers: Servers,
) -> None:
    telemetry, tracers, spans = traced()

    async def work(pool: AsyncPool, name: str) -> int:
        with tracers.get_tracer("program").start_as_current_span(name) as task:
            batch = pool.batch()
            batch.add(QueryRequest())
            # In flight at once, those of the other task too.
            await asyncio.gather(
                pool.query(), pool.send_raw(QueryRequest()), pool.send_batch(batch)
            )
            await pool.query()
            return task.get_span_context().span_id

    async def main() -> list[int]:
        async with await AsyncPool.connect(options(servers, trace=telemetry), 2) as pool:
            return list(await asyncio.gather(work(pool, "first"), work(pool, "second")))

    tasks = asyncio.run(main())
    assert under(spans) == {task: ["Batch", "Query", "Query", "Query"] for task in tasks}
    assert not aio._pending


def test_a_cancelled_request_is_a_span_with_its_error() -> None:
    telemetry, tracers, spans = traced()

    async def main() -> int:
        transport = Held()
        async with await AsyncPool.over(transport, Version.V2_1) as pool:
            pool.set_trace(telemetry)
            with tracers.get_tracer("program").start_as_current_span("task") as task:
                under_way = asyncio.ensure_future(pool.query())
                await transport.asked.wait()
            under_way.cancel()
            with pytest.raises(asyncio.CancelledError):
                await under_way
        return task.get_span_context().span_id

    task = asyncio.run(asyncio.wait_for(main(), 30))
    assert under(spans) == {task: ["Query CANCELLED"]}
    assert not aio._pending


def test_the_context_is_kept_only_for_a_trace() -> None:
    kept: list[bool] = []

    class Watched(InMemory):
        async def exchange(self, request: bytes) -> bytes:
            kept.extend(entry[6] is not None for entry in aio._pending.values())
            return await super().exchange(request)

    async def main() -> None:
        async with await AsyncPool.over(Watched(), Version.V2_1) as pool:
            await pool.query()
            pool.set_trace(lambda event: None)
            await pool.query()

    asyncio.run(asyncio.wait_for(main(), 30))
    assert kept == [False, True]
