"""The events of a call and the OpenTelemetry adapter (docs/telemetry.md),
read back from the SDK's in-memory reader and exporter."""

from __future__ import annotations

import gc
from ctypes import byref, sizeof

import pytest

pytest.importorskip("opentelemetry.sdk")

from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import HistogramDataPoint, InMemoryMetricReader
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

import kmipkit
from kmipkit import Event, Pool, _ffi
from kmipkit.client import _trace_function
from kmipkit.constants import EventKind, Status
from kmipkit.telemetry import Telemetry

from .conftest import Servers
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
        with pool.get() as client:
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
    assert [call.operation for call in calls] == ["Discover Versions", "Get"]
    assert calls[0].error_kind is None
    assert calls[1].error_kind == Status.SERVER
    assert calls[1].result_reason
    assert calls[1].duration_us > 0
    names = sorted(
        f"{span.name} {span.status.status_code.name}" for span in spans.get_finished_spans()
    )
    assert names == ["KMIP Discover Versions UNSET", "KMIP Get ERROR"]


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


def test_a_kind_of_error_of_a_newer_library_is_internal() -> None:
    told: list[Event] = []
    called = _trace_function(told.append)
    event = _ffi.kmip_event(size=sizeof(_ffi.kmip_event), kind=EventKind.CALL, error_kind=0x7F)
    called(None, byref(event))
    assert [event.error_kind for event in told] == [Status.INTERNAL]
