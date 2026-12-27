# Metrics and traces in Python

What is measured, and the names, are on the
[page for every language](../telemetry.md). From 1.2.0 on.

## The events

Every client gives its trace function ([diagnostics](diagnostics.md)) an
`Event` of kind `EventKind.CALL` when a call ends, and a pool one of kind
`EventKind.POOL_WAITED` when a call waited for a connection. A `CALL` has
`operation` (`Create`, `Get`; `Batch`; `Message` for one already encoded),
`duration_us`, `error_kind` (a
`Status`, None when it succeeded) and `result_reason` (the server's
*Result Reason* as a text, `Item Not Found`, or None; that of a `KmipError` is
a number, a `ResultReason`); a `POOL_WAITED` has `duration_us`. `Pool.in_use`
and `AsyncPool.in_use` say how many connections are lent, next to `idle`
and `size`.

## OpenTelemetry

`kmipkit.telemetry.Telemetry` turns those events into OpenTelemetry metrics
and spans. It needs the OpenTelemetry API, 1.30 or later, an extra of the
package: the package alone has no dependency.

```bash
pip install "kmipkit[otel]"
```

- `Telemetry()` uses the global meter and tracer providers;
  `Telemetry(meter_provider, tracer_provider)` the ones given. Its meter and
  its tracer are named `kmipkit`, with the version of the library.
- It is the trace function: `Options(trace=telemetry)`. To log the trace
  as well, call `telemetry(event)` from your own function.
- `observe_pool(name, pool)` reports the connections of a `Pool` or an
  `AsyncPool` while it is alive and open; calling what it returns stops
  them.

The span of a call has as its parent the span that was current where the call
was made. A `Client`, also one of a `Pool`, calls its trace in the thread of
the call. An `AsyncPool` calls it in a thread of the library; from 1.4.0 on,
and with `kmipkit_c` 1.4.0 or later, it runs there in a copy of the context
(`contextvars`) of the task that made the request. So the current span, and
every other context variable, are those of the request, also in a trace of
your own that calls `telemetry(event)`. The context is copied only if the pool
has a trace, and kept until the request is answered. A request that is
cancelled is measured too, with `error.type` `CANCELLED`.

This example keeps the metrics in memory and prints them; a program uses
the exporter of its backend instead:

<!-- python-example: bindings/python/examples/telemetry.py -->
```python
"""Metrics and spans of every call through OpenTelemetry: calls per
operation, how long they take, why they fail, and the connections of a pool.
It needs `kmipkit[otel]` and, for this example, `opentelemetry-sdk`.

A program installs the SDK with the exporter of its backend (OTLP,
Prometheus); this one keeps them in memory and prints them.

    python telemetry.py
"""

from __future__ import annotations

import asyncio
import sys

from _common import create_aes_key, options, report, retire, unique_name
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from kmipkit import AsyncPool, KmipError, Options, Pool
from kmipkit.constants import CryptographicUsageMask
from kmipkit.telemetry import Telemetry


async def under_a_span(settings: Options, tracers: TracerProvider) -> None:
    """The span of a call is under the span it was made in, also in an
    `AsyncPool`, which tells it in a thread of its own."""
    async with await AsyncPool.connect(settings, 2) as pool:
        with tracers.get_tracer("example").start_as_current_span("task"):
            await pool.query()


def main() -> int:
    reader = InMemoryMetricReader()
    spans, tracers = InMemorySpanExporter(), TracerProvider()
    tracers.add_span_processor(SimpleSpanProcessor(spans))
    # One Telemetry for the program: the trace of every client of the pool,
    # and the gauges of its connections.
    telemetry = Telemetry(MeterProvider(metric_readers=[reader]), tracers)
    settings = options()
    settings.trace = telemetry
    try:
        with Pool(settings, 2) as pool:
            telemetry.observe_pool("kms", pool)
            with pool.get() as client:
                key = create_aes_key(
                    client, unique_name("telemetry"), CryptographicUsageMask.ENCRYPT
                )
                # A failure is measured too, with its kind and the server's reason.
                try:
                    client.get(unique_identifier="no such object")
                except KmipError as expected:
                    print(f"failed as expected: {expected.kind.name}")
                retire(client, key)
            # With the pool open: a closed one has no connections to report.
            data = reader.get_metrics_data()
        asyncio.run(under_a_span(settings, tracers))
    except KmipError as error:
        return report(error)
    for resource in data.resource_metrics if data is not None else []:
        for scope in resource.scope_metrics:
            for metric in scope.metrics:
                print(f"metric {metric.name}")
    names = {span.context.span_id: span.name for span in spans.get_finished_spans()}
    for span in spans.get_finished_spans():
        if span.parent is not None:
            print(f"span {span.name}, under {names[span.parent.span_id]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```
