# Metrics and traces in Java

What is measured, and the names, are on the
[page for every language](../telemetry.md). From 1.2.0 on.

## The events

Every client gives its trace function ([diagnostics](diagnostics.md)) an
event of kind `EventKind.CALL` when a call ends, and a pool one of kind
`EventKind.POOL_WAITED` when a call waited for a connection. A `CALL` has
`operation()` (`Create`, `Get`; `Batch`; `Message` for one
already encoded), `durationMicros()`, `errorKind()`
(null when it succeeded) and `resultReason()` (the server's *Result
Reason*, or null); a `POOL_WAITED` has `durationMicros()`. `Pool.inUse()`
and `AsyncPool.inUse()` say how many connections are lent, next to
`idle()` and `size()`.

## OpenTelemetry

`io.github.kmipkit.telemetry.Telemetry` turns those events into
OpenTelemetry metrics and spans. It uses `io.opentelemetry:opentelemetry-api`,
1.32 or later, an optional dependency of the jar: a program that uses the class adds it
(the Java agent and the SDK bring it), one that does not gets nothing.

```xml
<dependency>
  <groupId>io.opentelemetry</groupId>
  <artifactId>opentelemetry-api</artifactId>
  <version>1.69.1</version>
</dependency>
```

With the BOM of OpenTelemetry or of Spring Boot, which gives the version, leave
`<version>` out.

- `new Telemetry(openTelemetry)`, or `Telemetry.global()` for
  `GlobalOpenTelemetry` (what the Java agent installs). Its meter and its
  tracer are named `kmipkit`, with the version of the library.
- It is a `Consumer<Event>`: give it as the trace,
  `options.trace(telemetry)`. To log the trace as well, call
  `telemetry.accept(event)` from your own function.
- `observePool(name, pool)` and `observeAsyncPool(name, pool)` report the
  connections of a pool while it is open; closing what they return stops
  them.

### The parent of a span

The span of a call has as its parent the span that was current where the call
was made. A `Client`, also one of a `Pool`, calls its trace in the thread of
the call, where that span still is current.

An `AsyncPool` calls its trace in a thread of the library. From 1.4.0 on,
`Telemetry` gives it the OpenTelemetry
`Context` that was current when the request was made: it is taken in the
thread that calls `pool.get(...)` or `batch.sendAsync()`, kept until the
request is answered, and current while its trace runs and while its future
completes. So a request made in a `thenCompose` of another has the same
parent. A request that is cancelled is measured too, with `error.type`
`CANCELLED`.

A trace of your own that calls `telemetry.accept(event)` hides this from the
pool. For an `AsyncPool`, give `options.trace` what
`telemetry.andThen(event -> log(event))` returns: it keeps the context, and
`log` runs in it too. For
something else than OpenTelemetry (the MDC of a log, for one), a trace that
also implements `TraceContext` says what is kept of the thread that makes a
request, and puts it back.

### Spring Boot

With the [Spring Boot starter](spring-boot.md) and `kmipkit.telemetry: true`,
nothing is written in code: when `opentelemetry-api` is on the class path, the
starter makes a `Telemetry` with the application's `OpenTelemetry` bean, or
with the global one if there is none, sets it as the trace of the options, and
observes the pool as `kmipkit`. The metrics need a meter provider in that
`OpenTelemetry`, and the spans a tracer provider. It is off by default,
because each call then also makes the events of the trace. A
`KmipKitOptionsCustomizer` that sets a trace of its own replaces it: call the
bean's `telemetry.accept(event)` from it to keep both.

### An example

This example keeps the metrics in memory and prints them; a program uses
the exporter of its backend instead:

<!-- java-example: bindings/java/examples/TelemetryExample.java -->
```java
import io.github.kmipkit.AsyncPool;
import io.github.kmipkit.Client;
import io.github.kmipkit.Id;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Pool;
import io.github.kmipkit.QueryRequest;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.telemetry.Telemetry;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.context.Scope;
import io.opentelemetry.sdk.OpenTelemetrySdk;
import io.opentelemetry.sdk.metrics.SdkMeterProvider;
import io.opentelemetry.sdk.metrics.data.MetricData;
import io.opentelemetry.sdk.testing.exporter.InMemoryMetricReader;
import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import io.opentelemetry.sdk.trace.SdkTracerProvider;
import io.opentelemetry.sdk.trace.data.SpanData;
import io.opentelemetry.sdk.trace.export.SimpleSpanProcessor;

/**
 * Metrics and spans of every call through OpenTelemetry: calls per
 * operation, how long they take, why they fail, and the connections of a
 * pool (docs/java/telemetry.md).
 *
 * <p>A program builds its OpenTelemetry with the exporter of its backend
 * (OTLP, Prometheus), or uses the global one of the Java agent; this one
 * keeps them in memory and prints them, so that it needs nothing else.
 */
public final class TelemetryExample {
    private TelemetryExample() {}

    public static void main(String[] arguments) {
        InMemoryMetricReader reader = InMemoryMetricReader.create();
        InMemorySpanExporter spans = InMemorySpanExporter.create();
        try (OpenTelemetrySdk sdk = OpenTelemetrySdk.builder()
                .setMeterProvider(SdkMeterProvider.builder().registerMetricReader(reader).build())
                .setTracerProvider(SdkTracerProvider.builder()
                    .addSpanProcessor(SimpleSpanProcessor.create(spans)).build())
                .build()) {
            // One Telemetry for the program: the trace of every client of the
            // pool, and the gauges of its connections.
            Telemetry telemetry = new Telemetry(sdk);
            try (Pool pool = Pool.open(Common.options().trace(telemetry), 2)) {
                telemetry.observePool("kms", pool);
                try (Client client = pool.acquire()) {
                    Id key = Common.createAesKey(client, Common.uniqueName("telemetry"),
                        CryptographicUsageMask.ENCRYPT);
                    // A failure is measured too, with its kind and the server's reason.
                    try {
                        client.get("no such object").send();
                    } catch (KmipException expected) {
                        System.out.println("failed as expected: " + expected.kind());
                    }
                    Common.retire(client, key);
                }
                // With the pool open: a closed one has no connections to report.
                for (MetricData metric : reader.collectAllMetrics()) {
                    System.out.println("metric " + metric.getName());
                }
            }
            // The span of a call is under the span it was made in, also in an
            // AsyncPool, which tells it in a thread of its own.
            Span task = sdk.getTracer("example").spanBuilder("task").startSpan();
            try (AsyncPool pool = AsyncPool.open(Common.options().trace(telemetry), 2);
                    Scope _ = task.makeCurrent()) {
                pool.query(new QueryRequest()).join();
            }
            task.end();
            for (SpanData span : spans.getFinishedSpanItems()) {
                if (span.getParentSpanId().equals(task.getSpanContext().getSpanId())) {
                    System.out.println("span " + span.getName() + ", under the task");
                }
            }
        } catch (KmipException error) {
            System.exit(Common.report(error));
        }
    }
}
```
