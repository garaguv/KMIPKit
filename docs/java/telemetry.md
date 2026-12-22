# Metrics and traces in Java

What is measured, and the names, are on the
[page for every language](../telemetry.md). From 1.2.0 on.

## The events

Every client gives its trace function ([diagnostics](diagnostics.md)) an
event of kind `EventKind.CALL` when a call ends, and a pool one of kind
`EventKind.POOL_WAITED` when a call waited for a connection. A `CALL` has
`operation()` (`Create`, `Get`, `Batch`), `durationMicros()`, `errorKind()`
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
</dependency>
```

- `new Telemetry(openTelemetry)`, or `Telemetry.global()` for
  `GlobalOpenTelemetry` (what the Java agent installs).
- It is a `Consumer<Event>`: give it as the trace,
  `options.trace(telemetry)`. To log the trace as well, call
  `telemetry.accept(event)` from your own function.
- `observePool(name, pool)` and `observeAsyncPool(name, pool)` report the
  connections of a pool while it is open; closing what they return stops
  them.

The trace of an `AsyncPool` is called in a thread of the library, where no
span of the program is current: the span of its calls has no parent.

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
import io.github.kmipkit.Client;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Pool;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.telemetry.Telemetry;
import io.opentelemetry.sdk.OpenTelemetrySdk;
import io.opentelemetry.sdk.metrics.SdkMeterProvider;
import io.opentelemetry.sdk.metrics.data.MetricData;
import io.opentelemetry.sdk.testing.exporter.InMemoryMetricReader;

/**
 * Metrics and spans of every call through OpenTelemetry: calls per
 * operation, how long they take, why they fail, and the connections of a
 * pool (docs/java/telemetry.md).
 *
 * <p>A program builds its OpenTelemetry with the exporter of its backend
 * (OTLP, Prometheus), or uses the global one of the Java agent; this one
 * keeps the metrics in memory and prints them, so that it needs nothing else.
 */
public final class TelemetryExample {
    private TelemetryExample() {}

    public static void main(String[] arguments) {
        InMemoryMetricReader reader = InMemoryMetricReader.create();
        try (OpenTelemetrySdk sdk = OpenTelemetrySdk.builder()
                .setMeterProvider(SdkMeterProvider.builder().registerMetricReader(reader).build())
                .build()) {
            // One Telemetry for the program: the trace of every client of the
            // pool, and the gauges of its connections.
            Telemetry telemetry = new Telemetry(sdk);
            try (Pool pool = Pool.open(Common.options().trace(telemetry), 2)) {
                telemetry.observePool("kms", pool);
                try (Client client = pool.get()) {
                    String key = Common.createAesKey(client, Common.uniqueName("telemetry"),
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
        } catch (KmipException error) {
            System.exit(Common.report(error));
        }
    }
}
```
