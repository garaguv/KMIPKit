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
