package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.telemetry.Telemetry;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.sdk.OpenTelemetrySdk;
import io.opentelemetry.sdk.metrics.SdkMeterProvider;
import io.opentelemetry.sdk.metrics.data.HistogramPointData;
import io.opentelemetry.sdk.metrics.data.LongPointData;
import io.opentelemetry.sdk.metrics.data.MetricData;
import io.opentelemetry.sdk.testing.exporter.InMemoryMetricReader;
import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import io.opentelemetry.sdk.trace.SdkTracerProvider;
import io.opentelemetry.sdk.trace.data.SpanData;
import io.opentelemetry.sdk.trace.export.SimpleSpanProcessor;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;

/** The events of a call and the OpenTelemetry adapter (docs/telemetry.md). */
class TelemetryTest {
    private static MetricData metric(Collection<MetricData> metrics, String name) {
        return metrics.stream().filter(m -> m.getName().equals(name)).findFirst().orElseThrow();
    }

    @Test
    void everyCallIsAnEventAMeasureAndASpan() throws Exception {
        InMemoryMetricReader reader = InMemoryMetricReader.create();
        InMemorySpanExporter spans = InMemorySpanExporter.create();
        OpenTelemetrySdk sdk = OpenTelemetrySdk.builder()
            .setMeterProvider(SdkMeterProvider.builder().registerMetricReader(reader).build())
            .setTracerProvider(SdkTracerProvider.builder()
                .addSpanProcessor(SimpleSpanProcessor.create(spans)).build())
            .build();
        Telemetry telemetry = new Telemetry(sdk);
        List<Event> calls = new CopyOnWriteArrayList<>();
        ClientOptions options = TestServer.get().options().trace(event -> {
            if (event.kind() == EventKind.CALL) {
                calls.add(event);
            }
            telemetry.accept(event);
        });
        try (Pool pool = Pool.open(options, 2)) {
            // Observed again: under its last name only.
            telemetry.observePool("before", pool);
            AutoCloseable observed = telemetry.observePool("kms", pool);
            try (Client client = pool.get()) {
                assertEquals(1, pool.inUse());
                client.discoverVersions(new DiscoverVersionsRequest());
                assertThrows(KmipException.class,
                    () -> client.get(new GetRequest().uniqueIdentifier("no-such-object")));
                Collection<MetricData> metrics = reader.collectAllMetrics();
                List<String> used = new ArrayList<>();
                for (LongPointData point : metric(metrics, "kmip.client.connection.count")
                        .getLongSumData().getPoints()) {
                    used.add(point.getAttributes().get(
                        AttributeKey.stringKey("kmip.client.connection.state")) + "=" + point.getValue());
                }
                used.sort(null);
                assertEquals(List.of("idle=0", "used=1"), used);
                List<String> measured = new ArrayList<>();
                for (HistogramPointData point : metric(metrics, "rpc.client.call.duration")
                        .getHistogramData().getPoints()) {
                    assertEquals(18, point.getBoundaries().size(), "the bounds, in seconds");
                    assertEquals(0.0001, point.getBoundaries().get(0));
                    assertEquals("kmip",
                        point.getAttributes().get(AttributeKey.stringKey("rpc.system.name")));
                    measured.add(point.getAttributes().get(AttributeKey.stringKey("rpc.method")) + " "
                        + point.getAttributes().get(AttributeKey.stringKey("error.type")) + " "
                        + point.getCount());
                }
                measured.sort(null);
                assertEquals(List.of("Discover Versions null 1", "Get SERVER 1"), measured);
            }
            assertEquals(0, pool.inUse());
            // Stopped: nothing more is said of the pool.
            observed.close();
            assertTrue(reader.collectAllMetrics().stream()
                .noneMatch(metric -> metric.getName().startsWith("kmip.client.connection.")));
        }

        // The events say the same.
        assertEquals(2, calls.size());
        assertEquals("Discover Versions", calls.get(0).operation());
        assertEquals(null, calls.get(0).errorKind());
        assertEquals(ErrorKind.SERVER, calls.get(1).errorKind());
        assertNotNull(calls.get(1).resultReason());
        assertTrue(calls.get(1).durationMicros() > 0);

        List<String> names = new ArrayList<>();
        for (SpanData span : spans.getFinishedSpanItems()) {
            names.add(span.getName() + " " + span.getStatus().getStatusCode());
        }
        names.sort(null);
        assertEquals(List.of("KMIP Discover Versions UNSET", "KMIP Get ERROR"), names);
        sdk.close();
    }
}
