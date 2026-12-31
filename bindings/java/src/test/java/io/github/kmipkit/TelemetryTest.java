package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.telemetry.Telemetry;
import io.opentelemetry.api.GlobalOpenTelemetry;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.context.Context;
import io.opentelemetry.context.Scope;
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
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;

/** The events of a call and the OpenTelemetry adapter (docs/telemetry.md). */
@SuppressWarnings("try") // A Scope is only closed.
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
            try (Client client = pool.acquire()) {
                assertEquals(1, pool.inUse());
                client.discoverVersions(new DiscoverVersionsRequest());
                assertThrows(KmipException.class,
                    () -> client.get(new GetRequest().uniqueIdentifier("no-such-object")));
                Collection<MetricData> metrics = reader.collectAllMetrics();
                assertEquals(Kmip.libraryVersion(),
                    metrics.iterator().next().getInstrumentationScopeInfo().getVersion());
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
            assertEquals(Kmip.libraryVersion(), span.getInstrumentationScopeInfo().getVersion());
            names.add(span.getName() + " " + span.getStatus().getStatusCode());
        }
        names.sort(null);
        assertEquals(List.of("KMIP Discover Versions UNSET", "KMIP Get ERROR"), names);
        sdk.close();
    }

    @Test
    void aClosedPoolIsNotReported() {
        InMemoryMetricReader reader = InMemoryMetricReader.create();
        try (OpenTelemetrySdk sdk = OpenTelemetrySdk.builder()
                .setMeterProvider(SdkMeterProvider.builder().registerMetricReader(reader).build()).build()) {
            Pool pool = Pool.open(new ClientOptions().host("127.0.0.1").port(1), 3);
            new Telemetry(sdk).observePool("kms", pool);
            assertEquals(2, reader.collectAllMetrics().size());
            pool.close();
            assertEquals(List.of(), List.copyOf(reader.collectAllMetrics()));
        }
    }

    /** An asynchronous pool, with the instruments of the whole program. */
    @Test
    void anAsynchronousPoolIsObservedToo() throws Exception {
        InMemoryMetricReader reader = InMemoryMetricReader.create();
        GlobalOpenTelemetry.resetForTest();
        try (OpenTelemetrySdk sdk = OpenTelemetrySdk.builder()
                .setMeterProvider(SdkMeterProvider.builder().registerMetricReader(reader).build())
                .buildAndRegisterGlobal();
                AsyncPool pool = AsyncPool.open(TestServer.get().options(), 3)) {
            AutoCloseable observed = Telemetry.global().observeAsyncPool("later", pool);
            LongPointData most = metric(reader.collectAllMetrics(), "kmip.client.connection.max")
                .getLongSumData().getPoints().iterator().next();
            assertEquals(3, most.getValue());
            assertEquals("later", most.getAttributes().get(AttributeKey.stringKey("kmip.pool.name")));
            observed.close();
            assertTrue(reader.collectAllMetrics().isEmpty());
        } finally {
            GlobalOpenTelemetry.resetForTest();
        }
    }

    /** The server chooses the number: the span says it, and the measure, whose attributes a backend keeps, does not. */
    @Test
    void aReasonKmipDoesNotNameIsOneValueOfTheMeasure() {
        InMemoryMetricReader reader = InMemoryMetricReader.create();
        InMemorySpanExporter spans = InMemorySpanExporter.create();
        AttributeKey<String> key = AttributeKey.stringKey("kmip.result_reason");
        List<String> reasons = List.of("0x80000001", "0x80000002", "Item Not Found");
        try (OpenTelemetrySdk sdk = OpenTelemetrySdk.builder()
                .setMeterProvider(SdkMeterProvider.builder().registerMetricReader(reader).build())
                .setTracerProvider(SdkTracerProvider.builder()
                    .addSpanProcessor(SimpleSpanProcessor.create(spans)).build())
                .build()) {
            Telemetry telemetry = new Telemetry(sdk);
            for (String reason : reasons) {
                telemetry.accept(new Event(EventKind.CALL, "", null, 0, null, 0, 0, 0, null, null,
                    "Get", 1000, ErrorKind.SERVER, reason));
            }
            assertEquals(List.of("Item Not Found 1", "_OTHER 2"),
                metric(reader.collectAllMetrics(), "rpc.client.call.duration").getHistogramData().getPoints().stream()
                    .map(point -> point.getAttributes().get(key) + " " + point.getCount()).sorted().toList());
            assertEquals(reasons, spans.getFinishedSpanItems().stream()
                .map(span -> span.getAttributes().get(key)).toList());
        }
    }

    private static final QueryRequest QUERY = new QueryRequest();

    /** The spans of a program and of the library, in memory. */
    private static final class Traced implements AutoCloseable {
        final InMemorySpanExporter spans = InMemorySpanExporter.create();
        final OpenTelemetrySdk sdk = OpenTelemetrySdk.builder()
            .setTracerProvider(SdkTracerProvider.builder()
                .addSpanProcessor(SimpleSpanProcessor.create(spans)).build())
            .build();
        final Telemetry telemetry = new Telemetry(sdk);

        Span span(String name) {
            return sdk.getTracer("program").spanBuilder(name).startSpan();
        }

        /** The spans of the library, each with the identifier of its parent, in order; none is left. */
        List<String> taken() {
            List<String> found = new ArrayList<>();
            for (SpanData span : spans.getFinishedSpanItems()) {
                if (span.getName().startsWith("KMIP ")) {
                    found.add(span.getParentSpanId() + " " + span.getName().substring(5));
                }
            }
            spans.reset();
            found.sort(null);
            return found;
        }

        @Override
        public void close() {
            sdk.close();
        }
    }

    private static String under(Span span, String operation) {
        return span.getSpanContext().getSpanId() + " " + operation;
    }

    private static List<String> sorted(String... spans) {
        return java.util.stream.Stream.of(spans).sorted().toList();
    }

    @Test
    void theSpanOfACallOfAClientIsUnderThatOfTheProgram() {
        try (Traced on = new Traced();
                Client client = Client.connect(EnvelopeTest.options().trace(on.telemetry))) {
            String key = EnvelopeTest.kmsKey(client);
            on.taken();
            Span span = on.span("task");
            try (Scope current = span.makeCurrent()) {
                client.query(QUERY);
                Batch batch = client.batch();
                batch.add(QUERY);
                batch.send();
                try (Envelope envelope = new Envelope(key)) {
                    envelope.seal(client, new byte[] {1}, new byte[0]);
                }
            }
            assertEquals(sorted(under(span, "Query"), under(span, "Batch"), under(span, "Encrypt")), on.taken());
        }
    }

    @Test
    void theSpanOfARequestOfAnAsyncPoolIsUnderWhereItWasMade() throws Exception {
        try (Traced on = new Traced()) {
            Span first = on.span("first");
            Span second = on.span("second");
            Context here = Context.current();
            List<String> chained = new CopyOnWriteArrayList<>();
            List<CompletableFuture<?>> asked = new ArrayList<>();
            int before = Upcalls.registered();
            try (AsyncPool pool = AsyncPool.open(TestServer.get().options().trace(on.telemetry), 2)) {
                for (Span span : List.of(first, second)) {
                    try (Scope current = span.makeCurrent()) {
                        asked.add(pool.query(QUERY));
                        asked.add(pool.sendRaw(QUERY));
                        Batch batch = pool.batch();
                        batch.add(QUERY);
                        asked.add(batch.sendAsync());
                        // A request made where another is answered is of the same.
                        asked.add(pool.query(QUERY).thenCompose(answer -> {
                            chained.add(Span.current().getSpanContext().getSpanId());
                            return pool.query(QUERY);
                        }));
                    }
                }
                for (CompletableFuture<?> each : asked) {
                    each.get(30, TimeUnit.SECONDS);
                }
                assertEquals(here, Context.current());
            }
            assertEquals(sorted(
                under(first, "Query"), under(first, "Query"), under(first, "Query"), under(first, "Query"),
                under(first, "Batch"),
                under(second, "Query"), under(second, "Query"), under(second, "Query"), under(second, "Query"),
                under(second, "Batch")), on.taken());
            chained.sort(null);
            assertEquals(sorted(first.getSpanContext().getSpanId(), second.getSpanContext().getSpanId()), chained);
            // Fewer if what another test left is collected meanwhile.
            assertTrue(Upcalls.registered() <= before, "nothing is kept for them");
        }
    }

    /** Answers nothing. */
    private static final class Silent implements AsyncTransport {
        final CountDownLatch asked = new CountDownLatch(1);

        @Override
        public CompletionStage<byte[]> exchange(byte[] request) {
            asked.countDown();
            return new CompletableFuture<>();
        }
    }

    @Test
    void aCancelledRequestIsASpanWithItsError() throws Exception {
        try (Traced on = new Traced()) {
            Silent transport = new Silent();
            Span span = on.span("task");
            List<String> logged = new CopyOnWriteArrayList<>();
            try (AsyncPool pool = AsyncPool.over(transport, KmipVersion.V2_1)) {
                // The way to log the trace as well, which keeps the span.
                pool.setTrace(on.telemetry.andThen(event -> { }).andThen(event -> {
                    if (event.kind() == EventKind.CALL) {
                        logged.add(event.errorKind() + " " + Span.current().getSpanContext().getSpanId());
                    }
                }));
                CompletableFuture<QueryResponse> underWay;
                try (Scope current = span.makeCurrent()) {
                    underWay = pool.query(QUERY);
                }
                assertTrue(transport.asked.await(30, TimeUnit.SECONDS));
                assertTrue(underWay.cancel(true));
            }
            assertEquals(List.of("CANCELLED " + span.getSpanContext().getSpanId()), logged);
            SpanData call = on.spans.getFinishedSpanItems().get(0);
            assertEquals(span.getSpanContext().getSpanId(), call.getParentSpanId());
            assertEquals("CANCELLED", call.getAttributes().get(AttributeKey.stringKey("error.type")));
            assertEquals(StatusCode.ERROR, call.getStatus().getStatusCode());
        }
    }

    /** What a trace that is a {@link TraceContext} is asked, and what happens when it fails. */
    private static final class Asked implements Consumer<Event>, TraceContext {
        final AtomicInteger current = new AtomicInteger();
        final AtomicInteger calls = new AtomicInteger();
        volatile boolean fails;

        @Override
        public void accept(Event event) {
            if (event.kind() == EventKind.CALL) {
                calls.incrementAndGet();
            }
        }

        @Override
        public Object current() {
            current.incrementAndGet();
            if (fails) {
                throw new IllegalStateException("current");
            }
            return "here";
        }

        @Override
        public Scope enter(Object made) {
            assertEquals("here", made);
            throw new IllegalStateException("enter");
        }
    }

    /** A trace that asks {@code asked} what is current. */
    private record Current(java.util.function.Supplier<Object> asked) implements Consumer<Event>, TraceContext {
        @Override
        public void accept(Event event) { }

        @Override
        public Object current() {
            return asked.get();
        }

        @Override
        public Scope enter(Object made) {
            return () -> { };
        }
    }

    @Test
    void whatSaysWhatIsCurrentCannotFreeTheBatchBeingSent() throws Exception {
        try (AsyncPool pool = AsyncPool.open(TestServer.get().options(), 1); Batch batch = pool.batch()) {
            List<String> refused = new CopyOnWriteArrayList<>();
            pool.setTrace(new Current(() -> {
                for (Runnable use : List.<Runnable>of(batch::close, () -> batch.onError(1), batch::sendAsync)) {
                    try {
                        use.run();
                    } catch (IllegalStateException again) {
                        refused.add(again.getMessage());
                    }
                }
                return null;
            }));
            Receipt<QueryResponse> receipt = batch.add(QUERY);
            assertNotNull(batch.sendAsync().get(30, TimeUnit.SECONDS).get(receipt));
            assertEquals(3, refused.size());
        }
    }

    @Test
    void aFutureThatEndedKeepsNothingOfItsContext() throws Exception {
        try (AsyncPool pool = AsyncPool.open(TestServer.get().options(), 1)) {
            List<java.lang.ref.WeakReference<Object>> given = new CopyOnWriteArrayList<>();
            pool.setTrace(new Current(() -> {
                Object context = new Object();
                given.add(new java.lang.ref.WeakReference<>(context));
                return context;
            }));
            List<CompletableFuture<QueryResponse>> ended = new ArrayList<>();
            ended.add(pool.query(QUERY));
            ended.get(0).get(30, TimeUnit.SECONDS);
            ended.add(pool.send((QueryRequest) null));
            assertTrue(ended.get(1).isCompletedExceptionally());
            assertEquals(2, given.size());
            for (int turn = 0; turn < 200 && given.stream().anyMatch(one -> one.get() != null); turn++) {
                System.gc();
                Thread.sleep(10);
            }
            assertTrue(given.stream().allMatch(one -> one.get() == null));
            assertEquals(2, ended.size());
        }
    }

    @Test
    void whatIsCurrentIsOnlyAskedForATraceAndItsFailuresStopNothing() throws Exception {
        Asked asked = new Asked();
        try (AsyncPool pool = AsyncPool.open(TestServer.get().options(), 1)) {
            pool.query(QUERY).get(30, TimeUnit.SECONDS);
            assertEquals(0, asked.current.get());
            pool.setTrace(asked);
            pool.query(QUERY).get(30, TimeUnit.SECONDS);
            asked.fails = true;
            pool.query(QUERY).get(30, TimeUnit.SECONDS);
            assertEquals(2, asked.current.get());
            assertEquals(2, asked.calls.get());
            pool.setTrace(null);
            pool.query(QUERY).get(30, TimeUnit.SECONDS);
            assertEquals(2, asked.current.get());
        }
    }
}
