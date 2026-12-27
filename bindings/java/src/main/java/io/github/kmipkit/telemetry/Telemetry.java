package io.github.kmipkit.telemetry;

import io.github.kmipkit.AsyncPool;
import io.github.kmipkit.Event;
import io.github.kmipkit.EventKind;
import io.github.kmipkit.Kmip;
import io.github.kmipkit.Pool;
import io.github.kmipkit.TraceContext;
import io.opentelemetry.api.GlobalOpenTelemetry;
import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.common.AttributesBuilder;
import io.opentelemetry.api.metrics.DoubleHistogram;
import io.opentelemetry.api.metrics.Meter;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.SpanKind;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.api.trace.Tracer;
import io.opentelemetry.context.Context;
import java.lang.ref.WeakReference;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.IntSupplier;

/**
 * Turns the events of a client's trace into OpenTelemetry metrics and spans
 * (docs/telemetry.md), with {@code io.opentelemetry:opentelemetry-api}, an
 * optional dependency the program adds. From 1.2.0 on.
 *
 * <pre>{@code
 * Telemetry telemetry = Telemetry.global();
 * Pool pool = Pool.open(options.trace(telemetry), 4);
 * telemetry.observePool("kms", pool);
 * }</pre>
 *
 * <p>It is the trace function: a program that also wants the trace calls
 * {@link #accept} from its own function. Safe to use from several threads.
 *
 * <p>The parent of a span is the span that was current where the call was
 * made. For the requests of an {@link AsyncPool} it is a {@link TraceContext}
 * too, from 1.4.0 on: a function of the program that calls it from inside is
 * made with {@link #andThen}, or passes that on, to keep it.
 */
public final class Telemetry implements Consumer<Event>, TraceContext {
    private static final String SCOPE = "kmipkit";
    /**
     * The bounds of the histograms' buckets, in seconds: those OpenTelemetry's
     * conventions give for {@code rpc.client.call.duration}. The SDK's own are
     * for milliseconds, and would put every call in the first bucket.
     */
    private static final List<Double> SECONDS = List.of(0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05,
        0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0);
    private static final AttributeKey<String> SYSTEM = AttributeKey.stringKey("rpc.system.name");
    private static final AttributeKey<String> METHOD = AttributeKey.stringKey("rpc.method");
    private static final AttributeKey<String> ERROR = AttributeKey.stringKey("error.type");
    private static final AttributeKey<String> REASON = AttributeKey.stringKey("kmip.result_reason");
    private static final AttributeKey<String> POOL = AttributeKey.stringKey("kmip.pool.name");
    private static final AttributeKey<String> STATE =
        AttributeKey.stringKey("kmip.client.connection.state");

    private final Meter meter;
    private final Tracer tracer;
    private final DoubleHistogram calls;
    private final DoubleHistogram waits;
    private final List<Observed<?>> observed = new ArrayList<>();
    private boolean observing;

    /**
     * The instruments, made with {@code openTelemetry}'s meter and tracer,
     * whose version is that of the library ({@link Kmip#libraryVersion()}).
     *
     * @param openTelemetry the program's OpenTelemetry
     */
    public Telemetry(OpenTelemetry openTelemetry) {
        meter = openTelemetry.meterBuilder(SCOPE).setInstrumentationVersion(Kmip.libraryVersion()).build();
        tracer = openTelemetry.tracerBuilder(SCOPE).setInstrumentationVersion(Kmip.libraryVersion()).build();
        calls = meter.histogramBuilder("rpc.client.call.duration").setUnit("s")
            .setDescription("How long each KMIP call took, retries included.")
            .setExplicitBucketBoundariesAdvice(SECONDS).build();
        waits = meter.histogramBuilder("kmip.client.connection.wait_time").setUnit("s")
            .setDescription("How long a call waited for a connection of a full pool.")
            .setExplicitBucketBoundariesAdvice(SECONDS).build();
    }

    /**
     * The instruments, made with {@link GlobalOpenTelemetry}.
     *
     * @return them
     */
    public static Telemetry global() {
        return new Telemetry(GlobalOpenTelemetry.get());
    }

    /**
     * Records one event: a call is a measure of {@code rpc.client.call.duration}
     * and a span; a wait for a pool, a measure of
     * {@code kmip.client.connection.wait_time}. Other events are not used.
     *
     * @param event an event of the trace
     */
    @Override
    public void accept(Event event) {
        if (event.kind() == EventKind.POOL_WAITED) {
            waits.record(event.durationMicros() / 1e6);
            return;
        }
        if (event.kind() != EventKind.CALL) {
            return;
        }
        AttributesBuilder builder = Attributes.builder()
            .put(SYSTEM, "kmip")
            .put(METHOD, event.operation());
        if (event.errorKind() != null) {
            builder.put(ERROR, event.errorKind().name());
        }
        if (event.resultReason() != null) {
            builder.put(REASON, event.resultReason());
        }
        Attributes attributes = builder.build();
        calls.record(event.durationMicros() / 1e6, attributes);
        Instant end = Instant.now();
        Span span = tracer.spanBuilder("KMIP " + event.operation())
            .setSpanKind(SpanKind.CLIENT)
            .setStartTimestamp(end.minus(event.durationMicros(), ChronoUnit.MICROS))
            .setAllAttributes(attributes)
            .startSpan();
        if (event.errorKind() != null) {
            span.setStatus(StatusCode.ERROR, event.errorKind().name());
        }
        span.end(end);
    }

    /** The context of OpenTelemetry on this thread. */
    @Override
    public Object current() {
        return Context.current();
    }

    @Override
    public Scope enter(Object made) {
        return ((Context) made).makeCurrent()::close;
    }

    /**
     * This trace and then {@code after}, both with the span that was current
     * where the request was made: the way to log the trace as well.
     *
     * @param after the function called after this one
     * @return the trace function of both
     */
    @Override
    public Consumer<Event> andThen(Consumer<? super Event> after) {
        return new Both(this, Objects.requireNonNull(after, "after"));
    }

    private record Both(Telemetry telemetry, Consumer<? super Event> after) implements Consumer<Event>, TraceContext {
        @Override
        public void accept(Event event) {
            telemetry.accept(event);
            after.accept(event);
        }

        @Override
        public Object current() {
            return telemetry.current();
        }

        @Override
        public Scope enter(Object made) {
            return telemetry.enter(made);
        }

        @Override
        public Consumer<Event> andThen(Consumer<? super Event> last) {
            Objects.requireNonNull(last, "last");
            return new Both(telemetry, (Event event) -> {
                after.accept(event);
                last.accept(event);
            });
        }
    }

    /**
     * Reports the connections of {@code pool} while it is open, as
     * {@code kmip.client.connection.count} ({@code used} and {@code idle}) and
     * {@code kmip.client.connection.max}, with {@code kmip.pool.name}. The
     * gauges do not keep the pool from being collected. A native library older
     * than 1.2.0 does not say how many are used: the others are reported. A
     * pool is reported once: observed again, under its last name.
     *
     * @param name the name of the pool in the metrics
     * @param pool the pool
     * @return what stops the reports when closed
     */
    public AutoCloseable observePool(String name, Pool pool) {
        return observe(name, pool, p -> new int[] {used(p::inUse), p.idle(), p.size()});
    }

    /**
     * {@link #observePool} for an asynchronous pool.
     *
     * @param name the name of the pool in the metrics
     * @param pool the pool
     * @return what stops the reports when closed
     */
    public AutoCloseable observeAsyncPool(String name, AsyncPool pool) {
        return observe(name, pool, p -> new int[] {used(p::inUse), p.idle(), p.size()});
    }

    /** -1 with a native library older than 1.2.0, which does not say it. */
    private static int used(IntSupplier inUse) {
        try {
            return inUse.getAsInt();
        } catch (UnsupportedOperationException older) {
            return -1;
        }
    }

    private <P> AutoCloseable observe(String name, P pool, Function<P, int[]> read) {
        Objects.requireNonNull(pool, "pool");
        Observed<P> entry = new Observed<>(Attributes.of(POOL, Objects.requireNonNull(name, "name")), new WeakReference<>(pool), read);
        // Not under the lock their callbacks take.
        synchronized (this) {
            if (!observing) {
                makeGauges();
                observing = true;
            }
        }
        synchronized (observed) {
            observed.removeIf(other -> other.pool.get() == pool);
            observed.add(entry);
        }
        return () -> {
            synchronized (observed) {
                observed.remove(entry);
            }
        };
    }

    /** Made once, and not for each pool: a program may make and close pools for ever. */
    private void makeGauges() {
        meter.upDownCounterBuilder("kmip.client.connection.count")
            .setUnit("{connection}")
            .setDescription("Connections of a pool, used or idle.")
            .buildWithCallback(measure -> each((of, now) -> {
                if (now[0] >= 0) {
                    measure.record(now[0], of.toBuilder().put(STATE, "used").build());
                }
                measure.record(now[1], of.toBuilder().put(STATE, "idle").build());
            }));
        meter.upDownCounterBuilder("kmip.client.connection.max")
            .setUnit("{connection}")
            .setDescription("The most connections a pool opens.")
            .buildWithCallback(measure -> each((of, now) -> measure.record(now[2], of)));
    }

    /** Reads every pool that is open, and forgets the others. */
    private void each(BiConsumer<Attributes, int[]> read) {
        synchronized (observed) {
            observed.removeIf(entry -> {
                int[] now = entry.read();
                if (now != null) {
                    read.accept(entry.of, now);
                }
                return now == null;
            });
        }
    }

    /** A pool observed: not a record, for the identity of each. */
    private static final class Observed<P> {
        private final Attributes of;
        private final WeakReference<P> pool;
        private final Function<P, int[]> read;

        Observed(Attributes of, WeakReference<P> pool, Function<P, int[]> read) {
            this.of = of;
            this.pool = pool;
            this.read = read;
        }

        /** Null once it is closed or collected. */
        int[] read() {
            P alive = pool.get();
            if (alive == null) {
                return null;
            }
            try {
                return read.apply(alive);
            } catch (RuntimeException closed) {
                return null;
            }
        }
    }
}
