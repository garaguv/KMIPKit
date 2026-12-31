package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.MemorySegment;
import java.time.Duration;
import java.util.Objects;
import java.util.function.BooleanSupplier;

/**
 * A wait for the answer of a request that the server performs asynchronously:
 * what {@link Client#waitFor(byte[], Duration)}, {@link Pool#waitFor(byte[], Duration)}
 * and {@link AsyncPool#waitFor(byte[], Duration)} return. A convenience of this
 * library over <em>Poll</em>, not an operation of KMIP.
 *
 * <p>It sends <em>Poll</em> until the server has the answer, with a pause of 200
 * ms that doubles up to 5 seconds. Every error has the value
 * ({@link KmipException#correlationValue()}), to wait again with:
 *
 * <ul>
 * <li>{@link ErrorKind#PENDING}: the time ended, and the server had not done it;</li>
 * <li>{@link ErrorKind#CANCELLED}: the thread was interrupted, and stays so, or
 *     its pool was closed. The future of an {@link AsyncPool} that is cancelled ends
 *     with a {@link java.util.concurrent.CancellationException} that has it among its
 *     causes ({@link AsyncPool#waitFor}), and nothing more is sent;</li>
 * <li>any other says in {@link KmipException#values()} that it was interrupted: if
 *     {@link ErrorValues#done()} has a <em>Poll</em>, the answer may have been lost
 *     with it.</li>
 * </ul>
 *
 * <p>A <em>Poll</em> under way ends by its own limit
 * ({@link Call#exchangeTimeout(Duration)}), and is never sent again by {@link Retry}.
 *
 * <p>It does nothing until it is sent. Rust: {@code kmipkit::client::WaitFor}. From
 * 2.0.0 on.
 *
 * @param <T> what {@link #send()} returns: {@link PollResponse}, or a
 *     {@link java.util.concurrent.CompletableFuture} of it from an {@link AsyncPool}
 */
public final class WaitCall<T> {
    private static final long UP_TO = Layouts.offset(Structs.KMIP_WAIT, "up_to_ms");
    private static final long EVERY = Layouts.offset(Structs.KMIP_WAIT, "every_ms");
    private static final long SILENCE = Layouts.offset(Structs.KMIP_WAIT, "silence_ms");
    private static final long STOP = Layouts.offset(Structs.KMIP_WAIT, "stop");
    private static final long STOP_USER = Layouts.offset(Structs.KMIP_WAIT, "stop_user");

    /** KMIP_NO_LIMIT. */
    private static final long NO_LIMIT = Long.MAX_VALUE;

    /** What sends it: the client or the pool that started it. */
    @FunctionalInterface
    interface Sender<T> {
        T send(WaitCall<T> wait);
    }

    private final Sender<T> sender;
    final byte[] value;
    private final long upTo;
    private long every;
    private long silence;
    private Call call;

    WaitCall(Sender<T> sender, byte[] value, Duration upTo) {
        this.sender = sender;
        this.value = Objects.requireNonNull(value, "value").clone();
        // KMIP_NO_WAIT; and a negative, a time that has ended, stays so.
        this.upTo = upTo == null ? NO_LIMIT : upTo.isZero() ? Long.MIN_VALUE : ClientOptions.millis(upTo);
    }

    private static long above0(Duration time, String what) {
        if (time.isNegative() || time.isZero()) {
            throw new IllegalArgumentException(what + " is above 0");
        }
        return ClientOptions.millis(time);
    }

    /**
     * How long the pause between two <em>Poll</em>s is, always the same.
     *
     * @param pause how long
     * @return this call
     */
    public WaitCall<T> every(Duration pause) {
        every = above0(pause, "every");
        return this;
    }

    /**
     * How long without any answer of the server before it gives up, counted from
     * the last one: 60 seconds if this is not called.
     *
     * @param time how long, or null for no limit
     * @return this call
     */
    public WaitCall<T> silence(Duration time) {
        silence = time == null ? NO_LIMIT : above0(time, "silence");
        return this;
    }

    /**
     * What each <em>Poll</em> is sent with: settings, a time limit and fields of the
     * header. What is of one request alone is refused.
     *
     * @param call the call, or null for nothing more
     * @return this call
     */
    public WaitCall<T> call(Call call) {
        this.call = call;
        return this;
    }

    /**
     * Waits for the answer: from a {@link Client} or a {@link Pool}, once it comes;
     * from an {@link AsyncPool}, at once, as a future that completes with it. Rust:
     * {@code .send()}.
     *
     * @return the answer, which {@link PollResponse} reads as the response of the
     *     operation waited for, or its future
     * @throws KmipException if the answer did not come, as is said above. From an
     *     {@link AsyncPool}, the future fails with it instead.
     */
    public T send() {
        return sender.send(this);
    }

    /** The {@code kmip_wait}; {@code user} is that of its {@code stop}, null for none. */
    MemorySegment write(Marshal marshal, MemorySegment user) {
        MemorySegment wait = marshal.sized(Structs.KMIP_WAIT);
        wait.set(JAVA_LONG, UP_TO, upTo);
        wait.set(JAVA_LONG, EVERY, every);
        wait.set(JAVA_LONG, SILENCE, silence);
        if (user != null) {
            wait.set(ADDRESS, STOP, Upcalls.Stops.FUNCTION);
            wait.set(ADDRESS, STOP_USER, user);
        }
        return wait;
    }

    MemorySegment call(Marshal marshal) {
        return Call.write(marshal, call);
    }

    /** One of the two functions of C that wait on this thread. */
    @FunctionalInterface
    interface Function {
        int call(MemorySegment value, long length, MemorySegment wait, MemorySegment call, MemorySegment polled,
                 MemorySegment error);
    }

    /** Waits on this thread, until {@code stop} says so or it is interrupted. */
    PollResponse blocking(Function function, BooleanSupplier stop) {
        PollRequest poll = new PollRequest();
        MemorySegment user = Upcalls.register(stop);
        try (Marshal marshal = new Marshal()) {
            MemorySegment polled = marshal.sized(poll.responseLayout());
            MemorySegment error = marshal.pointer();
            try {
                KmipException.check(function.call(marshal.cBytes(value), value.length, write(marshal, user),
                    call(marshal), polled, error), error);
                return poll.read(polled);
            } finally {
                // Accepts a structure the call did not fill.
                Native.kmip_response_free(polled);
            }
        } finally {
            Upcalls.unregister(user);
        }
    }

    @Override
    public String toString() {
        return Show.structure("WaitCall", "call", call);
    }
}
