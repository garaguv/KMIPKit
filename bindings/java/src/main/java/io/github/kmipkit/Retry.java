package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.MemorySegment;
import java.time.Duration;
import java.util.List;
import java.util.Objects;

/**
 * When to send a request again after the connection failed
 * (docs/connections.md). Without one, a client sends again once the
 * operations that only read.
 *
 * @param attempts how many times more, at most; 0: never, and then nothing else is said
 * @param delay how long to wait before the first
 * @param backoff by how much the wait is multiplied each time; {@link #of} gives 2; 1 waits the same
 *     every time
 * @param maxDelay the longest wait; null: the default, 30 s; zero: no wait at all, whatever {@code delay} is
 * @param also the operations ({@link io.github.kmipkit.spec.Operation}) to
 *     repeat besides the ones that only read
 */
public record Retry(int attempts, Duration delay, int backoff, Duration maxDelay, List<Integer> also) {
    private static final long ATTEMPTS = Layouts.offset(Structs.KMIP_RETRY, "attempts");
    private static final long DELAY = Layouts.offset(Structs.KMIP_RETRY, "delay_ms");
    private static final long BACKOFF = Layouts.offset(Structs.KMIP_RETRY, "backoff");
    private static final long MAX_DELAY = Layouts.offset(Structs.KMIP_RETRY, "max_delay_ms");
    private static final long ALSO = Layouts.offset(Structs.KMIP_RETRY, "also");

    /**
     * Checks the values and copies the list.
     *
     * @throws IllegalArgumentException if a number or a duration is negative,
     *     {@code backoff} is 0, or it says how to try again and
     *     {@code attempts} is 0
     */
    public Retry {
        Objects.requireNonNull(delay, "delay");
        if (attempts < 0) {
            throw new IllegalArgumentException("attempts cannot be negative: " + attempts);
        }
        if (backoff <= 0) {
            throw new IllegalArgumentException("backoff is 1 or more, and 2 the usual: " + backoff);
        }
        if (delay.isNegative()) {
            throw new IllegalArgumentException("delay cannot be negative: " + delay);
        }
        if (maxDelay != null && maxDelay.isNegative()) {
            throw new IllegalArgumentException("maxDelay cannot be negative: " + maxDelay);
        }
        also = also == null ? List.of() : List.copyOf(also);
        boolean usual = maxDelay == null || maxDelay.equals(Duration.ofSeconds(30));
        if (attempts == 0 && !(delay.isZero() && backoff == 2 && usual && also.isEmpty())) {
            throw new IllegalArgumentException("attempts is 0, and how to try again is said: say how many");
        }
    }

    /**
     * Up to {@code attempts} more times, waiting {@code delay} before the first,
     * twice as long each time.
     *
     * @param attempts how many times more
     * @param delay the first wait
     * @return the retry
     */
    public static Retry of(int attempts, Duration delay) {
        return new Retry(attempts, delay, 2, null, List.of());
    }

    /** Milliseconds, at most {@code Long.MAX_VALUE}: longer is that. */
    private static long millis(Duration duration) {
        try {
            return duration.toMillis();
        } catch (ArithmeticException tooLong) {
            return Long.MAX_VALUE;
        }
    }

    MemorySegment write(Marshal marshal) {
        MemorySegment structure = marshal.sized(Structs.KMIP_RETRY);
        structure.set(JAVA_INT, ATTEMPTS, attempts);
        // 0 is the default for the longest wait there: with a zero, no first wait, and so none.
        boolean none = delay.isZero() || maxDelay != null && maxDelay.isZero();
        structure.set(JAVA_LONG, DELAY, none ? 0 : Math.max(millis(delay), 1));
        structure.set(JAVA_INT, BACKOFF, attempts == 0 ? 0 : backoff);
        structure.set(JAVA_LONG, MAX_DELAY, maxDelay == null ? 0 : Math.max(millis(maxDelay), 1));
        marshal.integers(structure, ALSO, also.isEmpty() ? null : also);
        return structure;
    }
}
