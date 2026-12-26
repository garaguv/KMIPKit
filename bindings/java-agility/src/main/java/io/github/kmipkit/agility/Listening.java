package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.lang.ref.WeakReference;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * The listener of a guard or of a store. It may refer to its owner, so nothing
 * but this keeps it alive: not the table, nor the cleaner of the owner, which
 * has only {@link #forget}.
 */
final class Listening<T> {
    /** Every listener, by the number given to the library as {@code user}. */
    private static final Map<Long, WeakReference<Consumer<?>>> ALL = new ConcurrentHashMap<>();
    private static final AtomicLong NEXT = new AtomicLong(1);

    /** Set on a thread while it is in a listener, whichever. */
    private static final ThreadLocal<Boolean> IN_ANY = new ThreadLocal<>();

    /** Set on a thread while it is in the listener. */
    private final ThreadLocal<Boolean> inside = new ThreadLocal<>();
    /** The number of the listener, or 0. */
    private final AtomicLong number = new AtomicLong();
    /** The listener, kept alive here. */
    @SuppressWarnings("unused")
    private Consumer<T> current;

    /** The listener {@code user}, which the library was given with the upcall of a {@code T}; or null. */
    @SuppressWarnings("unchecked")
    static <T> Consumer<T> of(MemorySegment user) {
        WeakReference<Consumer<?>> listener = ALL.get(user.address());
        return listener == null ? null : (Consumer<T>) listener.get();
    }

    /** What a listener threw, which may not cross into the library: said in the logs. */
    static void failed(String message, Throwable failure) {
        try {
            System.getLogger("io.github.kmipkit.agility").log(System.Logger.Level.ERROR, message, failure);
        } catch (Throwable ignored) {
            // Nor may what a logger throws: it would end the JVM.
        }
    }

    /**
     * Puts {@code listener}, or none if it is null, in place of the one there
     * is: {@code function} of the library gives {@code owner} the {@code upcall}.
     */
    void set(Owned owner, MethodHandle function, MemorySegment upcall, Consumer<T> listener) {
        // The library refuses it too, but the lock below may be of a thread
        // that waits there for this listener to end, or for one that waits for
        // this thread's.
        if (IN_ANY.get() != null) {
            throw new AgilityException(AgilityException.INVALID_ARGUMENT,
                "kmipkit-agility: a listener cannot change a listener", 0, 0, "");
        }
        Consumer<T> marked = listener == null ? null : marking(listener);
        long given = listener == null ? 0 : NEXT.getAndIncrement();
        // Held to the end: closed meanwhile, it forgets the listener after this.
        owner.holding(() -> {
            // One change at a time: the number the library has is the one kept.
            synchronized (this) {
                if (listener != null) {
                    ALL.put(given, new WeakReference<>(marked));
                }
                try (Arena arena = Arena.ofConfined()) {
                    MemorySegment called = listener == null ? MemorySegment.NULL : upcall;
                    Native.check(arena, error -> (int) function.invokeExact(
                        owner.pointer(), called, MemorySegment.ofAddress(given), error));
                } catch (RuntimeException | Error failed) {
                    ALL.remove(given);
                    throw failed;
                }
                ALL.remove(number.getAndSet(given));
                current = marked;
            }
            return null;
        });
    }

    /** What to do once the owner is freed: the library no longer calls it. It does not refer to the listener. */
    Runnable forget() {
        AtomicLong number = this.number;
        return () -> ALL.remove(number.getAndSet(0));
    }

    /** What {@code body} returns, with no listener changed by its thread while it runs. */
    static <R> R within(Callable<R> body) throws Exception {
        Boolean before = IN_ANY.get();
        IN_ANY.set(true);
        try {
            return body.call();
        } finally {
            if (before == null) {
                IN_ANY.remove();
            }
        }
    }

    /** Fails on a thread that is in the listener of the {@code owner} to close. */
    void refuseClose(String owner) {
        if (inside.get() != null) {
            throw new IllegalStateException("the " + owner + " cannot be closed by its own listener");
        }
    }

    /** {@code listener}, with {@code inside} set on its thread while it runs. */
    private Consumer<T> marking(Consumer<T> listener) {
        return told -> {
            // It may be called from within itself.
            Boolean before = inside.get();
            Boolean beforeAny = IN_ANY.get();
            inside.set(true);
            IN_ANY.set(true);
            try {
                listener.accept(told);
            } finally {
                if (before == null) {
                    inside.remove();
                }
                if (beforeAny == null) {
                    IN_ANY.remove();
                }
            }
        };
    }
}
