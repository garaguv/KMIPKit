package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import io.github.kmipkit.Client;
import io.github.kmipkit.InternalNativeLibraries;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.ref.WeakReference;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * A function of the program that gives each connection of a source or of a
 * check. It may refer to its store, so nothing but the source or the store
 * keeps it alive: the table does not.
 */
final class Asking {
    /** Every one, by the number given to the library as {@code connect_user}. */
    private static final Map<Long, WeakReference<Asking>> ALL = new ConcurrentHashMap<>();
    private static final AtomicLong NEXT = new AtomicLong(1);

    /** Set on a thread while it is in one of them, whichever. */
    private static final ThreadLocal<Boolean> IN_ANY = new ThreadLocal<>();

    private static final MemorySegment UPCALL;

    static {
        try {
            UPCALL = Native.upcall(
                MethodHandles.lookup().findStatic(Asking.class, "ask",
                    MethodType.methodType(void.class, MemorySegment.class, MemorySegment.class)),
                FunctionDescriptor.ofVoid(ADDRESS, ADDRESS));
        } catch (ReflectiveOperationException impossible) {
            throw new AssertionError(impossible);
        }
    }

    /** The number the library has. */
    final long number = NEXT.getAndIncrement();
    /** Set on a thread while it is in a function of its store. */
    final ThreadLocal<Boolean> inside;
    private final Callable<Connection> function;

    Asking(Callable<Connection> function, ThreadLocal<Boolean> inside) {
        this.function = Objects.requireNonNull(function, "connection");
        this.inside = inside;
        ALL.put(number, new WeakReference<>(this));
    }

    /** The library calls {@code number} no more. */
    static void forget(long number) {
        ALL.remove(number);
    }

    /**
     * Fails on a thread that is in one of these: what follows takes a lock
     * whose thread may be waiting for that function to end.
     */
    static void refuseInside() {
        if (IN_ANY.get() != null) {
            throw new AgilityException(AgilityException.INVALID_ARGUMENT,
                "kmipkit-agility: a function that gives a connection cannot register one", 0, 0, "");
        }
    }

    /** The kmip_agility_connection that asks this. */
    MemorySegment toNative(Arena arena) {
        MemorySegment connection = arena.allocate(Native.CONNECTION);
        connection.set(JAVA_LONG, 0, Native.CONNECTION.byteSize());
        connection.set(ADDRESS, Native.offset(Native.CONNECTION, "connect"), UPCALL);
        connection.set(ADDRESS, Native.offset(Native.CONNECTION, "connect_user"), MemorySegment.ofAddress(number));
        return connection;
    }

    /** The library is about to connect. Nothing thrown may cross back into it. */
    private static void ask(MemorySegment user, MemorySegment connecting) {
        try (Arena arena = Arena.ofConfined()) {
            try {
                WeakReference<Asking> asked = ALL.get(user.address());
                Asking asking = asked == null ? null : asked.get();
                if (asking == null) {
                    return; // No answer is no connection.
                }
                Connection connection = asking.call();
                if (connection == null) {
                    throw new NullPointerException("it returned null, not a Connection");
                }
                Client client = connection.ofAClient();
                if (client != null) {
                    InternalNativeLibraries.relay(client, relay -> Native.check(arena, error ->
                        (int) Native.CONNECTING_RELAY.invokeExact(connecting, relay, error)));
                    return;
                }
                connection.with(arena, given -> Native.check(arena, error ->
                    (int) Native.CONNECTING_USE.invokeExact(connecting, given, error)));
            } catch (Throwable failure) {
                if (failure instanceof InterruptedException) {
                    Thread.currentThread().interrupt();
                }
                String why = failure.getMessage() != null ? failure.getMessage() : failure.toString();
                MemorySegment reason = Native.c(arena,
                    ("the function that gives the connection failed: " + why).replace('\0', ' '));
                Native.check(arena, error ->
                    (int) Native.CONNECTING_FAIL.invokeExact(connecting, reason, error));
            }
        } catch (Throwable failure) {
            // Saying why failed too: without an answer it does not connect.
            Listening.failed("a function that gives a connection failed, and so did saying why", failure);
        }
    }

    private Connection call() throws Exception {
        Boolean before = inside.get();
        Boolean beforeAny = IN_ANY.get();
        inside.set(true);
        IN_ANY.set(true);
        try {
            return Listening.within(function);
        } finally {
            if (before == null) {
                inside.remove();
            }
            if (beforeAny == null) {
                IN_ANY.remove();
            }
        }
    }
}
