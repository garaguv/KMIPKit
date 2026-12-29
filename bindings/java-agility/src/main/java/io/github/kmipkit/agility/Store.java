package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;

/**
 * Policies read from a {@link Source}, kept up to date, and put in force in
 * the guards it gives ({@link #guard}). It reads nothing until the first
 * guard does. Its methods may be called from any thread.
 *
 * <pre>{@code
 * try (Store store = Store.builder(Source.folder(Path.of("policies")))
 *          .every(Duration.ofSeconds(30)).build();
 *      Guard guard = store.guard(Mode.ENFORCE)) {
 *     ...
 * }
 * }</pre>
 */
@SuppressWarnings("restricted")
public final class Store extends Owned {
    /** The shortest interval of a store or a central server: one above zero and under it is it. */
    public static final Duration SHORTEST_INTERVAL = Duration.ofMillis(10);
    /** The shortest wait before a lost connection to a central server is opened again, unless told otherwise. */
    public static final Duration DEFAULT_RECONNECT_SHORTEST = Duration.ofSeconds(1);
    /** The longest one ({@link Builder#reconnect}). */
    public static final Duration DEFAULT_RECONNECT_LONGEST = Duration.ofMinutes(5);

    /** What a store does when a policy cannot be had. */
    public enum Unavailable {
        /** Keep the last valid version in force (the default). */
        KEEP_LAST,
        /** Refuse every request of its guards until it can be had. */
        REFUSE
    }

    private static final MemorySegment UPCALL;

    static {
        try {
            UPCALL = Native.upcall(
                MethodHandles.lookup().findStatic(Store.class, "told",
                    MethodType.methodType(void.class, MemorySegment.class, MemorySegment.class)),
                FunctionDescriptor.ofVoid(ADDRESS, ADDRESS));
        } catch (ReflectiveOperationException impossible) {
            throw new AssertionError(impossible);
        }
    }

    private final Listening<Change> listening;

    /** The function that gives the connections of its source, kept alive here; or null. */
    @SuppressWarnings("unused")
    private final Asking asking;
    /** Set on a thread while it is in a function that gives a connection of this. */
    private final ThreadLocal<Boolean> inAsking;
    /** Those of the checks, by the name of each, kept alive here; its lock is that of a change. */
    private final Map<String, Asking> checks = new HashMap<>();
    /** Their numbers. */
    private final Map<String, Long> numbers;

    private Store(MemorySegment pointer, Asking asking) {
        this(pointer, asking, new Listening<>(), new ConcurrentHashMap<>());
    }

    private Store(MemorySegment pointer, Asking asking, Listening<Change> listening, Map<String, Long> numbers) {
        super(pointer, Native.STORE_FREE, forget(listening.forget(), asking == null ? 0 : asking.number, numbers));
        this.listening = listening;
        this.asking = asking;
        this.inAsking = asking == null ? new ThreadLocal<>() : asking.inside;
        this.numbers = numbers;
    }

    /** Collected without close(), it forgets its listener and its functions too. */
    private static Runnable forget(Runnable listener, long source, Map<String, Long> checks) {
        return () -> {
            listener.run();
            Asking.forget(source);
            checks.values().forEach(Asking::forget);
        };
    }

    /**
     * A store of {@code source}, which it takes.
     *
     * @param source the source
     * @return the store, with the default options
     */
    public static Store of(Source source) {
        return builder(source).build();
    }

    /**
     * How a store of {@code source} reads.
     *
     * @param source the source, which the store takes
     * @return the builder
     */
    public static Builder builder(Source source) {
        return new Builder(source);
    }

    /** How a store reads; every setting has a default. */
    public static final class Builder {
        private final Source source;
        private Duration every;
        private Policy floor;
        private List<TrustedKey> signedBy = List.of();
        private Duration reconnectShortest;
        private Duration reconnectLongest;
        private Path rememberSerials;
        private Unavailable whenUnavailable = Unavailable.KEEP_LAST;

        private Builder(Source source) {
            this.source = Objects.requireNonNull(source, "source");
        }

        /**
         * Refresh every {@code every} (at least 10 ms), on a thread of the
         * store's own; by default (or zero) there is none, and the program
         * calls {@link Store#refresh}.
         *
         * @param every how often
         * @return this builder
         */
        public Builder every(Duration every) {
            this.every = every;
            return this;
        }

        /**
         * A local policy every policy of the store is put under
         * (docs/agility/policy-format.md).
         *
         * @param floor the floor (copied)
         * @return this builder
         */
        public Builder floor(Policy floor) {
            this.floor = floor;
            return this;
        }

        /**
         * Accept only policies signed by one of {@code keys}. If it is not
         * called, no signature is asked for.
         *
         * @param keys the keys (copied)
         * @return this builder
         * @throws IllegalArgumentException if there is none
         */
        public Builder signedBy(List<TrustedKey> keys) {
            this.signedBy = TrustedKey.signers(keys);
            return this;
        }

        /**
         * For a central server: the first and the longest wait before
         * connecting again; 1 second and 5 minutes by default.
         *
         * @param shortest the first wait
         * @param longest the longest
         * @return this builder
         */
        public Builder reconnect(Duration shortest, Duration longest) {
            this.reconnectShortest = shortest;
            this.reconnectLongest = longest;
            return this;
        }

        /**
         * With signatures: the file that keeps the highest serial taken of
         * each policy, so that an older version is refused after a restart.
         * From 1.6.0 on the processes of one program may give the same file;
         * two programs, two files.
         *
         * @param file the file
         * @return this builder
         */
        public Builder rememberSerials(Path file) {
            this.rememberSerials = file;
            return this;
        }

        /**
         * What to do when a policy cannot be had.
         *
         * @param what what to do
         * @return this builder
         */
        public Builder whenUnavailable(Unavailable what) {
            this.whenUnavailable = Objects.requireNonNull(what, "what");
            return this;
        }

        /**
         * The store. The source is taken, even if this fails.
         *
         * @return the store
         */
        public Store build() {
            // Read once: what the library is given is what is held.
            Policy floor = this.floor;
            List<TrustedKey> signedBy = this.signedBy;
            // Closing the source does nothing once the library has it.
            try (source; Arena arena = Arena.ofConfined()) {
                MemorySegment options = arena.allocate(Native.STORE_OPTIONS);
                options.set(JAVA_LONG, 0, Native.STORE_OPTIONS.byteSize());
                options.set(JAVA_LONG, Native.offset(Native.STORE_OPTIONS, "every_ms"),
                    Native.millis(every, "every"));
                options.set(ADDRESS, Native.offset(Native.STORE_OPTIONS, "floor"),
                    floor == null ? MemorySegment.NULL : floor.pointer());
                options.set(ADDRESS, Native.offset(Native.STORE_OPTIONS, "signed_by"),
                    Native.pointers(arena, signedBy));
                options.set(JAVA_LONG, Native.offset(Native.STORE_OPTIONS, "signed_by_count"), signedBy.size());
                options.set(JAVA_LONG, Native.offset(Native.STORE_OPTIONS, "reconnect_shortest_ms"),
                    Native.millis(reconnectShortest, "the shortest wait"));
                options.set(JAVA_LONG, Native.offset(Native.STORE_OPTIONS, "reconnect_longest_ms"),
                    Native.millis(reconnectLongest, "the longest wait"));
                options.set(ADDRESS, Native.offset(Native.STORE_OPTIONS, "remember_serials"),
                    Native.c(arena, rememberSerials));
                options.set(JAVA_INT, Native.offset(Native.STORE_OPTIONS, "when_unavailable"),
                    whenUnavailable.ordinal());
                MemorySegment out = arena.allocate(ADDRESS);
                List<Owned> used = new ArrayList<>(signedBy);
                used.add(floor);
                boolean[] given = {false};
                try {
                    Native.check(arena, error -> {
                        // Not before the policies and the keys are held: until then it is of the caller.
                        MemorySegment taken = source.giveAway();
                        given[0] = true;
                        return (int) Native.STORE_NEW.invokeExact(taken, options, out, error);
                    }, used.toArray(Owned[]::new));
                } catch (RuntimeException | Error failed) {
                    if (given[0] && source.asking != null) {
                        Asking.forget(source.asking.number);
                    }
                    throw failed;
                }
                return new Store(out.get(ADDRESS, 0), source.asking);
            }
        }
    }

    /**
     * A guard of every policy of the store, in {@code mode}, which the store
     * keeps up to date. The first reads every policy of the source.
     *
     * @param mode the mode
     * @return the guard, for the caller to close
     * @throws AgilityException {@link AgilityException#UNAVAILABLE} if a
     *     policy cannot be had, {@link AgilityException#INVALID_POLICY} if one
     *     cannot be put in force
     */
    public Guard guard(Mode mode) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.STORE_GUARD.invokeExact(
                pointer(), mode.number(), out, error), this);
            return new Guard(out.get(ADDRESS, 0), this);
        }
    }

    /**
     * Every policy the store holds, deprecated ones too, by name.
     *
     * @return the policies, copies for the caller to close
     */
    public List<Stored> policies() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.STORE_POLICIES.invokeExact(pointer(), out, error), this);
            MemorySegment stored = out.get(ADDRESS, 0);
            try {
                long count = (long) Native.get(Native.STORED_COUNT, stored);
                List<Stored> policies = new ArrayList<>();
                for (long index = 0; index < count; index++) {
                    policies.add(new Stored(
                        Policy.copy((MemorySegment) Native.get(Native.STORED_POLICY, stored, index)),
                        Native.text((MemorySegment) Native.get(Native.STORED_FINGERPRINT, stored, index))));
                }
                return List.copyOf(policies);
            } finally {
                Native.run(Native.STORED_FREE, stored);
            }
        }
    }

    /**
     * Reads the source again and puts in force what changed and is valid.
     *
     * @return what happened: nothing for a policy that did not change
     */
    public List<Change> refresh() {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.STORE_REFRESH.invokeExact(pointer(), out, error), this);
            MemorySegment changes = out.get(ADDRESS, 0);
            try {
                long count = (long) Native.get(Native.CHANGES_COUNT, changes);
                List<Change> told = new ArrayList<>();
                for (long index = 0; index < count; index++) {
                    told.add(change((MemorySegment) Native.get(Native.CHANGES_AT, changes, index)));
                }
                return List.copyOf(told);
            } finally {
                Native.run(Native.CHANGES_FREE, changes);
            }
        }
    }

    private static Change change(MemorySegment pointer) {
        MemorySegment change = pointer.reinterpret(Native.CHANGE.byteSize());
        return new Change(
            Native.text(change.get(ADDRESS, Native.offset(Native.CHANGE, "policy"))),
            Change.Kind.of(change.get(JAVA_INT, Native.offset(Native.CHANGE, "kind"))),
            Native.text(change.get(ADDRESS, Native.offset(Native.CHANGE, "message"))));
    }

    /**
     * Lets a central server ask whether the KMS of {@code connection} can
     * make the keys of a policy ({@link CentralServer#check}). The store
     * opens the connection for each check; the server is told {@code name},
     * what the KMS says it is and what it can do. Only a store of
     * {@link Source#central} is ever asked.
     *
     * @param name the name the server is told; the same one again replaces it
     * @param connection how to connect to the KMS (copied now)
     */
    public void checkWith(String name, Connection connection) {
        if (connection.needsAClient()) {
            checkWith(name, () -> connection);
            return;
        }
        try (Arena arena = Arena.ofConfined()) {
            connection.with(arena, kms -> checkWith(arena, name, kms, null));
        }
    }

    /**
     * The same, connecting each time as {@code connection} says then, as in
     * {@link Source#kmip(Callable, List)}. To replace one waits for a call of
     * it in progress, so it cannot be done inside one.
     *
     * @param name the name the server is told; the same one again replaces it
     * @param connection what gives how to connect to the KMS
     * @since 1.5.0
     */
    public void checkWith(String name, Callable<Connection> connection) {
        Asking asked = new Asking(connection, inAsking);
        try (Arena arena = Arena.ofConfined()) {
            checkWith(arena, name, asked.toNative(arena), asked);
        } catch (RuntimeException | Error failed) {
            Asking.forget(asked.number);
            throw failed;
        }
    }

    private void checkWith(Arena arena, String name, MemorySegment kms, Asking asked) {
        Objects.requireNonNull(name, "name");
        Asking.refuseInside();
        // Held to the end: closed meanwhile, it forgets the function after this.
        holding(() -> {
            // One change at a time: the function kept is the one the library has.
            synchronized (checks) {
                Native.check(arena, error -> (int) Native.STORE_CHECK_WITH.invokeExact(
                    pointer(), Native.c(arena, name), kms, error));
                Long before = asked == null ? numbers.remove(name) : numbers.put(name, asked.number);
                if (before != null) {
                    Asking.forget(before);
                }
                if (asked == null) {
                    checks.remove(name);
                } else {
                    checks.put(name, asked);
                }
            }
            return null;
        });
    }

    /**
     * Calls {@code listener} with every change from now on, on the thread
     * that read the policy: the store's, the program's ({@link #refresh},
     * the first {@link #guard}), or the connection to a central server,
     * maybe two at once. Null stops it; once this returns, or once the store
     * is freed, the old listener is called no more. It may use its store
     * (a refresh tells its changes on the same thread) and close it, but not
     * change any listener, its own or another's
     * ({@link AgilityException#INVALID_ARGUMENT}); what it throws is logged, and the store goes on.
     *
     * @param listener the listener, or null
     */
    public void onChange(Consumer<Change> listener) {
        listening.set(this, Native.STORE_ON_CHANGE, UPCALL, listener);
    }

    private static void told(MemorySegment user, MemorySegment pointer) {
        try {
            Consumer<Change> listener = Listening.of(user);
            if (listener != null) {
                listener.accept(change(pointer));
            }
        } catch (Throwable failure) {
            Listening.failed("a listener of changes failed; the store goes on", failure);
        }
    }

    /**
     * Stops its thread (once a refresh in progress ends); its guards keep the
     * policies they have. A call with it that runs in another thread ends
     * first. Its own listener may close it, from 1.5.0 on: nothing is waited
     * for there. Closing it again does nothing.
     *
     * @throws IllegalStateException if the function that gives its connection
     *     calls it
     */
    @Override
    public void close() {
        if (inAsking.get() != null) {
            throw new IllegalStateException("the store cannot be closed by the function that gives its connection");
        }
        super.close();
    }
}
