package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.ForkJoinPool;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.ToLongFunction;

/**
 * Connections to one server for requests that do not block
 * ({@code kmip_async_pool} in C): {@link #send(Request)} returns at once with a
 * {@link CompletableFuture} of the response. All the requests in flight
 * advance on one thread the library owns: a hundred requests are one thread,
 * not a hundred.
 *
 * <pre>{@code
 * try (AsyncPool pool = AsyncPool.open(options, 4)) {
 *     List<CompletableFuture<CreateResponse>> created = new ArrayList<>();
 *     for (int i = 0; i < 100; i++) {
 *         created.add(pool.send(request));
 *     }
 *     CompletableFuture.allOf(created.toArray(CompletableFuture[]::new)).join();
 * }
 * }</pre>
 *
 * <p>A request that is made is sent with {@link #send(Request)}
 * ({@link AsyncOperations}), which returns the future. It has the shortcuts of a
 * {@link Client} too ({@link AsyncShortcuts}), whose {@code send()} returns
 * one: {@code pool.createAesKey(256, KeyPurpose.ENCRYPT).name("backups").send()}.
 *
 * <p>The response is read on the library's thread, and the future is completed
 * on an executor (by default {@link ForkJoinPool#commonPool()}), so that what
 * the caller chains to it never holds up the other answers. Closing the pool
 * waits for every answer. It can be used by several threads at once.
 *
 * <p>Cancelling the future of a request cancels the request: one that waits for
 * a connection is not sent; one already sent is abandoned, its connection
 * closed, and the server may have done it. {@code thenApply} and its like give another future,
 * whose {@code cancel} does not reach the request.
 *
 * <p>What the options said can be changed while it is used
 * ({@link #addCredential}, {@link #setSettings}, {@link #setTrace},
 * {@link #setRequestHook}...), and {@link #over} makes one over a transport of
 * the caller. {@link #acquire} takes one of its connections for several requests.
 */
@SuppressWarnings("restricted")
public sealed class AsyncPool implements AsyncOperations, AsyncShortcuts, AutoCloseable permits AsyncClient {
    private final Handle handle;
    /** What the functions of C are given: until {@link #handle} is freed. */
    private final MemorySegment pointer;
    /** The pool that has the requests in flight: this one, or the one a client was taken from. */
    private final MemorySegment requests;
    /** The clients taken and not given back. */
    private final Set<AsyncClient> kept = Collections.synchronizedSet(Collections.newSetFromMap(new WeakHashMap<>()));
    private final Executor executor;
    /**
     * Sending shares the pool; marking it closed does not. The pool is freed
     * outside the lock: freeing waits for the answers, whose completions may
     * send again (and must then fail, not wait for the lock).
     */
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
    /** Set when the pool starts closing; {@link #close} waits then for who has the read lock. The clients taken from it read it with no lock. */
    private volatile boolean closing;
    /** The pool a client was taken from; else null. */
    private final AsyncPool from;

    /** The functions it has: the cleaner of the pool must not, for they may refer to it. */
    private final Functions functions;

    static final class Functions {
        private volatile Registered trace;
        private volatile Registered hook;

        Functions(Registered trace, Registered hook) {
            this.trace = trace;
            this.hook = hook;
        }

        /** For a client taken from the pool by a request that had those: what replaces them there is of the client alone. */
        synchronized Functions since(Registered trace, Registered hook) {
            return new Functions(trace.shared(), hook.shared());
        }

        void release() {
            trace.release();
            hook.release();
        }
    }

    /**
     * A trace or a request hook given to a pool, registered until nothing
     * refers to this.
     *
     * <p>A request may call the one the pool had when it was sent, and those
     * given since, until its completion is called. So each refers to the one
     * that replaced it, and the completion of a request to the first
     * ({@link #pending}): a function that was replaced goes with the last
     * request that could call it, and no list of them grows.
     */
    private static final class Registered {
        private final Upcalls.Given function;
        private final MemorySegment user;
        private final Cleaner.Cleanable registration;
        /** Those a connection may have, each registered until nothing refers to it: they do not refer to {@link #next}. */
        @SuppressWarnings("unused")
        private final List<Upcalls.Given> kept;
        private Registered next;

        Registered(Object function) {
            this.function = new Upcalls.Given(function);
            MemorySegment registered = this.function.user();
            this.user = registered;
            this.kept = List.of(this.function);
            this.registration = Handle.CLEANER.register(this.function, () -> Upcalls.unregister(registered));
        }

        /** What a client has that was asked for with this one: the last of those that replaced it until now. */
        Registered shared() {
            List<Upcalls.Given> those = new ArrayList<>(kept);
            Registered last = this;
            while (last.next != null) {
                last = last.next;
                those.addAll(last.kept);
            }
            return new Registered(last.function, List.copyOf(those));
        }

        private Registered(Upcalls.Given function, List<Upcalls.Given> kept) {
            this.function = function;
            this.user = function.user();
            this.kept = kept;
            // The pool ends them.
            this.registration = () -> { };
        }

        void release() {
            registration.clean();
        }
    }

    private final KmipVersion version;
    private final int size;

    private AsyncPool(MemorySegment pointer, Functions given, Executor executor) {
        this.executor = executor;
        this.functions = given;
        this.handle = new Handle(this, pointer, Native::kmip_async_pool_free, null);
        this.pointer = pointer;
        this.requests = pointer;
        this.version = KmipVersion.of(Native.kmip_async_pool_version(pointer));
        this.from = null;
        this.size = (int) Native.kmip_async_pool_size(pointer);
    }

    /** The one connection a client taken from {@code pool} is. */
    AsyncPool(AsyncPool pool, MemorySegment client, Functions given) {
        this.executor = pool.executor;
        this.functions = given;
        this.handle = new Handle(this, client, Native::kmip_async_client_free, pool);
        this.pointer = Native.kmip_async_client_pool(client);
        this.requests = pool.pointer;
        this.version = pool.version;
        this.from = pool;
        this.size = (int) Native.kmip_async_pool_size(pointer);
    }

    /** The future of a request: cancelling it cancels the request. */
    static final class InFlight<T> extends CompletableFuture<T> {
        /** Null before the library is given the request and once it answers: until then its pool lives. */
        private MemorySegment pool;
        private MemorySegment user;
        /** What was current where the request was made: it ends with that current too, and then lets it go. */
        private Upcalls.Made made = Upcalls.Made.NOTHING;
        /** What has to be done before anyone sees that this was cancelled; null for nothing. */
        private volatile Runnable beforeCancelled;
        /** What {@link #wasSent} says, once the library does. */
        private final CompletableFuture<Boolean> sent = new CompletableFuture<>();
        /** Whether cancelling it waits for {@link #told}, to say what was done. */
        private volatile boolean tells;
        /** Whether {@link #cancel}, which waits for {@link #told}, is the one that ends this. */
        private volatile boolean cancelling;
        /** Open once the library has ended it, as the two that follow say. */
        private final CountDownLatch told = new CountDownLatch(1);
        private T answer;
        private Throwable failure;

        /** For what is several requests: the exception of its cancellation has what was done as its cause. */
        InFlight<T> tellsWhatWasDone() {
            tells = true;
            return this;
        }

        private static CancellationException cancelled(KmipException failure) {
            CancellationException cancelled = new CancellationException(failure.getMessage());
            cancelled.initCause(failure);
            return cancelled;
        }

        synchronized void given(MemorySegment pool, MemorySegment user) {
            this.pool = pool;
            this.user = user;
        }

        @Override
        public boolean cancel(boolean mayInterruptIfRunning) {
            cancelling = tells;
            boolean known = false;
            try {
                // The library first: what is chained to this future runs in
                // super.cancel, and may wait for the request (closing the pool).
                synchronized (this) {
                    if (!isDone() && pool != null) {
                        Native.kmip_async_pool_cancel(pool, user);
                    }
                }
                // It says it at once, but for a request hook or a trace that takes its time; and
                // never while its own thread waits here.
                known = tells && !isDone()
                    && (told.getCount() == 0 || !Upcalls.onLibraryThread() && isTold());
                if (known && failure == null) {
                    // It had come: a server gives the answer to a Poll once.
                    complete(answer);
                }
                Runnable before = beforeCancelled;
                if (before != null && !isDone()) {
                    before.run();
                }
            } finally {
                if (known && failure instanceof KmipException why) {
                    completeExceptionally(cancelled(why));
                }
                super.cancel(mayInterruptIfRunning);
            }
            return isCancelled();
        }

        void tell(T value, Throwable why) {
            answer = value;
            failure = why;
            // First, and here: what is chained to this may wait for it on the thread of the executor.
            sent.complete(!(why instanceof KmipException ended && ended.nothingWasSent()));
            told.countDown();
        }

        /**
         * Whether the library has ended it, after a second at most. A latch: {@code join} on a thread of a
         * {@link ForkJoinPool} runs other tasks meanwhile, and one may wait for this future.
         */
        private boolean isTold() {
            long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(1);
            boolean interrupted = false;
            try {
                while (true) {
                    try {
                        return told.await(until - System.nanoTime(), TimeUnit.NANOSECONDS);
                    } catch (InterruptedException again) {
                        interrupted = true;
                    }
                }
            } finally {
                if (interrupted) {
                    Thread.currentThread().interrupt();
                }
            }
        }
    }

    /** Registers what the library calls with the answer to a request about to be sent. */
    private MemorySegment pending(InFlight<?> future, Upcalls.Completion completion) {
        Registered trace = functions.trace;
        Registered hook = functions.hook;
        future.made = Upcalls.Made.now(trace.function.function());
        return Upcalls.register(new Upcalls.Pending(future.made, (status, response, error) -> {
            future.given(null, null);
            try {
                completion.complete(status, response, error);
            } finally {
                Reference.reachabilityFence(trace);
                Reference.reachabilityFence(hook);
            }
        }));
    }

    /**
     * An asynchronous pool of at most {@code size} connections, whose futures
     * complete on the common pool. The first connection is opened now, to
     * agree on the version of KMIP: if the server cannot be reached, this is
     * what fails.
     *
     * @param options where and how to connect
     * @param size the most connections at once
     * @return the pool
     * @throws KmipException if it cannot connect
     * @throws IllegalArgumentException if {@code size} is negative
     */
    public static AsyncPool open(ClientOptions options, int size) {
        return open(options, size, ForkJoinPool.commonPool());
    }

    /**
     * The same, with the futures completed on {@code executor}. An executor
     * that runs what it is given at once ({@code Runnable::run}) completes them
     * on the library's thread: what is chained to them then must not block,
     * and must not close the pool. If it throws instead of taking one, the
     * common pool completes that future.
     *
     * @param options where and how to connect
     * @param size the most connections at once
     * @param executor where the futures are completed
     * @return the pool
     * @throws KmipException if it cannot connect
     * @throws IllegalArgumentException if {@code size} is negative
     */
    public static AsyncPool open(ClientOptions options, int size, Executor executor) {
        return open(options, size, executor, MemorySegment.NULL);
    }

    private static AsyncPool open(ClientOptions options, int size, Executor executor, MemorySegment opening) {
        Objects.requireNonNull(executor, "executor");
        Functions given = new Functions(new Registered(options.trace()), new Registered(options.requestHook()));
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_async_pool_new(
                options.write(marshal, given.trace.user, given.hook.user),
                Marshal.size(size, "size"), opening, out, error), error);
            return new AsyncPool(out.get(ADDRESS, 0), given, executor);
        } catch (Throwable failure) {
            given.release();
            throw failure;
        }
    }

    /**
     * {@link #open(ClientOptions, int)} without holding this thread: it is
     * opened on one of its own. Cancelling the future ends the opening. From
     * 1.6.0 on.
     *
     * @param options where and how to connect, not to be changed until the
     *     future ends
     * @param size the most connections at once
     * @return the pool, once its first connection is open, or a future that
     *     failed with what {@code open} throws
     */
    public static CompletableFuture<AsyncPool> openAsync(ClientOptions options, int size) {
        return openAsync(options, size, ForkJoinPool.commonPool());
    }

    /**
     * The same, with the futures of the pool completed on {@code executor}, as
     * {@link #open(ClientOptions, int, Executor)}. From 1.6.0 on.
     *
     * @param options where and how to connect, not to be changed until the
     *     future ends
     * @param size the most connections at once
     * @param executor where the futures of the requests are completed
     * @return the pool, once its first connection is open, or a future that
     *     failed with what {@code open} throws
     */
    public static CompletableFuture<AsyncPool> openAsync(ClientOptions options, int size, Executor executor) {
        Objects.requireNonNull(options, "options");
        Objects.requireNonNull(executor, "executor");
        Opening opening = new Opening();
        Thread thread = new Thread(() -> opening.run(options, size, executor), "kmipkit-open");
        thread.setDaemon(true);
        thread.start();
        return opening;
    }

    /** A pool being opened: cancelling it ends that. */
    private static final class Opening extends CompletableFuture<AsyncPool> {
        /** Null once it ended. */
        private MemorySegment opening = Native.kmip_async_opening_new();

        void run(ClientOptions options, int size, Executor executor) {
            AsyncPool pool = null;
            Throwable failure = null;
            try {
                pool = open(options, size, executor, opening);
            } catch (Throwable failed) {
                failure = failed;
            }
            synchronized (this) {
                Native.kmip_async_opening_free(opening);
                opening = null;
            }
            if (failure != null) {
                completeExceptionally(failure);
            } else if (!complete(pool)) {
                pool.closeNow();
            }
        }

        @Override
        public boolean cancel(boolean mayInterruptIfRunning) {
            synchronized (this) {
                if (opening != null) {
                    Native.kmip_async_opening_cancel(opening);
                }
            }
            return super.cancel(mayInterruptIfRunning);
        }
    }

    /**
     * An asynchronous pool over a transport of the caller instead of TLS: a
     * tunnel, a test double. Its futures complete on the common pool.
     *
     * <p>It has one connection: its requests go one after the other. The pool
     * cannot open the transport again, and repeats nothing. Once an exchange
     * fails or runs out of time, the transport is closed
     * ({@link AsyncTransport#close()} is called then, not when the pool is
     * closed), and every later request fails with {@link ErrorKind#CONNECTION}
     * without sending anything: make a new pool over a new transport then. An
     * answer that comes back keeps the transport, even one that cannot be read.
     *
     * @param transport what carries the messages
     * @param version the version of KMIP to speak, or null to ask the server:
     *     then this waits for the answer, which must not need the thread that
     *     called this
     * @return the pool, which closes the transport when it is closed, if no
     *     failed exchange closed it before
     * @throws KmipException if the version cannot be agreed
     */
    public static AsyncPool over(AsyncTransport transport, KmipVersion version) {
        return over(transport, version, ForkJoinPool.commonPool());
    }

    /**
     * The same, with the futures completed on {@code executor}, as
     * {@link #open(ClientOptions, int, Executor)}.
     *
     * @param transport what carries the messages
     * @param version the version of KMIP to speak, or null to ask the server
     * @param executor where the futures are completed
     * @return the pool
     * @throws KmipException if the version cannot be agreed
     */
    public static AsyncPool over(AsyncTransport transport, KmipVersion version, Executor executor) {
        Objects.requireNonNull(transport, "transport");
        Objects.requireNonNull(executor, "executor");
        MemorySegment user = Upcalls.register(new Upcalls.Carrier(transport));
        try (Marshal marshal = new Marshal()) {
            MemorySegment structure = marshal.sized(Structs.KMIP_ASYNC_TRANSPORT);
            structure.set(ADDRESS, Layouts.offset(Structs.KMIP_ASYNC_TRANSPORT, "user"), user);
            structure.set(ADDRESS, Layouts.offset(Structs.KMIP_ASYNC_TRANSPORT, "exchange"),
                Upcalls.Carrier.EXCHANGE);
            structure.set(ADDRESS, Layouts.offset(Structs.KMIP_ASYNC_TRANSPORT, "close"), Upcalls.Carrier.CLOSE);
            structure.set(JAVA_INT, Layouts.offset(Structs.KMIP_ASYNC_TRANSPORT, "encoding"),
                transport.encoding().number());
            structure.set(ADDRESS, Layouts.offset(Structs.KMIP_ASYNC_TRANSPORT, "tls_details"),
                Upcalls.Carrier.TLS_DETAILS);
            structure.set(ADDRESS, Layouts.offset(Structs.KMIP_ASYNC_TRANSPORT, "limit_next_exchange"),
                Upcalls.Carrier.LIMIT);
            structure.set(JAVA_LONG, Layouts.offset(Structs.KMIP_ASYNC_TRANSPORT, "exchange_timeout_ms"),
                ClientOptions.millis(ClientOptions.notZero(transport.exchangeTimeout(), "exchangeTimeout")));
            structure.set(JAVA_LONG, Layouts.offset(Structs.KMIP_ASYNC_TRANSPORT, "pool_wait_ms"),
                ClientOptions.poolWaitMillis(transport.poolWait()));
            MemorySegment out = marshal.pointer();
            MemorySegment error = marshal.pointer();
            int status = Native.kmip_async_pool_over(structure, version == null ? 0 : version.number(), out, error);
            KmipException.check(status, error);
            return new AsyncPool(out.get(ADDRESS, 0), new Functions(new Registered((Object) null), new Registered((Object) null)), executor);
        } catch (Throwable failure) {
            Upcalls.unregister(user);
            throw failure;
        }
    }

    private <T> T shared(Function<MemorySegment, T> body) {
        // Validating and previewing call it, here.
        Registered hook = functions.hook;
        lock.readLock().lock();
        try {
            if (isClosed()) {
                throw new IllegalStateException("the asynchronous pool is closed");
            }
            return body.apply(pointer);
        } finally {
            lock.readLock().unlock();
            // Until here the cleaner must not free what the call uses.
            Reference.reachabilityFence(this);
            Reference.reachabilityFence(hook);
        }
    }

    /**
     * Completes {@code future} on the executor; if it fails to take it, on the
     * common pool: what is chained to it may wait for this thread. Here only
     * if that fails too, for a future always ends.
     */
    private <T> void deliver(InFlight<T> future, T value, Throwable failure) {
        Upcalls.Made made = future.made;
        future.made = Upcalls.Made.NOTHING;
        future.tell(value, failure);
        Runnable complete = () -> made.run(() -> {
            if (failure instanceof KmipException refused && refused.kind() == ErrorKind.CANCELLED) {
                // The library may say it before cancel ends the future.
                if (!future.cancelling) {
                    future.completeExceptionally(future.tells ? InFlight.cancelled(refused) : new CancellationException());
                }
            } else if (failure != null) {
                future.completeExceptionally(failure);
            } else if (!future.complete(value) && value instanceof AsyncClient unwanted) {
                // Cancelled when the client was on its way.
                unwanted.close();
            }
        });
        for (Executor each : List.of(executor, ForkJoinPool.commonPool(), (Executor) Runnable::run)) {
            try {
                each.execute(complete);
                return;
            } catch (RuntimeException | Error refused) {
                // The next one.
            }
        }
    }

    @Override
    public <R extends Response> CompletableFuture<R> send(Request<R> request) {
        return send(request, null);
    }

    /**
     * Sends a request with what {@code call} adds to it, without waiting.
     *
     * @param <R> the response of the operation
     * @param request the request; it is copied, and can be changed afterwards
     * @param call what it is sent with, or null
     * @return the response, when it arrives; a future that failed with a
     *     {@link KmipException} if the request could not be sent or the server
     *     refused it
     */
    public <R extends Response> CompletableFuture<R> send(Request<R> request, Call call) {
        InFlight<R> future = new InFlight<>();
        MemorySegment user = pending(future, (status, response, error) -> {
            // The response lives only during this call: read now, deliver later.
            R value = null;
            Throwable failure = null;
            try {
                if (status == 0) {
                    value = request.read(response.reinterpret(request.responseLayout().byteSize()));
                } else {
                    failure = KmipException.lent(status, error);
                }
            } catch (Throwable unread) {
                failure = unread;
            }
            deliver(future, value, failure);
        });
        start(future, user, (pool, marshal, error) ->
            Native.kmip_async_send_with(pool, request.operation(), request.write(marshal),
                Call.write(marshal, call), Upcalls.Completions.FUNCTION, user, error));
        return future;
    }

    /**
     * {@link #sendRaw(Request, Call)} without a call.
     *
     * @param request the request
     * @return the payload, when it arrives
     */
    public CompletableFuture<Item> sendRaw(Request<?> request) {
        return sendRaw(request, null);
    }

    /**
     * {@link Client#sendRaw(Request, Call)} without waiting: sends a request
     * and gives the payload of the response as the server sent it, without
     * reading it: a <em>Response Payload</em> item with its fields (none if
     * the server sent no payload). For a response the library would refuse
     * to read ({@link ErrorKind#INVALID_RESPONSE}), to see what a server that
     * does not follow KMIP answered. The request is checked and sent as
     * always, and a refusal of the server is an error as always. Nothing is
     * taken out of the payload or rewritten: {@link UnreadableAttributes#KEEP}
     * does not set attributes apart here, whether the call, the pool or its
     * profile says it; the settings of JSON and XML still say how the message
     * is written and read.
     *
     * @param request the request; it is copied, and can be changed afterwards
     * @param call what it is sent with, or null
     * @return the payload, when it arrives; a future that failed with a
     *     {@link KmipException} if the request could not be sent or the server
     *     refused it
     */
    public CompletableFuture<Item> sendRaw(Request<?> request, Call call) {
        return asking(Item::read, (pool, marshal, user, error) ->
            Native.kmip_async_send_raw(pool, request.operation(), request.write(marshal),
                Call.write(marshal, call), Upcalls.Completions.FUNCTION, user, error));
    }

    /**
     * {@link #sendOperation(int, List, Call)} without a call.
     *
     * @param operation its number, of a vendor or of KMIP
     * @param payload the fields of its <em>Request Payload</em>, in order
     * @return the payload, when it arrives
     */
    public CompletableFuture<Item> sendOperation(int operation, List<Item> payload) {
        return sendOperation(operation, payload, null);
    }

    /**
     * {@link Client#sendOperation(int, List, Call)} without waiting: asks for
     * an operation by its number, with a payload the program writes, and gives
     * the payload of the response as the server sent it. From 1.4.0 on; the
     * number of an operation of KMIP, from 1.5.0 on.
     *
     * @param operation its number: of a vendor, 0x80000000 to 0x8FFFFFFF, or of KMIP
     * @param payload the fields of its <em>Request Payload</em>, in order
     * @param call what it is sent with, or null
     * @return the payload, when it arrives; a future that failed with a
     *     {@link KmipException} if the request could not be sent or the server
     *     refused it
     */
    public CompletableFuture<Item> sendOperation(int operation, List<Item> payload, Call call) {
        return asking(Item::read, (pool, marshal, user, error) ->
            Native.kmip_async_send_operation(pool, operation, VendorRequest.payload(marshal, payload),
                Call.write(marshal, call), Upcalls.Completions.FUNCTION, user, error));
    }

    /**
     * {@link #exchange(byte[], Call)} without a call.
     *
     * @param message the request message, in TTLV
     * @return the answer, in TTLV, when it arrives
     */
    public CompletableFuture<byte[]> exchange(byte[] message) {
        return exchange(message, null);
    }

    /**
     * {@link Client#exchange(byte[], Call)} without waiting: sends a message
     * the program encoded itself, as it is, and gives the answer as it is.
     * <strong>The credentials of the pool are not added.</strong> From 1.5.0
     * on.
     *
     * @param message the request message, in TTLV; it is copied
     * @param call its time limit and the settings of JSON and XML, or null
     * @return the answer, in TTLV, when it arrives; a future that failed with a
     *     {@link KmipException} if it could not be sent or nothing came back
     */
    public CompletableFuture<byte[]> exchange(byte[] message, Call call) {
        Objects.requireNonNull(message, "message");
        return asking(answer -> Read.bytes(answer.reinterpret(Structs.KMIP_BYTES.byteSize()), 0),
            (pool, marshal, user, error) -> Native.kmip_async_exchange(pool, marshal.cBytes(message),
                message.length, Call.write(marshal, call), Upcalls.Completions.FUNCTION, user, error));
    }

    /**
     * Takes a connection of the pool for several requests that go over the
     * same one, such as those of a session the server ties to its connection.
     * If all are in use it waits for one, as long as
     * {@link ClientOptions#poolWait} says. From 1.5.0 on.
     *
     * <pre>{@code
     * try (AsyncClient client = pool.acquire().join()) {
     *     client.send(first).join();
     *     client.send(second).join();
     * }
     * }</pre>
     *
     * <p>Cancelling the future gives the client back if it is already on its
     * way: only one that the future gave is to be closed.
     *
     * @return the client, to close to give it back; a future that failed with a
     *     {@link KmipException} if none could be had
     *     ({@link ErrorKind#POOL_TIMEOUT}), or if this is a client itself
     *     ({@link ErrorKind#INVALID_ARGUMENT})
     */
    public CompletableFuture<AsyncClient> acquire() {
        // Those the connection may have, or those that replace them.
        Registered trace = functions.trace;
        Registered hook = functions.hook;
        return asking(
            client -> keep(new AsyncClient(this, client, functions.since(trace, hook))),
            (pool, marshal, user, error) ->
                Native.kmip_async_pool_acquire(pool, Upcalls.Completions.FUNCTION, user, error));
    }

    private AsyncClient keep(AsyncClient client) {
        kept.add(client);
        // It waited when the pool began to close.
        if (isClosed()) {
            client.close();
            throw new IllegalStateException("the asynchronous pool is closed");
        }
        return client;
    }

    /** Starts a request whose answer is not a response structure. */
    @FunctionalInterface
    private interface Asking {
        int start(MemorySegment pool, Marshal marshal, MemorySegment user, MemorySegment error);
    }

    private <T> CompletableFuture<T> asking(Function<MemorySegment, T> read, Asking asking) {
        InFlight<T> future = new InFlight<>();
        MemorySegment user = pending(future, (status, answer, error) -> {
            // The answer lives only during this call: read now, deliver later.
            T value = null;
            Throwable failure = null;
            try {
                if (status == 0) {
                    value = read.apply(answer);
                } else {
                    failure = KmipException.lent(status, error);
                }
            } catch (Throwable unread) {
                failure = unread;
            }
            deliver(future, value, failure);
        });
        start(future, user, (pool, marshal, error) -> asking.start(pool, marshal, user, error));
        return future;
    }

    /**
     * Revokes the object {@code id} if it is Active, then destroys it, without
     * waiting: {@link Client#retire(String, Item)} through a connection of the
     * pool. A convenience of this library over standard operations, not an
     * operation of KMIP: {@link RetireCall} says which requests it sends, one
     * after the other on one connection. {@code send()} returns at once, and
     * its future completes with the response to <em>Destroy</em>, or fails
     * with the {@link KmipException} of the first request that failed.
     * Rust: {@code client.retire(id, reason)} on a client of
     * {@code kmipkit::aio::Pool}.
     *
     * <pre>{@code
     * pool.retire(key, Structures.revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION))
     *     .send()
     *     .join();
     * }</pre>
     *
     * @param id the object, as the server named it
     * @param reason a <em>Revocation Reason</em> ({@link Structures#revocationReason(int)})
     * @return the call, sent by {@link RetireCall#send()}
     */
    public RetireCall<CompletableFuture<DestroyResponse>> retire(String id, Item reason) {
        return retire(Id.of(id), reason);
    }

    /**
     * {@link #retire(String, Item)}, with a structure by its fields too. From 2.0.0 on.
     *
     * @param id the identifier of the object
     * @param reason the item, or the structure
     * @return the shortcut, to refine and {@code send()}
     */
    public RetireCall<CompletableFuture<DestroyResponse>> retire(String id, ItemSource reason) {
        return retire(id, Starts.item(reason));
    }

    /**
     * {@link #retire(String, Item)} with an {@link Id}: in KMIP 3.0, also a
     * <em>Reference</em> or a <em>Name</em>.
     *
     * @param id the object; a place in a batch ({@link Id#placeholder(int)},
     *     {@link Id#index(int)}) names nothing here, and the call fails with
     *     {@link ErrorKind#INVALID_REQUEST}
     * @param reason a <em>Revocation Reason</em>
     * @return the call
     */
    public RetireCall<CompletableFuture<DestroyResponse>> retire(Id id, Item reason) {
        return new RetireCall<>(this::sendRetire, id, reason);
    }

    /**
     * {@link #retire(Id, Item)}, with a structure by its fields too. From 2.0.0 on.
     *
     * @param id the identifier of the object
     * @param reason the item, or the structure
     * @return the shortcut, to refine and {@code send()}
     */
    public RetireCall<CompletableFuture<DestroyResponse>> retire(Id id, ItemSource reason) {
        return retire(id, Starts.item(reason));
    }

    /** What {@link RetireCall#send()} does on this pool. */
    private CompletableFuture<DestroyResponse> sendRetire(Id id, Item reason, int state) {
        DestroyRequest destroy = new DestroyRequest();
        return answered(destroy.responseLayout(), destroy::read, user -> (pool, marshal, error) ->
            Native.kmip_async_retire(pool, marshal.cId(id, "id"), marshal.cItem(reason),
                state, Upcalls.Completions.FUNCTION, user, error));
    }

    /**
     * Says what {@link #purge(PurgePlan)} would do to the object, and changes
     * nothing: it reads who the server is, what it does and what the object is.
     * Rust: {@code client.plan_purge(id, None)} on a client of
     * {@code kmipkit::aio::Pool}.
     *
     * <pre>{@code
     * PurgePlan plan = pool.planPurge(key).join();
     * System.out.println(plan.text());
     * if (yes) {
     *     Purged purged = pool.purge(plan).join();
     * }
     * }</pre>
     *
     * @param id the object, as the server named it
     * @return the plan
     * @throws KmipException as {@link #planPurge(Id, Item, Call)} says
     */
    public CompletableFuture<PurgePlan> planPurge(String id) {
        return planPurge(Id.of(id), null, null);
    }

    /**
     * {@link #planPurge(String)}, with why and with what each request is sent.
     *
     * <p>The steps depend on the <em>State</em>: <em>Deactivate</em> if it is
     * <em>Active</em>, or <em>Revoke</em> if {@code reason} is a compromise;
     * <em>Destroy</em>, unless it is destroyed already; and <em>Obliterate</em>. The
     * reason is sent only with the first.
     *
     * <p>KMIP 3.0 only: before it there is no <em>Obliterate</em>, and it is
     * {@link ErrorKind#INVALID_REQUEST} with nothing sent; so is a server that does not
     * list one of the steps in its <em>Query</em>. A type, a state, a date or a name
     * that the server does not say, or that cannot be read, is
     * {@link ErrorKind#INVALID_RESPONSE}. From 2.0.0 on.
     *
     * @param id the object
     * @param reason a <em>Revocation Reason</em> ({@link Structures#revocationReason(int)}),
     *     or null
     * @param call settings, a time limit and fields of the header for each request,
     *     or null
     * @return the plan
     * @throws KmipException if it could not be made; the
     *     future fails with it
     */
    public CompletableFuture<PurgePlan> planPurge(Id id, Item reason, Call call) {
        Objects.requireNonNull(id, "id");
        return answered(Structs.KMIP_PURGE_PLAN, PurgePlan::read, user -> (pool, marshal, error) ->
            Native.kmip_async_plan_purge(pool, marshal.cId(id, "id"), marshal.cItem(reason),
                Call.write(marshal, call), Upcalls.Completions.FUNCTION, user, error));
    }

    /**
     * Destroys the object of {@code plan} and has the server erase all trace of it,
     * <strong>for ever</strong>. Rust: {@code client.purge(&plan)}.
     *
     * @param plan what {@link #planPurge(String)} gave
     * @return what was done
     * @throws KmipException as {@link #purge(PurgePlan, Call)} says
     */
    public CompletableFuture<Purged> purge(PurgePlan plan) {
        return purge(plan, null);
    }

    /**
     * Destroys the object of {@code plan} and has the server erase all trace of it,
     * <strong>for ever</strong>: the steps of the plan, all of them and no other.
     *
     * <p>Before the first it reads again who the server is and what the object is. If
     * anything is not as in the plan (another server or version, another state, a name
     * that it did not have, no such object), it is {@link ErrorKind#PLAN_CHANGED}, and
     * nothing was touched. Every step is sent once. If one is refused or has no answer
     * no other is sent, and the error has {@link ErrorValues#interrupted()}, with what
     * was done and whether it is sure. After either, make another plan.
     *
     * <p><strong>KMIP has no request that compares and destroys.</strong> Between the
     * last reading and <em>Destroy</em> there is a moment in which another program can
     * begin to use the object, or give it a name, and it is destroyed all the same; or
     * put another in its place with the same identifier, and then that one is. While a
     * purge runs, nobody else should change the object.
     *
     * <p><strong>What only the object opens is lost</strong>: data, and every key that was
     * wrapped with it, which KMIP does not list. The audit log and the backups of the
     * server stay, and so do the links of other objects to it, the keys derived from it and the copies given out or wrapped.
     * To cancel the future sends no other step, and what was done stays done: among the
     * causes of its {@link CancellationException} is the {@link KmipException} that says it,
     * in {@link ErrorValues#done()}. {@code cancel} waits for it, for a second at most. With
     * none (it was cancelled on the library's own thread, or a request hook or a trace took
     * longer) make another plan, which says how the object is. If the purge had just ended
     * well, {@code cancel} gives false and the future has its answer.
     * From 2.0.0 on.
     *
     * @param plan what {@link #planPurge(String)} gave
     * @param call settings, a time limit and fields of the header for each request,
     *     or null
     * @return what was done
     * @throws KmipException if nothing was touched, or if it stopped; the
     *     future fails with it
     */
    public CompletableFuture<Purged> purge(PurgePlan plan, Call call) {
        Objects.requireNonNull(plan, "plan");
        return answered(Structs.KMIP_PURGED, Purged::read, user -> (pool, marshal, error) ->
            Native.kmip_async_purge(pool, plan.write(marshal), Call.write(marshal, call),
                Upcalls.Completions.FUNCTION, user, error)).tellsWhatWasDone();
    }

    /**
     * Replaces a key with a new one of the same kind, which takes its name.
     * {@link Client#rotateKey(Id, Call)} says how. Rust: {@code client.rotate_key(key)}.
     * From 2.0.0 on.
     *
     * @param key the key; of a pair, the private one
     * @return both keys
     * @throws KmipException as {@link Client#rotateKey(Id, Call)} says; the
     *     future fails with it
     */
    public CompletableFuture<RotatedKey> rotateKey(String key) {
        return rotateKey(Id.of(key), null);
    }

    /**
     * Replaces a key with a new one of the same kind, which takes its name.
     * {@link Client#rotateKey(Id, Call)} says how. Rust: {@code client.rotate_key(key)}.
     * From 2.0.0 on.
     *
     * @param key the key; of a pair, the private one, or its {@link Id#name name}
     * @return both keys
     * @throws KmipException as {@link Client#rotateKey(Id, Call)} says; the
     *     future fails with it
     */
    public CompletableFuture<RotatedKey> rotateKey(Id key) {
        return rotateKey(key, null);
    }

    /**
     * Replaces a key with a new one of the same kind, which takes its name, over one
     * connection of the pool. {@link Client#rotateKey(Id, Call)} says how. To cancel the
     * future sends no other request; if the <em>Re-key</em> had been sent, among the causes of
     * its {@link CancellationException} is the {@link KmipException} that says how to know
     * whether there is a new key. {@code cancel} waits for it, for a second at most; if the
     * rotation had just ended well, it gives false and the future has its answer. Rust:
     * {@code client.rotate_key(key)}. From 2.0.0 on.
     *
     * @param key the key, or its name; of a pair, the private one
     * @param call settings, a time limit and fields of the header for each request,
     *     or null
     * @return both keys
     * @throws KmipException if there is no new key, or if it is not known whether there is;
     *     the future fails with it
     */
    public CompletableFuture<RotatedKey> rotateKey(Id key, Call call) {
        Objects.requireNonNull(key, "key");
        return answered(Structs.KMIP_ROTATED_KEY, RotatedKey::read, user -> (pool, marshal, error) ->
            Native.kmip_async_rotate_key(pool, marshal.cId(key, "key"), Call.write(marshal, call),
                Upcalls.Completions.FUNCTION, user, error)).tellsWhatWasDone();
    }

    /**
     * Waits for the answer of a request that the server performs asynchronously:
     * {@code value} is {@link KmipException#correlationValue()} of an error of the
     * kind {@link ErrorKind#PENDING}. {@link WaitCall} says how it waits and what
     * its errors are. Each
     * <em>Poll</em> takes a connection of the pool, and gives it back before the
     * pause. To cancel the future stops the wait, and among the causes of its
     * {@link CancellationException} is the {@link KmipException} with what was done: a
     * <em>Poll</em> there may have lost the answer. {@code cancel} waits for it, for a
     * second at most; with none (it was cancelled on the library's own thread, or a request
     * hook or a trace took longer) take it as lost. If the answer had just come,
     * {@code cancel} gives false and the future has it. Rust: {@code pool.wait_for(value, up_to)}.
     *
     * <pre>{@code
     * CompletableFuture<PollResponse> polled = pool.waitFor(value, Duration.ofMinutes(1)).send();
     * }</pre>
     *
     * @param value the <em>Asynchronous Correlation Value</em>
     * @param upTo how long all of it may take: opening a connection, each
     *     <em>Poll</em> and the pauses; zero is one <em>Poll</em>, null no limit, and
     *     a negative a time that has ended: {@link ErrorKind#PENDING}, and nothing is sent
     * @return the call, sent by {@link WaitCall#send()}
     */
    public WaitCall<CompletableFuture<PollResponse>> waitFor(byte[] value, Duration upTo) {
        PollRequest poll = new PollRequest();
        return new WaitCall<>(wait -> answered(poll.responseLayout(), poll::read,
            user -> (pool, marshal, error) ->
                Native.kmip_async_wait_for(pool, marshal.cBytes(wait.value), wait.value.length,
                    wait.write(marshal, null), wait.call(marshal), Upcalls.Completions.FUNCTION, user, error))
            .tellsWhatWasDone(),
            value, upTo);
    }

    /**
     * An AES key that the holder of the private key of {@code publicKey} can make too:
     * {@link SharedKeyCall} says what it does, and that it does not say who the other side
     * is. KMIP 3.0.
     * Over one connection of the pool. A future that is cancelled half way leaves in the server
     * what it had made, whose names begin with {@code kmipkit-kem-}. From 2.0.0 on. Rust:
     * {@code client.encapsulate_aes_key(id, bits, information)}.
     *
     * @param publicKey the ML-KEM public key of the other side, in this server
     * @param bits how long the key is: 128, 192 or 256
     * @param information what the key is for: not empty, and the same on both sides
     * @return the call, sent by {@link SharedKeyCall#send()}
     */
    public SharedKeyCall<CompletableFuture<SharedKey>> encapsulateAesKey(String publicKey, int bits, byte[] information) {
        return encapsulateAesKey(Id.of(publicKey), bits, information);
    }

    /**
     * An AES key that the holder of the private key of {@code publicKey} can make too:
     * {@link SharedKeyCall} says what it does, and that it does not say who the other side
     * is. KMIP 3.0.
     * Over one connection of the pool. A future that is cancelled half way leaves in the server
     * what it had made, whose names begin with {@code kmipkit-kem-}. From 2.0.0 on. Rust:
     * {@code client.encapsulate_aes_key(id, bits, information)}.
     *
     * @param publicKey the ML-KEM public key of the other side, in this server
     * @param bits how long the key is: 128, 192 or 256
     * @param information what the key is for: not empty, and the same on both sides
     * @return the call, sent by {@link SharedKeyCall#send()}
     */
    public SharedKeyCall<CompletableFuture<SharedKey>> encapsulateAesKey(Id publicKey, int bits, byte[] information) {
        return new SharedKeyCall<>(this::sendShared, publicKey, null, bits, information);
    }

    /**
     * The AES key of who sent {@code encapsulated}, with an ML-KEM private key of the
     * server: {@link SharedKeyCall} says what it does. KMIP 3.0.
     * Over one connection of the pool. A future that is cancelled half way leaves in the server
     * what it had made, whose names begin with {@code kmipkit-kem-}. From 2.0.0 on. Rust:
     * {@code client.decapsulate_aes_key(id, encapsulated, bits, information)}.
     *
     * @param privateKey the ML-KEM private key
     * @param encapsulated what the other side sent
     * @param bits how long the key is, as the other side said it
     * @param information what the key is for, as the other side said it
     * @return the call, sent by {@link SharedKeyCall#send()}
     */
    public SharedKeyCall<CompletableFuture<SharedKey>> decapsulateAesKey(String privateKey, byte[] encapsulated, int bits,
                                                byte[] information) {
        return decapsulateAesKey(Id.of(privateKey), encapsulated, bits, information);
    }

    /**
     * The AES key of who sent {@code encapsulated}, with an ML-KEM private key of the
     * server: {@link SharedKeyCall} says what it does. KMIP 3.0.
     * Over one connection of the pool. A future that is cancelled half way leaves in the server
     * what it had made, whose names begin with {@code kmipkit-kem-}. From 2.0.0 on. Rust:
     * {@code client.decapsulate_aes_key(id, encapsulated, bits, information)}.
     *
     * @param privateKey the ML-KEM private key
     * @param encapsulated what the other side sent
     * @param bits how long the key is, as the other side said it
     * @param information what the key is for, as the other side said it
     * @return the call, sent by {@link SharedKeyCall#send()}
     */
    public SharedKeyCall<CompletableFuture<SharedKey>> decapsulateAesKey(Id privateKey, byte[] encapsulated, int bits,
                                                byte[] information) {
        return new SharedKeyCall<>(this::sendShared, privateKey,
            Objects.requireNonNull(encapsulated, "encapsulated").clone(), bits, information);
    }

    private CompletableFuture<SharedKey> sendShared(SharedKeyCall<CompletableFuture<SharedKey>> call) {
        return answered(Structs.KMIP_SHARED_KEY, SharedKey::read,
            user -> (pool, marshal, error) -> call.later(pool, marshal, user, error));
    }

    /** The data in parts of {@code request}, of a client. */
    MemorySegment parts(Request<?> request, Call call) {
        MemorySegment[] made = new MemorySegment[1];
        change((pool, marshal, error) -> {
            MemorySegment out = marshal.pointer();
            int status = Native.kmip_async_parts_new(handle.get("client"), request.operation(),
                request.write(marshal), Call.write(marshal, call), out, error);
            made[0] = out.get(ADDRESS, 0);
            return status;
        });
        return made[0];
    }

    /** A call that sends a part, answered to {@code user}. */
    interface Part {
        int call(MemorySegment user, Marshal marshal, MemorySegment error);
    }

    /**
     * The future of what the server gives for a part, as {@code read} reads it.
     * {@code shut} runs before anyone sees that it was cancelled.
     */
    <T> CompletableFuture<T> part(Function<byte[], T> read, Part part, Runnable shut) {
        InFlight<T> added = answered(Structs.KMIP_BYTES, piece -> read.apply(Unwrapped.bytes(Read.bytes(piece, 0))),
            user -> (pool, marshal, error) -> part.call(user, marshal, error));
        added.beforeCancelled = shut;
        return added.tellsWhatWasDone();
    }

    /** The future of what {@code sending} starts, whose response is a structure that {@code read} reads. */
    <R> InFlight<R> answered(StructLayout layout, Function<MemorySegment, R> read,
                                              Function<MemorySegment, Change> sending) {
        InFlight<R> future = new InFlight<>();
        MemorySegment user = pending(future, (status, response, error) -> {
            // The response lives only during this call: read now, deliver later.
            R value = null;
            Throwable failure = null;
            try {
                if (status == 0) {
                    value = read.apply(response.reinterpret(layout.byteSize()));
                } else {
                    failure = KmipException.lent(status, error);
                }
            } catch (Throwable unread) {
                failure = unread;
            }
            deliver(future, value, failure);
        });
        start(future, user, sending.apply(user));
        return future;
    }

    /**
     * Sends {@code batch}, whose requests' receipts are {@code receipts}.
     */
    CompletableFuture<BatchResults> sendBatch(MemorySegment batch, List<Receipt<?>> receipts, boolean keepPayloads) {
        InFlight<BatchResults> future = new InFlight<>();
        MemorySegment user = pending(future, (status, results, error) -> {
            BatchResults value = null;
            Throwable failure = null;
            try {
                if (status == 0) {
                    value = BatchResults.read(results, receipts, keepPayloads);
                } else {
                    failure = KmipException.lent(status, error);
                }
            } catch (Throwable unread) {
                failure = unread;
            }
            deliver(future, value, failure);
        });
        start(future, user, (pool, marshal, error) ->
            Native.kmip_async_batch_send(pool, batch, Upcalls.Completions.BATCH, user, error));
        return future;
    }

    /**
     * {@link #validateRequest(Request, Call)} without a call.
     *
     * @param request the request
     * @throws KmipException if it would be refused
     */
    public void validateRequest(Request<?> request) {
        validateRequest(request, null);
    }

    /**
     * {@link Client#validateRequest} for a request that would go through the
     * pool, in the version of KMIP the pool speaks. It needs no connection:
     * it neither opens one nor waits for one, sends nothing, and may be
     * called from any thread, from what a future runs on the library's
     * thread included.
     *
     * @param request the request
     * @param call what it would be sent with, or null
     * @throws KmipException if it would be refused
     */
    public void validateRequest(Request<?> request, Call call) {
        shared(pool -> {
            Sending.validate((marshal, error) -> Native.kmip_async_request_validate(
                pool, request.operation(), request.write(marshal), Call.write(marshal, call), error));
            return null;
        });
    }

    /**
     * {@link #previewRequest(Request, Call)} without a call.
     *
     * @param request the request
     * @return the message as text
     * @throws KmipException if it would be refused
     */
    public String previewRequest(Request<?> request) {
        return previewRequest(request, null);
    }

    /**
     * {@link Client#previewRequest} for a request that would go through the
     * pool: like {@link #validateRequest}, it needs no connection and may be
     * called from any thread.
     *
     * @param request the request
     * @param call what it would be sent with, or null
     * @return the message as text
     * @throws KmipException if it would be refused
     */
    public String previewRequest(Request<?> request, Call call) {
        return shared(pool -> Sending.preview((marshal, text, error) -> Native.kmip_async_request_preview(
            pool, request.operation(), request.write(marshal), Call.write(marshal, call), text, error)));
    }

    /**
     * Asks the server what it is and which profile there is for it, as
     * {@link Client#detectProfile()} does, without waiting: <em>Query</em>
     * with <em>Query Server Information</em> on a connection of the pool, and
     * the profiles for the server's answer. Only a suggestion: the pool goes
     * on as it was, and the program decides whether to open another with the
     * profile.
     *
     * <pre>{@code
     * Profile.Detected detected = pool.detectProfile().join();
     * }</pre>
     *
     * @return what the server says it is, and the profiles for it, when the
     *     answer arrives; a future that failed with a {@link KmipException}
     *     if the server refused <em>Query</em> or its answer cannot be read
     */
    public CompletableFuture<Profile.Detected> detectProfile() {
        InFlight<Profile.Detected> future = new InFlight<>();
        MemorySegment user = pending(future, (status, response, error) -> {
            // The detection lives only during this call: read now, deliver later.
            Profile.Detected value = null;
            Throwable failure = null;
            try {
                if (status == 0) {
                    value = Profile.Detected.lent(response);
                } else {
                    failure = KmipException.lent(status, error);
                }
            } catch (Throwable unread) {
                failure = unread;
            }
            deliver(future, value, failure);
        });
        start(future, user, (pool, marshal, error) ->
            Native.kmip_async_detect_profile(pool, Upcalls.Completions.FUNCTION, user, error));
        return future;
    }

    /**
     * Whether the server is ready for post-quantum cryptography, as
     * {@link Client#postQuantumReadiness()}, without waiting, for the connection of the
     * pool that is used. From 2.0.0 on.
     *
     * @return what is known, when the answer arrives; a future that failed with a
     *     {@link KmipException} if the server refused <em>Query</em>
     */
    public CompletableFuture<PostQuantumReadiness> postQuantumReadiness() {
        InFlight<PostQuantumReadiness> future = new InFlight<>();
        MemorySegment user = pending(future, (status, response, error) -> {
            // It lives only during this call: read now, deliver later.
            PostQuantumReadiness value = null;
            Throwable failure = null;
            try {
                if (status == 0) {
                    value = PostQuantumReadiness.lent(response);
                } else {
                    failure = KmipException.lent(status, error);
                }
            } catch (Throwable unread) {
                failure = unread;
            }
            deliver(future, value, failure);
        });
        start(future, user, (pool, marshal, error) ->
            Native.kmip_async_post_quantum_readiness(pool, Upcalls.Completions.FUNCTION, user, error));
        return future;
    }

    /** Makes a change of the pool: any thread, without waiting. */
    private void change(Change change) {
        shared(pool -> {
            Sending.validate((marshal, error) -> change.call(pool, marshal, error));
            return null;
        });
    }

    /**
     * Sends a request with {@code call}, whose answer {@code user} receives.
     * If the call itself fails, that is never called: {@code future} fails
     * instead, but for an {@link Error}, which is thrown.
     */
    private void start(InFlight<?> future, MemorySegment user, Change call) {
        try {
            change((pool, marshal, error) -> {
                future.given(requests, user);
                return call.call(pool, marshal, error);
            });
        } catch (Throwable failure) {
            // The library never had it: nothing to cancel, and nothing to tell with its context.
            future.given(null, null);
            future.made = Upcalls.Made.NOTHING;
            Upcalls.unregister(user);
            if (failure instanceof Error serious) {
                throw serious;
            }
            future.sent.complete(false);
            future.completeExceptionally(failure);
        }
    }

    /**
     * Whether anything of a request had been sent: for one that was cancelled.
     * A future that is cancelled is complete at once, before the library knows
     * it, and its {@link CancellationException} does not say it; the one this
     * gives completes soon after, when the request has ended, and does not
     * fail. False: the server received nothing of it. True: the server may
     * have done it. From 1.5.0 on.
     *
     * @param request the future that a method of an asynchronous pool, of one
     *     of its clients or of a batch gave
     * @return whether anything of it had been sent
     * @throws IllegalArgumentException if it is another future, as the one of
     *     {@code thenApply}
     */
    public static CompletableFuture<Boolean> wasSent(CompletableFuture<?> request) {
        if (request instanceof InFlight<?> future) {
            // On another thread if it is still to come: a stage of it may wait for the request, which the
            // thread that completes this one completes next.
            return future.sent.isDone() ? future.sent.copy() : future.sent.thenApplyAsync(Function.identity());
        }
        throw new IllegalArgumentException("not the future of a request of an asynchronous pool");
    }

    interface Change {
        int call(MemorySegment pool, Marshal marshal, MemorySegment error);
    }

    /**
     * Adds a credential sent with every request from now on, as
     * {@link Client#addCredential}.
     *
     * <p>This and the methods that follow change the pool for every thread
     * that shares it. They may be called from any thread, from its trace and
     * from what a future runs on the library's thread included; they send
     * nothing and do not wait. They hold for the requests that take a
     * connection after them, over one already open or a new one; a request
     * already on a connection keeps what it had. {@link #validateRequest} and
     * {@link #previewRequest} see them at once.
     *
     * @param credential the <em>Credential</em> item
     * @throws KmipException if it is not one
     */
    public void addCredential(Item credential) {
        change((pool, marshal, error) ->
            Native.kmip_async_pool_add_credential(pool, marshal.cItem(credential), error));
    }

    /**
     * {@link #addCredential(Item)}, with a structure by its fields too. From 2.0.0 on.
     *
     * @param credential the item, or the structure
     */
    public void addCredential(ItemSource credential) {
        addCredential(Starts.item(credential));
    }

    /**
     * Stops sending a credential added with {@link #addCredential} or given
     * in the options, as {@link Client#removeCredential}. To renew a ticket,
     * add the new one first, so that no request goes without.
     *
     * @param credential the <em>Credential</em> item
     * @return whether there was one
     * @throws KmipException if it is not one
     */
    public boolean removeCredential(Item credential) {
        boolean[] was = new boolean[1];
        change((pool, marshal, error) -> {
            MemorySegment removed = marshal.allocate(JAVA_BOOLEAN);
            int status = Native.kmip_async_pool_remove_credential(pool, marshal.cItem(credential), removed, error);
            was[0] = removed.get(JAVA_BOOLEAN, 0);
            return status;
        });
        return was[0];
    }

    /**
     * {@link #removeCredential(Item)}, with a structure by its fields too. From 2.0.0 on.
     *
     * @param credential the item, or the structure
     * @return whether there was one
     */
    public boolean removeCredential(ItemSource credential) {
        return removeCredential(Starts.item(credential));
    }

    /**
     * Tells the pool one more product the server is, as
     * {@link Client#addVendor}.
     *
     * @param vendor the product
     * @throws KmipException if the library does not know it
     */
    public void addVendor(Vendor vendor) {
        change((pool, marshal, error) -> Native.kmip_async_pool_add_vendor(pool, vendor.write(marshal), error));
    }

    /**
     * Changes the settings of the pool from now on: what {@code settings} says
     * over what the pool had (its options, their profile, and what it was told
     * since); what it does not say stays as it was. A {@link Call} or a
     * {@link Batch} still comes before them.
     *
     * @param settings what changes
     * @throws KmipException if a value is not one the library knows
     */
    public void setSettings(Settings settings) {
        Objects.requireNonNull(settings, "settings");
        change((pool, marshal, error) -> Native.kmip_async_pool_set_settings(pool, settings.write(marshal), error));
    }

    /**
     * The settings of the pool as they are now: what it was told (its options
     * and {@link #setSettings}) and, where it was told nothing, what its
     * profile says. A setting null in the result is the standard's.
     *
     * @return the settings
     */
    public Settings settings() {
        Settings[] read = new Settings[1];
        change((pool, marshal, error) -> {
            MemorySegment settings = Settings.empty(marshal);
            int status = Native.kmip_async_pool_settings(pool, settings, error);
            read[0] = Settings.read(settings);
            return status;
        });
        return read[0];
    }

    /**
     * Sets the function told what the requests do from now on. It runs on the
     * library's thread, which every answer needs: it must not block, and must
     * not close the pool. The requests sent before may still call the old
     * function until they are answered; then it is let go.
     *
     * <p>Nothing of the program is current on that thread. A function that
     * needs what was current where the request was made, as that of
     * OpenTelemetry does, implements {@link TraceContext} too.
     *
     * @param trace the function, or null for none
     */
    public void setTrace(Consumer<Event> trace) {
        Registered given = new Registered(trace);
        replace(given, (pool, marshal, error) -> {
            int status = Native.kmip_async_pool_set_trace(pool,
                trace == null ? MemorySegment.NULL : Upcalls.Trace.FUNCTION, given.user, error);
            if (status == 0) {
                functions.trace.next = given;
                functions.trace = given;
            }
            return status;
        });
    }

    /**
     * Sets the function asked about every request message from now on
     * ({@link ClientOptions#requestHook}), by {@link #validateRequest} and
     * {@link #previewRequest} too. For those two it runs on the thread that
     * calls them, perhaps at the same time as for a request; for the rest, on
     * the library's thread, which every answer needs: it must not block, and
     * must not close the pool. No request is sent unjudged because of the change: one already on a
     * connection is judged by the old function, which is let go once the
     * requests sent before are answered.
     *
     * @param hook the function, or null to stop asking: every request is then
     *     sent as the program wrote it
     */
    public void setRequestHook(RequestHook hook) {
        Registered given = new Registered(hook);
        replace(given, (pool, marshal, error) -> {
            int status = Native.kmip_async_pool_set_request_hook(pool,
                hook == null ? MemorySegment.NULL : Upcalls.RequestHooks.FUNCTION, given.user, error);
            if (status == 0) {
                functions.hook.next = given;
                functions.hook = given;
            }
            return status;
        });
    }

    /**
     * Gives the pool a function with {@code change}, one at a time. The old one
     * refers to the new before the pool does: a request sent meanwhile has one
     * or the other, and keeps both.
     */
    private void replace(Registered given, Change change) {
        try {
            change((pool, marshal, error) -> {
                synchronized (functions) {
                    return change.call(pool, marshal, error);
                }
            });
        } catch (Throwable failure) {
            given.release();
            throw failure;
        }
    }

    /**
     * An empty batch to send through the pool with {@link Batch#sendAsync()}.
     *
     * @return the batch, to close when done
     */
    public Batch batch() {
        return shared(pool -> new Batch(Native.kmip_async_batch_new(pool), null, this));
    }

    /**
     * The version of KMIP the pool speaks, also after it is closed.
     *
     * @return the version
     */
    public KmipVersion version() {
        return version;
    }

    /**
     * What TLS agreed on for the pool's connections: the version, the cipher
     * suite and the key exchange group of the one used last, known from the
     * moment the pool is made. From 1.4.0 on.
     *
     * @return the details; empty when the transport is not TLS
     */
    public java.util.Optional<TlsDetails> tlsDetails() {
        return shared(pool -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment version = marshal.pointer();
                MemorySegment suite = marshal.pointer();
                MemorySegment group = marshal.pointer();
                Native.kmip_async_pool_copy_tls_details(pool, version, suite, group);
                return TlsDetails.of(version.get(ADDRESS, 0), suite.get(ADDRESS, 0), group.get(ADDRESS, 0));
            }
        });
    }

    /**
     * How many requests and batches sent with this pool are not finished. A
     * request counts until the library's completion function, which
     * completes its future, has returned: code that waits on the future can
     * run while the count still includes it, and the count drops right
     * after. 0 once the pool is closed.
     *
     * @return how many
     */
    public int inFlight() {
        return count(Native::kmip_async_pool_in_flight);
    }

    /** What the library counts of the pool; 0 from when it begins to close, for it may be freed. */
    private int count(ToLongFunction<MemorySegment> of) {
        lock.readLock().lock();
        try {
            return closing ? 0 : (int) of.applyAsLong(pointer);
        } finally {
            lock.readLock().unlock();
            Reference.reachabilityFence(this);
        }
    }

    /**
     * How many connections the pool may have open at once, also once it is
     * closed.
     *
     * @return the size
     */
    public int size() {
        return size;
    }

    /**
     * How many connections nobody is using. One that was closed, after a failure, a cancelled
     * request or each request, counts too: its next request opens it again. 0 once it is closed.
     *
     * @return how many
     */
    public int idle() {
        return count(Native::kmip_async_pool_idle);
    }

    /**
     * How many connections the pool has lent and not had back: 0 once the pool
     * is closed. From 1.2.0 on.
     *
     * @return how many
     */
    public int inUse() {
        return count(Native::kmip_async_pool_in_use);
    }

    /**
     * Whether it is closed, or being closed. From 1.3.0 on.
     *
     * @return whether it is closed
     */
    public boolean isClosed() {
        return closing || from != null && from.closing;
    }

    /**
     * {@link #close()} without waiting. The requests under way end as they
     * would, and what the pool has is freed then, on another thread; those that
     * wait for a connection fail with a {@link KmipException} of kind
     * {@link ErrorKind#CONFIGURATION}, and are not sent; those made from now on
     * fail with {@link IllegalStateException}. A {@link #close()} after it
     * waits. It may be called from anywhere, a function the pool calls too. From
     * 1.6.0 on.
     */
    public void closeNow() {
        // Not with the lock: a request hook that waits for this has it.
        closing = true;
        handle.ifOpen(open -> Native.kmip_async_pool_close_now(pointer));
        Handle.closeLater(this);
    }

    /**
     * Gives back the clients taken from the pool ({@link #acquire}), waits until
     * every request given has been answered, closes the
     * connections and stops the library's thread. From the moment it starts,
     * a request sent (also from what is chained to a future of the pool)
     * fails with {@link IllegalStateException}. Closing twice does nothing;
     * the second waits for the first. {@link #closeNow()} does not wait.
     *
     * @throws IllegalStateException if called on the library's thread, of
     *     this pool or of another (from a future completed there, a trace, a
     *     request hook or a transport), or from the request hook that
     *     {@link #validateRequest} or {@link #previewRequest} of this pool
     *     asks: it would wait for itself
     */
    @Override
    public void close() {
        if (inCall() || Upcalls.onLibraryThread()) {
            throw new IllegalStateException("an asynchronous pool cannot be closed from the thread of one, "
                + "nor by its own request hook");
        }
        shut();
        List<AsyncClient> outstanding;
        synchronized (kept) {
            outstanding = List.copyOf(kept);
        }
        // What they have in flight is waited for with the rest.
        outstanding.forEach(AsyncClient::close);
        free();
        functions.release();
    }

    /** From here on no call of the library holds the pool, and none will start. */
    void shut() {
        lock.writeLock().lock();
        try {
            closing = true;
        } finally {
            lock.writeLock().unlock();
        }
    }

    /** Whether this thread is in a call of this pool: in its own request hook. */
    boolean inCall() {
        return lock.getReadHoldCount() > 0;
    }

    void free() {
        handle.close();
    }

    @Override
    public String toString() {
        lock.readLock().lock();
        try {
            if (isClosed() || handle.isClosed()) {
                return name() + "[closed]";
            }
        } finally {
            lock.readLock().unlock();
        }
        return name() + "[" + version() + ", size=" + size + ", in flight=" + inFlight() + "]";
    }

    private String name() {
        return getClass().getSimpleName();
    }
}
