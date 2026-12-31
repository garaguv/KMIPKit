package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.Function;
import java.util.function.ToLongFunction;

/**
 * Connections to one server shared by several threads ({@code kmip_pool} in C),
 * opened as they are needed.
 *
 * <pre>{@code
 * try (Pool pool = Pool.open(options, 4)) {
 *     // In each thread:
 *     try (Client client = pool.acquire()) {
 *         client.send(new GetRequest().uniqueIdentifier(id));
 *     }
 * }
 * }</pre>
 *
 * <p>A client of a pool is a client like any other; closing it gives it back.
 * What a pool does when a connection breaks, and what is sent again, is in
 * docs/connections.md. Closing the pool closes the clients it lent first.
 */
public final class Pool implements AutoCloseable {
    private final Handle handle;
    /** Taking a client shares the pool; closing it does not. */
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
    /** Set when the pool starts closing: no client is lent from then on. */
    private volatile boolean closing;
    /** The clients lent and not given back: weakly, so that a lost one is collected. */
    private final Set<Client> lent = Collections.synchronizedSet(Collections.newSetFromMap(new WeakHashMap<>()));

    /** What keeps its trace and its request hook alive. */
    @SuppressWarnings("unused")
    private final List<Upcalls.Given> functions;
    private final int size;

    private Pool(MemorySegment pointer, Upcalls.Given trace, Upcalls.Given hook) {
        this.functions = List.of(trace, hook);
        this.size = (int) Native.kmip_pool_size(pointer);
        // The cleaner must not have the functions, which may refer to this.
        MemorySegment traceUser = trace.user();
        MemorySegment hookUser = hook.user();
        this.handle = new Handle(this, pointer, freed -> {
            Native.kmip_pool_free(freed);
            Upcalls.unregister(traceUser);
            Upcalls.unregister(hookUser);
        }, null);
    }

    /**
     * A pool of at most {@code size} connections, opened as they are needed.
     *
     * @param options where and how to connect
     * @param size the most connections at once
     * @return the pool
     * @throws KmipException if the options cannot work
     * @throws IllegalArgumentException if {@code size} is negative
     */
    public static Pool open(ClientOptions options, int size) {
        Upcalls.Given trace = new Upcalls.Given(options.trace());
        Upcalls.Given hook = new Upcalls.Given(options.requestHook());
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_pool_new(options.write(marshal, trace.user(), hook.user()),
                Marshal.size(size, "size"), out, error), error);
            return new Pool(out.get(ADDRESS, 0), trace, hook);
        } catch (Throwable failure) {
            trace.release();
            hook.release();
            throw failure;
        }
    }

    private <T> T shared(Function<MemorySegment, T> body) {
        lock.readLock().lock();
        try {
            refuseClosing();
            return body.apply(handle.get("pool"));
        } finally {
            lock.readLock().unlock();
            // Until here the cleaner must not free what the call uses.
            Reference.reachabilityFence(this);
        }
    }

    /**
     * Takes a connection, waiting for one if all are in use (as long as
     * {@link ClientOptions#poolWait} says).
     *
     * @return a client, to close to give it back
     * @throws KmipException if none could be had ({@link ErrorKind#POOL_TIMEOUT}),
     *     or connecting failed
     * @throws IllegalStateException if called from a function the library
     *     calls (the pool's trace) while this thread takes a connection of the
     *     pool or makes a call with one: it could wait for that one
     */
    public Client acquire() {
        refuseReentry("take another connection and wait for it");
        return shared(pool -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment out = marshal.pointer();
                MemorySegment error = marshal.pointer();
                KmipException.check(Native.kmip_pool_acquire(pool, out, error), error);
                return lend(out.get(ADDRESS, 0));
            }
        });
    }

    /**
     * Takes a connection without waiting.
     *
     * @return a client, or nothing if every connection is in use
     * @throws KmipException if connecting failed
     */
    public Optional<Client> tryAcquire() {
        return shared(pool -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment out = marshal.pointer();
                MemorySegment error = marshal.pointer();
                KmipException.check(Native.kmip_pool_try_acquire(pool, out, error), error);
                MemorySegment client = out.get(ADDRESS, 0);
                return client.equals(MemorySegment.NULL) ? Optional.empty() : Optional.of(lend(client));
            }
        });
    }

    /**
     * {@link #send(Request, Call)} without a call.
     *
     * @param <R> the response of the operation
     * @param request the request
     * @return the response
     * @throws KmipException if no connection could be had, the request could not be sent, or
     *     the server refused it
     */
    public <R extends Response> R send(Request<R> request) {
        return send(request, null);
    }

    /**
     * Sends a request through a client of the pool, taken for it with {@link #acquire} and given back
     * at the end: {@link Client#send(Request, Call)}. For several requests one after another take
     * a client. From 1.5.0 on.
     *
     * @param <R> the response of the operation
     * @param request the request
     * @param call what it is sent with, or null for nothing more
     * @return the response
     * @throws KmipException if no connection could be had, the request could not be sent, or
     *     the server refused it
     */
    public <R extends Response> R send(Request<R> request, Call call) {
        try (Client client = acquire()) {
            return client.send(request, call);
        }
    }

    /**
     * Waits for the answer of a request that the server performs asynchronously:
     * {@code value} is {@link KmipException#correlationValue()} of an error of the
     * kind {@link ErrorKind#PENDING}. {@link WaitCall} says how it waits and what
     * its errors are. Each
     * <em>Poll</em> takes a client of the pool, and gives it back before the pause.
     * Rust: {@code pool.wait_for(value, up_to)}.
     *
     * <pre>{@code
     * PollResponse polled = pool.waitFor(pending.correlationValue(), Duration.ofMinutes(1)).send();
     * }</pre>
     *
     * @param value the <em>Asynchronous Correlation Value</em>
     * @param upTo how long all of it may take: opening a connection, each
     *     <em>Poll</em> and the pauses; zero is one <em>Poll</em>, null no limit, and
     *     a negative a time that has ended: {@link ErrorKind#PENDING}, and nothing is sent
     * @return the call, sent by {@link WaitCall#send()}
     */
    public WaitCall<PollResponse> waitFor(byte[] value, Duration upTo) {
        return new WaitCall<>(wait -> {
            refuseReentry("wait for an answer");
            return shared(pool -> wait.blocking(
                (bytes, length, how, call, polled, error) ->
                    Native.kmip_pool_wait_for(pool, bytes, length, how, call, polled, error),
                () -> closing));
        }, value, upTo);
    }

    /** Refuses {@code what} in a function the library calls while this thread has a connection of the pool. */
    private void refuseReentry(String what) {
        if (lock.getReadHoldCount() > 0) {
            throw new IllegalStateException("the pool is lending a connection on this thread: "
                + "a function the library calls cannot " + what);
        }
        synchronized (lent) {
            for (Client client : lent) {
                if (client.inCall()) {
                    throw new IllegalStateException("a client of the pool is in a call on this thread: "
                        + "a function the library calls cannot " + what);
                }
            }
        }
    }

    private void refuseClosing() {
        if (closing) {
            throw new IllegalStateException("the pool is closed");
        }
    }

    private Client lend(MemorySegment pointer) {
        Client client = Client.lent(pointer, this);
        lent.add(client);
        // Had by a call that waited when the pool began to close: given back,
        // for the next that waits.
        if (closing) {
            client.close();
            refuseClosing();
        }
        return client;
    }

    void returned(Client client) {
        lent.remove(client);
    }

    /** What the library counts of the pool, also while it closes; 0 once it is freed. */
    private int count(ToLongFunction<MemorySegment> of) {
        lock.readLock().lock();
        try {
            return handle.isClosed() ? 0 : (int) of.applyAsLong(handle.get("pool"));
        } finally {
            lock.readLock().unlock();
            Reference.reachabilityFence(this);
        }
    }

    /**
     * How many connections the pool may have, also once it is closed.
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
        return count(Native::kmip_pool_idle);
    }

    /**
     * How many connections the pool has lent and not had back: 0 once the pool
     * is closed. From 1.2.0 on.
     *
     * @return how many
     */
    public int inUse() {
        return count(Native::kmip_pool_in_use);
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
     * {@link Client#validateRequest} for a request that would go through a
     * client of the pool. It needs no connection: it neither opens one nor
     * waits for one, and sends nothing. The request is checked for the
     * version of KMIP the first connection agreed on; before the pool has
     * opened one, for the newest of those {@link ClientOptions#versions}
     * says. From 1.4.0 on.
     *
     * @param request the request
     * @param call what it would be sent with, or null
     * @throws KmipException if it would be refused
     */
    public void validateRequest(Request<?> request, Call call) {
        shared(pool -> {
            Sending.validate((marshal, error) -> Native.kmip_pool_request_validate(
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
     * {@link Client#previewRequest} for a request that would go through a
     * client of the pool: like {@link #validateRequest}, it needs no
     * connection. From 1.4.0 on.
     *
     * @param request the request
     * @param call what it would be sent with, or null
     * @return the message as text
     * @throws KmipException if it would be refused
     */
    public String previewRequest(Request<?> request, Call call) {
        return shared(pool -> Sending.preview((marshal, text, error) -> Native.kmip_pool_request_preview(
            pool, request.operation(), request.write(marshal), Call.write(marshal, call), text, error)));
    }

    /**
     * Whether it is closed, or being closed. From 1.3.0 on.
     *
     * @return whether it is closed
     */
    public boolean isClosed() {
        return closing;
    }

    /**
     * {@link #close()} without waiting for the calls under way, which end as
     * they would: what the pool has is freed then, on another thread. Every
     * other call, of the clients it lent too, throws
     * {@link IllegalStateException} from now on, and a {@link #acquire} that waits
     * for a connection a {@link KmipException} of kind
     * {@link ErrorKind#CONFIGURATION}. A {@link #close()} after it waits. From
     * 1.6.0 on.
     *
     * @throws IllegalStateException as {@link #close()}
     */
    public void closeNow() {
        refuseReentry("close it");
        closing = true;
        handle.ifOpen(Native::kmip_pool_close_now);
        Handle.closeLater(this);
    }

    /**
     * Closes the clients it lent (waiting for a call one of them is making),
     * then the pool. A {@link #acquire} that waits in another thread throws
     * {@link IllegalStateException}. Closing twice does nothing.
     * {@link #closeNow()} does not wait.
     *
     * @throws IllegalStateException if called from a function the library
     *     calls (the pool's trace) while this thread takes a connection of the
     *     pool or makes a call with one: closing would free what that call uses
     */
    @Override
    public void close() {
        refuseReentry("close it");
        closing = true;
        List<Client> outstanding;
        synchronized (lent) {
            outstanding = new ArrayList<>(lent);
        }
        // Before the lock: a call that waits for one of them holds it.
        for (Client client : outstanding) {
            client.close();
        }
        lock.writeLock().lock();
        try {
            handle.close();
        } finally {
            lock.writeLock().unlock();
            // Until here its trace is called.
            Reference.reachabilityFence(this);
        }
    }

    @Override
    public String toString() {
        return closing ? "Pool[closed]" : "Pool[size=" + size + ", idle=" + idle() + "]";
    }
}
