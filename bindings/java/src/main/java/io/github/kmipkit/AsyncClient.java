package io.github.kmipkit;

import java.lang.foreign.MemorySegment;

/**
 * One connection of an {@link AsyncPool}, kept for several requests
 * ({@code kmip_async_client} in C): what {@link AsyncPool#get} gives. It has
 * every method of the pool, and is used as a pool of one connection. From 1.5.0
 * on.
 *
 * <p>Its requests go one after the other, however many are sent at once. What is
 * changed on it (a credential, the settings, the trace, the request hook) is its
 * own and ends when it is given back. If its connection is lost, or a request of
 * it is cancelled half way, the next one opens another: what the server kept of
 * the first, such as a session, is gone. {@link #inFlight} counts the requests of
 * the whole pool.
 *
 * <p>It is one connection less for the others until it is closed. Closing the
 * pool closes it; one that is lost without closing is given back when the garbage
 * collector finds it, which may be never.
 */
public final class AsyncClient extends AsyncPool {
    AsyncClient(AsyncPool pool, MemorySegment client, Functions given) {
        super(pool, client, given);
    }

    /**
     * Gives the connection back to its pool, with its options as they were. It
     * does not wait, and may be called from what a future runs on the library's
     * thread: the requests in flight end first. A request sent after fails with
     * {@link IllegalStateException}. Closing twice does nothing.
     *
     * @throws IllegalStateException if called from the request hook that
     *     {@link #validateRequest} or {@link #previewRequest} of this client asks
     */
    @Override
    public void close() {
        if (inCall()) {
            throw new IllegalStateException("a client cannot be closed by its own request hook");
        }
        shut();
        free();
    }
}
