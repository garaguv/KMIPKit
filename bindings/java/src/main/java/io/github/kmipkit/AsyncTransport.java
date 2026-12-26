package io.github.kmipkit;

import java.util.Optional;
import java.util.concurrent.CompletionStage;

/**
 * What carries the messages of an {@link AsyncPool#over asynchronous pool}
 * instead of TLS: a tunnel, another protocol, a test double
 * ({@code kmip_async_transport} in C). It is what {@link Transport} is for a
 * client, without blocking a thread.
 *
 * <p>The library calls it on the pool's thread, one exchange at a time. A pool
 * cannot open its transport again: once an exchange fails, the transport is
 * closed and the pool fails every later request with
 * {@link ErrorKind#CONNECTION}, without sending anything.
 */
public interface AsyncTransport {
    /**
     * Starts sending one request message, in TTLV or in {@link #encoding}, and
     * returns at once with the stage that will give the whole response
     * message, in the same. It must not block: every answer of the pool waits
     * for the thread it runs on.
     *
     * <p>{@code request} holds the whole message, key material included, and
     * is filled with zeros as soon as the stage ends, or this throws, or
     * {@link #close} returns: copy what is to be kept after it (and erasing
     * that copy is then the program's). The array the stage gives is the
     * program's; the binding erases its own copy of it.
     *
     * <p>An exchange that is not answered in 120 seconds, or in the
     * {@link Call#exchangeTimeout} of its request, fails with
     * {@link ErrorKind#TIMEOUT} and the transport is closed; what the stage
     * gives later is dropped.
     *
     * @param request the message, valid until the stage ends
     * @return the response, when it arrives, completed on any thread; null, a
     *     stage that fails or one that gives null is a failed exchange
     * @throws Exception if it could not be carried: the request fails with
     *     its message, as with that of a stage that fails
     */
    CompletionStage<byte[]> exchange(byte[] request) throws Exception;

    /**
     * Called once: when an exchange has failed or run out of time, before the
     * future of its request completes, or else when the pool is closed. It
     * runs on the pool's thread, or on the one that closes the pool: it must
     * not block, and must not close the pool. By default nothing.
     */
    default void close() {}

    /**
     * What the messages are written in: {@link Encoding#TTLV} by default. With
     * JSON or XML, the bytes given to this transport are that text, and what
     * it returns is read as it: the library translates. Asked once, by
     * {@link AsyncPool#over}. From 1.4.0 on: with an older kmipkit_c it is an
     * {@link UnsupportedOperationException} to say another than TTLV.
     *
     * @return the encoding
     */
    default Encoding encoding() {
        return Encoding.TTLV;
    }

    /**
     * What TLS agreed on for the connection the messages travel on, for
     * {@link AsyncPool#tlsDetails()}, if this transport opened one. Asked once,
     * by {@link AsyncPool#over}. Empty by default: not TLS, or not said.
     * From 1.4.0 on; an older kmipkit_c does not keep it.
     *
     * @return the details, or empty
     */
    default Optional<TlsDetails> tlsDetails() {
        return Optional.empty();
    }
}
