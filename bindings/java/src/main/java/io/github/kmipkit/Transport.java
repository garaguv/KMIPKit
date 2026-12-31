package io.github.kmipkit;

import java.time.Duration;
import java.util.Optional;

/**
 * What carries the messages of a {@link Client#over client} instead of TLS:
 * a tunnel, another protocol, a test double ({@code kmip_transport} in C).
 *
 * <p>The library calls it on the thread of the client's caller, one exchange
 * at a time. A client cannot open its transport again: once an exchange
 * fails, the transport is closed and the client fails every later call with
 * {@link ErrorKind#CONNECTION}, without sending anything.
 *
 * <p>One that is also a {@link Responder} carries the requests of the server
 * too, for {@link Client#serve}.
 */
public interface Transport {
    /**
     * Sends one request message, in TTLV or in {@link #encoding}, and returns
     * the whole response message, in the same.
     *
     * <p>{@code request} holds the whole message, key material included, and
     * is filled with zeros as soon as this returns or throws: copy what is to
     * be kept after it (and erasing that copy is then the program's). The
     * array returned is the program's; the binding erases its own copy of it.
     *
     * <p>If it finds, before it writes anything, that it cannot send, it
     * throws a {@link KmipException} of kind {@link ErrorKind#CONFIGURATION}:
     * the call fails with that kind, {@link KmipException#nothingWasSent()} is
     * true, and the transport is kept for the next call. From 1.5.0 on.
     *
     * <p>What else it throws is a failure of kind {@link ErrorKind#CONNECTION},
     * but for a {@link KmipException} of one of the other kinds a connection
     * fails with, which is that of the call too: {@link ErrorKind#TIMEOUT},
     * {@link ErrorKind#TLS} (the handshake failed, so that nothing was sent),
     * {@link ErrorKind#HTTP} and {@link ErrorKind#INVALID_RESPONSE}; and for a
     * time-out of Java ({@code SocketTimeoutException}, {@code TimeoutException},
     * {@code HttpTimeoutException}), which is {@link ErrorKind#TIMEOUT}. From 1.6.0
     * on.
     *
     * <p>If its connection is lost it fails, and does not open another by itself: the
     * library cannot see that, and a {@link Client#purge(PurgePlan) purge} would destroy an
     * object through a connection on which nobody looked at it.
     *
     * @param request the message, valid until this returns
     * @return the response; null is a failed exchange
     * @throws Exception if it could not be carried: the request fails with
     *     its message, and the transport is closed
     */
    byte[] exchange(byte[] request) throws Exception;

    /**
     * Called once: when an exchange has failed ({@link #exchange} threw, but
     * for what says that nothing was sent, or returned null), or else when the client is closed. An answer that
     * cannot be read keeps the transport. After a failed exchange the client sends nothing more through
     * this transport: its later calls fail with {@link ErrorKind#CONNECTION}.
     * By default nothing.
     */
    default void close() {}

    /**
     * What the messages are written in: {@link Encoding#TTLV} by default. With
     * JSON or XML, the bytes given to this transport are that text, and what
     * it returns is read as it: the library translates. Asked once, by
     * {@link Client#over}. From 1.4.0 on.
     *
     * @return the encoding
     */
    default Encoding encoding() {
        return Encoding.TTLV;
    }

    /**
     * What TLS agreed on for the connection the messages travel on, for
     * {@link Client#tlsDetails()}, if this transport opened one. Asked each
     * time that is, on its thread. Empty by default: not TLS, or not said.
     *
     * @return the details, or empty
     */
    default Optional<TlsDetails> tlsDetails() {
        return Optional.empty();
    }

    /**
     * Called before {@link #exchange} for a call with a time limit of its own
     * ({@link Call#exchangeTimeout}): what the next exchange, and only that
     * one, may take. The transport keeps it: the library cannot interrupt
     * {@code exchange}. From 1.4.0 on.
     *
     * @param timeout the time; negative is no limit
     * @return whether it can. False, the default: the call fails with
     *     {@link ErrorKind#CONFIGURATION} and nothing is sent
     */
    default boolean limitNextExchange(Duration timeout) {
        return false;
    }
}
