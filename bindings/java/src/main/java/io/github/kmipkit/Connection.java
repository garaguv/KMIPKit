package io.github.kmipkit;

import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;

/**
 * A server connected to a {@link Listener} ({@code kmip_connection} in C).
 * One thread at a time uses it; the others wait. {@link #close()} from another
 * thread ends a {@link #serve} under way. A handler's function cannot use the
 * connection it is called for ({@link IllegalStateException}), but it can
 * close it, and {@link #peer} and {@link #peerCertificate} answer there too.
 */
public final class Connection implements AutoCloseable {
    private final Handle handle;
    private final ReentrantLock lock = new ReentrantLock();
    private final String peer;
    private final byte[] peerCertificate;
    /** Closed by a function of the handler it serves with: freed when that call ends. */
    private volatile boolean closing;

    Connection(MemorySegment pointer, Listener listener) {
        // The listener stays reachable while a connection it accepted lives.
        this.handle = new Handle(this, pointer, Native::kmip_connection_free, listener);
        // Read once, now: serve has the connection for as long as it lasts.
        this.peer = Read.ownedText(Native.kmip_connection_peer(pointer));
        try (Marshal marshal = new Marshal()) {
            MemorySegment buffer = marshal.sized(Structs.KMIP_BUFFER);
            Native.kmip_connection_peer_certificate(pointer, buffer);
            try {
                byte[] der = Read.buffer(buffer);
                this.peerCertificate = der == null || der.length == 0 ? null : der;
            } finally {
                Native.kmip_buffer_free(buffer);
            }
        }
        // The cleaner must not free it while it is read here.
        Reference.reachabilityFence(this);
    }

    private <T> T with(java.util.function.Function<MemorySegment, T> body) {
        refuseReentry();
        lock.lock();
        try {
            return body.apply(handle.get("connection"));
        } finally {
            if (closing) {
                // A handler's function closed it while it served.
                handle.close();
            }
            lock.unlock();
            // Until here the cleaner must not free what the call uses.
            Reference.reachabilityFence(this);
        }
    }

    /**
     * The address of the server ({@code "192.0.2.1:40312"}). This and
     * {@link #peerCertificate()} answer in any thread, in a handler's function
     * too, and also once the connection is closed.
     *
     * @return the address, or null if it cannot be known
     */
    public String peer() {
        return peer;
    }

    /**
     * The certificate the server presented, in DER, to tell servers apart.
     *
     * @return the certificate, or null if it gave none
     */
    public byte[] peerCertificate() {
        return peerCertificate == null ? null : peerCertificate.clone();
    }

    /**
     * The encoding of the last request that was received, or that could not be
     * read: the one its response goes in. Over HTTPS each request chooses it,
     * and it is TTLV before the first; without HTTPS it is that of the
     * listener's options. It answers in any thread, in a handler's function
     * too. From 1.5.0 on: with an older kmipkit_c it is an
     * {@link UnsupportedOperationException}.
     *
     * @return the encoding
     * @throws IllegalStateException if the connection is closed
     */
    public Encoding encoding() {
        int[] number = {-1};
        handle.ifOpen(connection -> number[0] = Native.kmip_connection_encoding(connection));
        if (number[0] < 0) {
            // Closed: this says so.
            handle.get("connection");
        }
        return Encoding.of(number[0]);
    }

    /**
     * Answers what the server sends with {@code handler} until it closes the
     * connection or gives the roles back. With
     * {@link ListenerOptions#handOverUnreadable}, a request over HTTPS that
     * cannot be read ends it with a {@link KmipException} of kind
     * {@link ErrorKind#INVALID_RESPONSE}, unanswered: the connection goes on,
     * {@link #reply} answers it, and this can be called again.
     *
     * @param handler what to answer
     * @return how it ended
     * @throws KmipException if it could not serve; of kind
     *     {@link ErrorKind#CONNECTION}, with {@link KmipException#closedHere()},
     *     if this program closed the connection ({@link #close()}), of kind {@link ErrorKind#TIMEOUT} if a message
     *     took longer than the {@link ListenerOptions#messageTimeout}
     */
    public ServeEnd serve(Handler handler) {
        return with(connection -> handler.serve((structure, how, error) ->
            Native.kmip_connection_serve(connection, structure, how, error)));
    }

    /**
     * Waits for the next request message of the server, for a program that
     * answers them one by one instead of with {@link #serve}: with
     * {@link Kmip#respond(Handler, byte[], java.time.Instant, long, long)} and
     * {@link #reply}. The times and the limits are those of the listener's
     * options. After an exception the connection is of no more use, but for a
     * request that cannot be read with {@link ListenerOptions#handOverUnreadable}:
     * {@link #reply} answers that one. Over HTTPS, one whose head cannot be read,
     * or that is too large, is answered {@code 400 Bad Request} or
     * {@code 413 Content Too Large} before this throws, of kind
     * {@link ErrorKind#HTTP}, and the next call returns null. From 1.5.0
     * on: with an older kmipkit_c it is an
     * {@link UnsupportedOperationException}.
     *
     * @return the message, in TTLV whatever the encoding of the connection;
     *     null if the server closed the connection
     * @throws KmipException as {@link #serve}
     */
    public byte[] receive() {
        return with(connection -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment request = marshal.sized(Structs.KMIP_BUFFER);
                MemorySegment error = marshal.pointer();
                try {
                    KmipException.check(Native.kmip_connection_receive(connection, request, error), error);
                    return Read.buffer(request);
                } finally {
                    Native.kmip_buffer_free(request);
                }
            }
        });
    }

    /**
     * Sends the response to the request {@link #receive} gave. What
     * {@link Kmip.Reply#role()} says is for the program to follow: with
     * {@code CLIENT} the server sends no more. From 1.5.0 on, as
     * {@link #receive}.
     *
     * @param response the message, in TTLV: it is written in the encoding of
     *     the connection
     * @throws KmipException as {@link #serve}
     */
    public void reply(byte[] response) {
        Objects.requireNonNull(response, "response");
        with(connection -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment message = marshal.allocate(Structs.KMIP_BYTES);
                marshal.bytes(message, 0, response);
                MemorySegment error = marshal.pointer();
                KmipException.check(Native.kmip_connection_reply(connection, message, error), error);
                return null;
            }
        });
    }

    private void refuseReentry() {
        if (lock.isHeldByCurrentThread()) {
            throw new IllegalStateException("the connection is serving on this thread: a handler's function "
                + "cannot use the connection it is called for, only close it");
        }
    }

    /**
     * Whether it is closed. From 1.3.0 on.
     *
     * @return whether it is closed
     */
    public boolean isClosed() {
        return closing || handle.isClosed();
    }

    /**
     * Closes the connection. A {@link #serve} in another thread, whatever it
     * waits for, throws a {@link KmipException} of kind
     * {@link ErrorKind#CONNECTION} at once, or as soon as the handler's
     * function it is in returns, and this waits for that. A handler's function
     * may call it for its own connection: then it returns at once, and
     * {@code serve} throws when that function has returned. With a native
     * library older than 1.2.0 it waits until the server closes the
     * connection or the {@link ListenerOptions#timeout} passes. Closing twice
     * does nothing.
     */
    @Override
    public void close() {
        try {
            // Ends the serve in progress, which holds the lock.
            handle.ifOpen(Native::kmip_connection_close);
        } catch (UnsupportedOperationException olderLibrary) {
            // It cannot be ended: wait for it.
        }
        if (lock.isHeldByCurrentThread()) {
            closing = true;
            return;
        }
        lock.lock();
        try {
            handle.close();
        } finally {
            lock.unlock();
        }
    }

    @Override
    public String toString() {
        if (isClosed()) {
            return "Connection[closed]";
        }
        return lock.isHeldByCurrentThread() ? "Connection[serving]" : "Connection[" + peer + "]";
    }
}
