package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;

import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;

/**
 * A server that connected to a {@link Listener}, before the TLS handshake
 * ({@link Listener#incoming()}; {@code kmip_incoming} in C). Any thread may
 * make the handshake, not only the one that accepted it. From 1.4.0 on.
 */
public final class Incoming implements AutoCloseable {
    private final Handle handle;
    /** Held while the library reads: it is not freed, nor its handshake made, meanwhile. */
    private final Object reading = new Object();
    private final Listener listener;
    private final String peer;

    Incoming(MemorySegment pointer, Listener listener) {
        this.handle = new Handle(this, pointer, Native::kmip_incoming_free, null);
        this.listener = listener;
        this.peer = Read.ownedText(Native.kmip_incoming_peer(pointer));
        // The cleaner must not free it while it is read here.
        Reference.reachabilityFence(this);
    }

    /**
     * The address of the server ({@code "192.0.2.1:40312"}). It answers also
     * once this is closed.
     *
     * @return the address, or null if it cannot be known
     */
    public String peer() {
        return peer;
    }

    /**
     * The socket of the connection, for an option of it that the listener has
     * no setting for: a file descriptor or, on Windows, a {@code SOCKET}. It is
     * for the system's own {@code setsockopt}, called with
     * {@code java.lang.foreign}: Java has no socket made from a number. It stays
     * the library's: do not close, read nor write it, and do not use it once
     * this is closed or has made the handshake. From 1.6.0 on.
     *
     * @return the number of the socket
     * @throws IllegalStateException if this is closed, or its handshake was made
     */
    public long socket() {
        try {
            return Native.kmip_incoming_socket(handle.get("incoming connection"));
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    /**
     * Reads the next {@code length} bytes of what comes before the TLS
     * handshake: the header by which a balancer tells who connected (the PROXY
     * protocol). It takes that many from the connection, and none beyond. Call
     * it as many times as the header needs, and ask for no byte that is not of
     * it: <strong>one byte too many and the handshake fails</strong>. A length
     * that comes in the header is of whoever sent it: put a bound on it first.
     *
     * <p>The first of these reads starts the time of the handshake
     * ({@link ListenerOptions#handshakeTimeout}), which is for all of them and
     * the handshake together. After an exception of the library the connection
     * is of no use: close it. A {@link #close} in another thread waits for the
     * read. From 1.5.0 on.
     *
     * @param length how many bytes; 0 reads nothing
     * @return the bytes, as many as {@code length}
     * @throws KmipException of kind {@link ErrorKind#TIMEOUT} if they do not
     *     come in time, and {@link ErrorKind#CONNECTION} if the other end
     *     closes the connection before
     * @throws IllegalArgumentException if {@code length} is negative
     * @throws IllegalStateException if this is closed, or its handshake was made
     */
    public byte[] readExactly(int length) {
        Marshal.size(length, "length");
        synchronized (reading) {
            try (Marshal marshal = new Marshal()) {
                MemorySegment data = marshal.arena().allocate(length);
                MemorySegment error = marshal.pointer();
                KmipException.check(
                    Native.kmip_incoming_read_exactly(handle.get("incoming connection"), data, length, error), error);
                return data.toArray(JAVA_BYTE);
            } finally {
                Reference.reachabilityFence(this);
            }
        }
    }

    /**
     * Makes the TLS handshake, within the
     * {@link ListenerOptions#handshakeTimeout handshake timeout} of the
     * listener, which may be closed meanwhile. This is closed from then on,
     * whether it fails or not.
     *
     * @return the connection, to close when done
     * @throws KmipException of kind {@link ErrorKind#TLS} if the server is not
     *     accepted, or not in time
     * @throws IllegalStateException if this is closed, or its handshake was made
     */
    public Connection handshake() {
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.pointer();
            MemorySegment error = marshal.pointer();
            MemorySegment incoming;
            synchronized (reading) {
                incoming = handle.take("incoming connection");
            }
            KmipException.check(Native.kmip_incoming_handshake(incoming, out, error), error);
            return new Connection(out.get(ADDRESS, 0), listener);
        }
    }

    /**
     * Whether this is closed: by {@link #close}, or by its handshake.
     *
     * @return whether it is closed
     */
    public boolean isClosed() {
        return handle.isClosed();
    }

    /** Closes the connection if its handshake was not made; nothing otherwise. */
    @Override
    public void close() {
        synchronized (reading) {
            handle.close();
        }
    }
}
