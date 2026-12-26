package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;

/**
 * A server that connected to a {@link Listener}, before the TLS handshake
 * ({@link Listener#incoming()}; {@code kmip_incoming} in C). Any thread may
 * make the handshake, not only the one that accepted it. From 1.4.0 on.
 */
public final class Incoming implements AutoCloseable {
    private final Handle handle;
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
            KmipException.check(
                Native.kmip_incoming_handshake(handle.take("incoming connection"), out, error), error);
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
        handle.close();
    }
}
