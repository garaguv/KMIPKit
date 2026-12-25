package io.github.kmipkit;

import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.util.concurrent.locks.ReentrantLock;

/**
 * A server connected to a {@link Listener} ({@code kmip_connection} in C).
 * One thread at a time uses it; the others wait. {@link #close()} from another
 * thread ends a {@link #serve} under way. A handler's function cannot use or
 * close the connection it is called for ({@link IllegalStateException}), but
 * {@link #peer} and {@link #peerCertificate} answer there too.
 */
public final class Connection implements AutoCloseable {
    private final Handle handle;
    private final ReentrantLock lock = new ReentrantLock();
    private final String peer;
    private final byte[] peerCertificate;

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
     * Answers what the server sends with {@code handler} until it closes the
     * connection or gives the roles back.
     *
     * @param handler what to answer
     * @return how it ended
     * @throws KmipException if it could not serve; of kind
     *     {@link ErrorKind#CONNECTION} if another thread closed the connection
     *     ({@link #close()}), of kind {@link ErrorKind#TIMEOUT} if a message
     *     took longer than the {@link ListenerOptions#messageTimeout}
     */
    public ServeEnd serve(Handler handler) {
        return with(connection -> handler.serve((structure, how, error) ->
            Native.kmip_connection_serve(connection, structure, how, error)));
    }

    private void refuseReentry() {
        if (lock.isHeldByCurrentThread()) {
            throw new IllegalStateException("the connection is serving on this thread: a handler's function "
                + "cannot use or close the connection it is called for");
        }
    }

    /**
     * Whether it is closed. From 1.3.0 on.
     *
     * @return whether it is closed
     */
    public boolean isClosed() {
        return handle.isClosed();
    }

    /**
     * Closes the connection. A {@link #serve} in another thread, whatever it
     * waits for, throws a {@link KmipException} of kind
     * {@link ErrorKind#CONNECTION} at once, or as soon as the handler's
     * function it is in returns, and this waits for that. With a native
     * library older than 1.2.0 it waits until the server closes the
     * connection or the {@link ListenerOptions#timeout} passes. Closing twice
     * does nothing.
     *
     * @throws IllegalStateException if called from a handler's function while
     *     this connection serves
     */
    @Override
    public void close() {
        refuseReentry();
        try {
            // Ends the serve in progress, which holds the lock.
            handle.ifOpen(Native::kmip_connection_close);
        } catch (UnsupportedOperationException olderLibrary) {
            // It cannot be ended: wait for it.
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
        if (handle.isClosed()) {
            return "Connection[closed]";
        }
        return lock.isHeldByCurrentThread() ? "Connection[serving]" : "Connection[" + peer + "]";
    }
}
