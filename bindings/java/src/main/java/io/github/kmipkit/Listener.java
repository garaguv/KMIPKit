package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.Function;

/**
 * Where servers connect to a client to send it KMIP's server-to-client
 * requests ({@code kmip_listener} in C): each server that connects is a
 * {@link Connection} to {@link Connection#serve serve} with a {@link Handler}.
 *
 * <p>It can be used by several threads at once: one accepting while others
 * serve what it accepted. {@link #accept()} waits for the
 * {@link ListenerOptions#acceptTimeout accept timeout} (5 minutes unless
 * told otherwise) and then throws a {@link KmipException} of kind
 * {@link ErrorKind#TIMEOUT}: nothing is wrong, and a loop that serves
 * accepts again. So it does after one of kind {@link ErrorKind#TLS}: who
 * connected is not accepted, or did not finish its handshake in time, which
 * anybody who reaches the port can cause, and the listener is still usable.
 * {@link #close()}, from any thread, interrupts an accept
 * that waits within a few milliseconds: it throws a {@link KmipException} of
 * kind {@link ErrorKind#LISTENER_CLOSED}, and so does every accept after it,
 * which is where such a loop ends. What fails in {@link Connection#serve} is
 * that connection, not the listener. So a loop that serves handles them all:
 *
 * <pre>{@code
 * try (Listener listener = Listener.bind(options)) {
 *     while (true) {
 *         Connection connection;
 *         try {
 *             connection = listener.accept();
 *         } catch (KmipException e) {
 *             if (e.kind() == ErrorKind.TIMEOUT) {
 *                 continue; // nobody connected in the accept timeout: accept again
 *             }
 *             if (e.kind() == ErrorKind.TLS) {
 *                 System.err.println("not accepted: " + e.getMessage());
 *                 continue; // of that connection: the listener goes on
 *             }
 *             if (e.kind() == ErrorKind.LISTENER_CLOSED) {
 *                 break; // another thread closed it: the end
 *             }
 *             throw e;
 *         }
 *         try (connection) {
 *             connection.serve(handler);
 *         } catch (KmipException e) {
 *             System.err.println("a connection failed: " + e.getMessage());
 *         }
 *     }
 * }
 * }</pre>
 *
 * <p>The servers whose handshake was under way when the listener is closed are
 * closed. {@link Thread#interrupt()} does not interrupt {@link #accept()}, which
 * waits in native code: {@link #close()} is the way.
 */
public final class Listener implements AutoCloseable {
    private final Handle handle;
    /** Accepting shares the listener; closing it does not. */
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();

    private final int port;
    private final String address;

    private Listener(MemorySegment pointer) {
        this.port = Short.toUnsignedInt(Native.kmip_listener_port(pointer));
        this.address = Read.ownedText(Native.kmip_listener_address(pointer));
        this.handle = new Handle(this, pointer, Native::kmip_listener_free, null);
    }

    /**
     * Starts listening.
     *
     * @param options where and how
     * @return the listener
     * @throws KmipException if it cannot listen there
     */
    public static Listener bind(ListenerOptions options) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_listener_bind(options.write(marshal), out, error), error);
            return new Listener(out.get(ADDRESS, 0));
        }
    }

    /**
     * The port it listens at (useful when the address asked for port 0), also
     * after it is closed.
     *
     * @return the port, or 0 if it cannot be known
     */
    public int port() {
        return port;
    }

    /**
     * The whole address it listens at ({@code "127.0.0.1:5697"}), with the
     * port the system chose if the options asked for port 0, also after it is
     * closed. From 1.4.0 on.
     *
     * @return the address, or null if it cannot be known
     */
    public String address() {
        return address;
    }

    private <T> T shared(Function<MemorySegment, T> body) {
        lock.readLock().lock();
        try {
            return body.apply(handle.get("listener"));
        } finally {
            lock.readLock().unlock();
            // Until here the cleaner must not free what the call uses.
            Reference.reachabilityFence(this);
        }
    }

    /**
     * Waits for a server to connect and does the TLS handshake with it. The
     * handshakes of several go on beside each other, and the first that ends is
     * the one given: a server that connects and says nothing holds no other (from
     * 1.6.0 on).
     *
     * @return the connection, to close when done
     * @throws KmipException of kind {@link ErrorKind#TLS} if a server is not
     *     accepted, or does not finish its handshake within the
     *     {@link ListenerOptions#handshakeTimeout handshake timeout}, after which
     *     the listener is still usable: accept again; of kind
     *     {@link ErrorKind#TIMEOUT} if no server connected within the
     *     {@link ListenerOptions#acceptTimeout accept timeout} (5 minutes by
     *     default), after which the listener is still usable: accept again;
     *     of kind {@link ErrorKind#LISTENER_CLOSED} once the listener is
     *     closed, before or while this waits (the end of accepting)
     */
    public Connection accept() {
        return next(Native::kmip_listener_accept, pointer -> new Connection(pointer, this));
    }

    /**
     * Waits for a server to connect, as {@link #accept()} does, and gives it
     * before the TLS handshake: look at who connected
     * ({@link Incoming#peer()}) and make the handshake
     * ({@link Incoming#handshake()}) in a thread of the connection's own. From
     * 1.4.0 on.
     *
     * @return the server that connected, to close if its handshake is not made
     * @throws KmipException as {@link #accept()}, but for the handshake
     */
    public Incoming incoming() {
        return next(Native::kmip_listener_incoming, pointer -> new Incoming(pointer, this));
    }

    private interface Accept {
        int call(MemorySegment listener, MemorySegment out, MemorySegment error);
    }

    private <T> T next(Accept accept, Function<MemorySegment, T> made) {
        lock.readLock().lock();
        try {
            if (handle.isClosed()) {
                throw closed();
            }
            try (Marshal marshal = new Marshal()) {
                MemorySegment out = marshal.pointer();
                MemorySegment error = marshal.pointer();
                KmipException.check(accept.call(handle.get("listener"), out, error), error);
                return made.apply(out.get(ADDRESS, 0));
            }
        } finally {
            lock.readLock().unlock();
            // Until here the cleaner must not free what the call uses.
            Reference.reachabilityFence(this);
        }
    }

    /** What an accept on a closed listener throws, as the library says it. */
    private static KmipException closed() {
        return KmipException.ofBinding(ErrorKind.LISTENER_CLOSED, "the listener was closed",
            "the listener was closed (Listener.close()): stop accepting. To accept again, bind a new listener.");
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
     * Stops listening: an {@link #accept()} that waits, in any thread, is
     * interrupted within a few milliseconds (it throws a
     * {@link KmipException} of kind {@link ErrorKind#LISTENER_CLOSED}), this
     * waits for it to return, and the port is released. Every accept after
     * it throws the same. The connections already accepted are not touched.
     * Closing twice does nothing.
     *
     * @throws IllegalStateException if this thread is in {@link #accept()}
     */
    @Override
    public void close() {
        if (lock.getReadHoldCount() > 0) {
            throw new IllegalStateException("this thread is accepting on the listener: it cannot close it");
        }
        // Interrupts the accepts in progress, which hold the read lock...
        lock.readLock().lock();
        try {
            if (!handle.isClosed()) {
                Native.kmip_listener_close(handle.get("listener"));
            }
        } finally {
            lock.readLock().unlock();
        }
        // ...so that the write lock, which waits for them, is soon had.
        lock.writeLock().lock();
        try {
            handle.close();
        } finally {
            lock.writeLock().unlock();
            Reference.reachabilityFence(this);
        }
    }

    @Override
    public String toString() {
        try {
            return handle.isClosed() ? "Listener[closed]" : "Listener[port=" + port + "]";
        } catch (IllegalStateException closedMeanwhile) {
            return "Listener[closed]";
        }
    }
}
