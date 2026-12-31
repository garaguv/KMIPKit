package io.github.kmipkit;

import java.lang.foreign.MemorySegment;
import java.lang.ref.Cleaner;
import java.util.function.Consumer;

/**
 * An object of the library a Java object owns (a client, a pool, a batch):
 * freed once, by {@code close()}, or by the garbage collector's cleaner if the
 * Java object is lost without being closed.
 *
 * <p>The cleaner is the safety net, not the way: a connection left to it stays
 * open until the collector runs, which may be never.
 */
final class Handle {
    static final Cleaner CLEANER = Cleaner.create();

    /**
     * What the cleaner runs. It must not refer to the owner, or the owner
     * would never become unreachable; it may refer to what must outlive it
     * (the pool a client was lent by).
     */
    private static final class State implements Runnable {
        private final Consumer<MemorySegment> free;
        @SuppressWarnings("unused")
        private final Object keepAlive;
        private final Object freeing = new Object();
        private MemorySegment pointer;

        State(MemorySegment pointer, Consumer<MemorySegment> free, Object keepAlive) {
            this.pointer = pointer;
            this.free = free;
            this.keepAlive = keepAlive;
        }

        /** Freeing may wait for a function that asks for the pointer: that one is told that there is none. */
        @Override
        public void run() {
            synchronized (freeing) {
                MemorySegment freed = take();
                if (freed != null) {
                    free.accept(freed);
                }
            }
        }

        synchronized MemorySegment take() {
            MemorySegment taken = pointer;
            pointer = null;
            return taken;
        }

        synchronized MemorySegment pointer() {
            return pointer;
        }

        synchronized void with(Consumer<MemorySegment> body) {
            if (pointer != null) {
                body.accept(pointer);
            }
        }
    }

    /** Closes {@code closed}, which may wait, on a thread that does not hold the end of the program. */
    static void closeLater(AutoCloseable closed) {
        Thread thread = new Thread(() -> {
            try {
                closed.close();
            } catch (Exception impossible) {
                throw new IllegalStateException(impossible);
            }
        }, "kmipkit-close");
        thread.setDaemon(true);
        thread.start();
    }

    private final State state;
    private final Cleaner.Cleanable cleanable;

    /**
     * {@code pointer}, which {@code free} frees, owned by {@code owner}.
     * {@code keepAlive} (may be null) stays reachable until it is freed.
     */
    Handle(Object owner, MemorySegment pointer, Consumer<MemorySegment> free, Object keepAlive) {
        this.state = new State(pointer, free, keepAlive);
        this.cleanable = CLEANER.register(owner, state);
    }

    /** The pointer; fails if it was freed. */
    MemorySegment get(String what) {
        MemorySegment pointer = state.pointer();
        if (pointer == null) {
            throw new IllegalStateException("the " + what + " is closed");
        }
        return pointer;
    }

    /** The pointer, which is of whoever takes it from now on; fails if it was freed or taken. */
    MemorySegment take(String what) {
        MemorySegment pointer = state.take();
        if (pointer == null) {
            throw new IllegalStateException("the " + what + " is closed");
        }
        cleanable.clean();
        return pointer;
    }

    /**
     * Runs {@code body}, which must be quick, with the pointer, which is not
     * freed meanwhile; does nothing if it was freed.
     */
    void ifOpen(Consumer<MemorySegment> body) {
        state.with(body);
    }

    boolean isClosed() {
        return state.pointer() == null;
    }

    /** Frees it now, if it was not already; if another thread is freeing it, waits for that. */
    void close() {
        state.run();
        cleanable.clean();
    }
}
