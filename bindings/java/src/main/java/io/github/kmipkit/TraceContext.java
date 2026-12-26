package io.github.kmipkit;

/**
 * What a trace function that needs what was current where a request was made
 * (the span of the program) implements too, for the requests of an
 * {@link AsyncPool}: their events are told on a thread of the library, where
 * nothing of the program is current. The pool calls {@link #current} where a
 * request is made, keeps what it gives with the request until it is answered,
 * and calls {@link #enter} with it round the trace of each event of that
 * request, and round the end of its future, so that the request a stage of it
 * makes has the same.
 *
 * <p>{@link io.github.kmipkit.telemetry.Telemetry} implements it with the
 * context of OpenTelemetry. A trace function of the program that calls one
 * from inside passes both functions on, or is made with
 * {@code telemetry.andThen(function)}. An event only says which request it is
 * of from {@code kmipkit_c} 1.4.0 on: with an older one the trace runs with
 * nothing current. From 1.4.0 on.
 */
public interface TraceContext {
    /**
     * What is current on this thread. Called by the thread that makes a
     * request.
     *
     * @return it, which {@link #enter} is given
     */
    Object current();

    /**
     * Makes {@code made} current on this thread.
     *
     * @param made what {@link #current} gave
     * @return what ends it, called by this same thread
     */
    Scope enter(Object made);

    /** Ends what {@link TraceContext#enter} began. */
    interface Scope extends AutoCloseable {
        @Override
        void close();
    }
}
