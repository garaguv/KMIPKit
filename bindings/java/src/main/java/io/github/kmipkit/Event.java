package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

import java.lang.foreign.MemorySegment;

/**
 * What a client does, told to its trace function ({@link ClientOptions#trace}):
 * every request and response, as text for a person with the secrets masked,
 * and every reconnection, retry and failure (docs/diagnostics.md).
 *
 * @param kind what happened
 * @param text the event as text for a log: its first line says what happened;
 *     for a request or a response the message follows on the next lines, and
 *     for a failure its hint on a line of its own
 * @param message the message sent or received, as text for a person, secrets
 *     masked ({@link EventKind#REQUEST}, {@link EventKind#RESPONSE}); null otherwise
 * @param elapsedMicros how long the server took ({@link EventKind#RESPONSE})
 * @param host where it connects again ({@link EventKind#RECONNECTING}), or null
 * @param port where it connects again
 * @param attempt which attempt this is ({@link EventKind#RETRYING})
 * @param attempts how many attempts there may be
 * @param error the error ({@link EventKind#RETRYING}, {@link EventKind#FAILED}), or null
 * @param hint what may fix it ({@link EventKind#FAILED}), or null
 * @param operation the operation of the call as KMIP names it, {@code Batch}
 *     for a batch, {@code Message} for one already encoded ({@link EventKind#CALL}), or null; from 1.2.0 on
 * @param durationMicros how long the whole call took ({@link EventKind#CALL}),
 *     or how long it waited for a connection ({@link EventKind#POOL_WAITED});
 *     from 1.2.0 on
 * @param errorKind the kind of error the call failed with, or null if it
 *     succeeded ({@link EventKind#CALL}); from 1.2.0 on
 * @param resultReason the server's Result Reason as KMIP names it
 *     ({@code Item Not Found}), or null ({@link EventKind#CALL}); from 1.2.0 on
 * @param nothingWasSent of a call that was cancelled ({@link EventKind#CALL},
 *     with {@link ErrorKind#CANCELLED}), whether it is certain that nothing of
 *     it was sent: false if the server may have done it. In every other event
 *     it is false, and says nothing. From 1.6.0 on
 */
@SuppressWarnings("restricted")
public record Event(
        EventKind kind,
        String text,
        String message,
        long elapsedMicros,
        String host,
        int port,
        int attempt,
        int attempts,
        String error,
        String hint,
        String operation,
        long durationMicros,
        ErrorKind errorKind,
        String resultReason,
        boolean nothingWasSent) {

    private static final long KIND = Layouts.offset(Structs.KMIP_EVENT, "kind");
    private static final long TEXT = Layouts.offset(Structs.KMIP_EVENT, "text");
    private static final long MESSAGE = Layouts.offset(Structs.KMIP_EVENT, "message");
    private static final long ELAPSED = Layouts.offset(Structs.KMIP_EVENT, "elapsed_us");
    private static final long HOST = Layouts.offset(Structs.KMIP_EVENT, "host");
    private static final long PORT = Layouts.offset(Structs.KMIP_EVENT, "port");
    private static final long ATTEMPT = Layouts.offset(Structs.KMIP_EVENT, "attempt");
    private static final long ATTEMPTS = Layouts.offset(Structs.KMIP_EVENT, "attempts");
    private static final long ERROR = Layouts.offset(Structs.KMIP_EVENT, "error");
    private static final long HINT = Layouts.offset(Structs.KMIP_EVENT, "hint");
    private static final long SIZE = Layouts.offset(Structs.KMIP_EVENT, "size");
    private static final long OPERATION = Layouts.offset(Structs.KMIP_EVENT, "operation");
    private static final long DURATION = Layouts.offset(Structs.KMIP_EVENT, "duration_us");
    private static final long ERROR_KIND = Layouts.offset(Structs.KMIP_EVENT, "error_kind");
    private static final long RESULT_REASON = Layouts.offset(Structs.KMIP_EVENT, "result_reason");
    private static final long NOTHING_WAS_SENT = Layouts.offset(Structs.KMIP_EVENT, "nothing_was_sent");
    private static final long CALL_USER = Layouts.offset(Structs.KMIP_EVENT, "call_user");

    /**
     * An event with the fields it had before 1.2.0: those of a call are null or 0.
     *
     * @param kind what happened
     * @param text the event as text
     * @param message the message sent or received
     * @param elapsedMicros how long the server took
     * @param host where it connects again
     * @param port where it connects again
     * @param attempt which attempt this is
     * @param attempts how many attempts there may be
     * @param error the error
     * @param hint what may fix it
     */
    public Event(EventKind kind, String text, String message, long elapsedMicros, String host,
            int port, int attempt, int attempts, String error, String hint) {
        this(kind, text, message, elapsedMicros, host, port, attempt, attempts, error, hint,
            null, 0, null, null);
    }

    /**
     * An event with the fields it had before 1.6.0: {@link #nothingWasSent} is false.
     *
     * @param kind what happened
     * @param text the event as text
     * @param message the message sent or received
     * @param elapsedMicros how long the server took
     * @param host where it connects again
     * @param port where it connects again
     * @param attempt which attempt this is
     * @param attempts how many attempts there may be
     * @param error the error
     * @param hint what may fix it
     * @param operation the operation of the call
     * @param durationMicros how long the call took, or waited
     * @param errorKind the kind of error the call failed with
     * @param resultReason the server's Result Reason
     */
    public Event(EventKind kind, String text, String message, long elapsedMicros, String host,
            int port, int attempt, int attempts, String error, String hint, String operation,
            long durationMicros, ErrorKind errorKind, String resultReason) {
        this(kind, text, message, elapsedMicros, host, port, attempt, attempts, error, hint,
            operation, durationMicros, errorKind, resultReason, false);
    }

    /** The kind; one this binding does not know is {@link EventKind#OTHER}, not lost. */
    static EventKind kind(int number) {
        for (EventKind kind : EventKind.values()) {
            if (kind.number() == number && kind != EventKind.OTHER) {
                return kind;
            }
        }
        return EventKind.OTHER;
    }

    static Event read(MemorySegment pointer) {
        MemorySegment event = pointer.reinterpret(Structs.KMIP_EVENT.byteSize());
        int errorKind = event.get(JAVA_INT, ERROR_KIND);
        // Only the hint, which ends the text, is the library's words alone: the
        // rest may be the server's, and is left as it is.
        String text = Read.cText(event.get(ADDRESS, TEXT));
        String hint = Read.cText(event.get(ADDRESS, HINT));
        String hintInJava = CNames.translate(hint);
        if (text != null && hint != null && text.endsWith(hint)) {
            text = text.substring(0, text.length() - hint.length()) + hintInJava;
        }
        return new Event(
            kind(event.get(JAVA_INT, KIND)),
            text,
            Read.cText(event.get(ADDRESS, MESSAGE)),
            event.get(JAVA_LONG, ELAPSED),
            Read.cText(event.get(ADDRESS, HOST)),
            Short.toUnsignedInt(event.get(JAVA_SHORT, PORT)),
            event.get(JAVA_INT, ATTEMPT),
            event.get(JAVA_INT, ATTEMPTS),
            Read.cText(event.get(ADDRESS, ERROR)),
            hintInJava,
            Read.cText(event.get(ADDRESS, OPERATION)),
            event.get(JAVA_LONG, DURATION),
            errorKind == 0 ? null : ErrorKind.of(errorKind),
            Read.cText(event.get(ADDRESS, RESULT_REASON)),
            event.get(JAVA_BOOLEAN, NOTHING_WAS_SENT));
    }

    /** The {@code user} of the request of an asynchronous pool the event is of; 0 if none is said. */
    static long request(MemorySegment pointer) {
        return pointer.reinterpret(Structs.KMIP_EVENT.byteSize()).get(ADDRESS, CALL_USER).address();
    }

    /** The event as text for a log: {@link #text()}. */
    @Override
    public String toString() {
        return text;
    }
}
