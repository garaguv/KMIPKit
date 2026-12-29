package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Why a call failed: where it comes from ({@link #origin()}), what kind of
 * failure it was ({@link #kind()}, the numbered {@code kmip_status} of the C
 * ABI), what happened, what may fix it, its technical detail, and, when the
 * server refused, its <em>Result Status</em>, <em>Result Reason</em> and
 * <em>Result Message</em>.
 *
 * <p>What the library throws is one of two subclasses, so that two
 * {@code catch} blocks tell the origins apart:
 *
 * <pre>{@code
 * try {
 *     client.get(id).send();
 * } catch (KmipServerException refused) {
 *     // The server answered, and refused: act on refused.resultReason().
 * } catch (KmipLibraryException failed) {
 *     // No answer to act on: failed.kind() says what failed.
 * }
 * }</pre>
 *
 * <p>A program that catches {@code KmipException} still catches both. Its
 * message starts with where it comes from: {@code KMIP server: } or
 * {@code KMIPKit: }.
 *
 * <p>A request the server left pending ({@link ErrorKind#PENDING}) is one too:
 * not a failure, but no response yet; {@link #correlationValue()} is what to
 * give to Poll.
 *
 * <p>An answer that arrived and could not be read ({@link ErrorKind#INVALID_RESPONSE})
 * is shown by nothing here but {@link #unreadAnswer()}, and only if the call
 * was told to keep it: it can hold secrets.
 */
public class KmipException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    private final ErrorKind kind;
    private final String hint;
    private final String detail;
    private final int resultStatus;
    private final int resultReason;
    private final String resultMessage;
    private final byte[] correlationValue;
    private boolean nothingWasSent;
    private final boolean connectionFailure;
    private final boolean closedHere;
    private final boolean notInVersion;
    /** Transient: serializing the exception does not carry the answer, which can hold secrets. */
    private final transient UnreadAnswer unreadAnswer;
    private final Encoding unreadEncoding;
    private final ErrorValues values;
    private final LoadProblem[] problems;
    /** Transient: a profile is of the library that is running. */
    private final transient Sent sent;

    /**
     * An error made by a program, with nothing from the library: its message
     * is taken as it is, and {@link #origin()} is that of its kind. The
     * library and this binding throw {@link KmipLibraryException} and
     * {@link KmipServerException}, never this class itself.
     *
     * @param kind what kind of failure it is
     * @param message what happened
     */
    public KmipException(ErrorKind kind, String message) {
        this(kind, message, null);
    }

    /** An error with a hint, the message as it is. */
    KmipException(ErrorKind kind, String message, String hint) {
        super(message);
        this.kind = Objects.requireNonNull(kind, "kind");
        this.hint = hint;
        this.detail = null;
        this.resultStatus = 0;
        this.resultReason = 0;
        this.resultMessage = null;
        this.correlationValue = new byte[0];
        this.nothingWasSent = kind == ErrorKind.INVALID_ARGUMENT || kind == ErrorKind.LISTENER_CLOSED;
        this.connectionFailure = false;
        this.closedHere = false;
        this.notInVersion = false;
        this.unreadAnswer = null;
        this.unreadEncoding = null;
        this.values = null;
        this.problems = new LoadProblem[0];
        this.sent = null;
    }

    /**
     * An error of this binding: what it was given cannot be used
     * ({@link ErrorKind#INVALID_ARGUMENT}), for example. Its message starts
     * with {@code KMIPKit: }, as every message of the library does.
     */
    static KmipLibraryException ofBinding(ErrorKind kind, String message) {
        return ofBinding(kind, message, null);
    }

    /** The same, with a hint. */
    static KmipLibraryException ofBinding(ErrorKind kind, String message, String hint) {
        return new KmipLibraryException(kind, LIBRARY_PREFIX + message, hint);
    }

    /** What the message of every error of the library starts with. */
    static final String LIBRARY_PREFIX = "KMIPKit: ";

    /** And that of every error of the server. */
    private static final String SERVER_PREFIX = "KMIP server: ";

    KmipException(int status, MemorySegment error) {
        super(inJava(status, message(status, error)));
        this.kind = ErrorKind.of(status);
        this.hint = CNames.translate(Read.cText(Native.kmip_error_hint(error)));
        this.detail = Read.cText(Native.kmip_error_detail(error));
        this.resultStatus = Native.kmip_error_result_status(error);
        this.resultReason = Native.kmip_error_result_reason(error);
        this.resultMessage = Read.cText(Native.kmip_error_result_message(error));
        byte[] correlation;
        try (Arena arena = Arena.ofConfined()) {
            correlation = Read.bytes(Native.kmip_error_correlation_value(arena, error), 0);
        }
        this.correlationValue = correlation == null ? new byte[0] : correlation;
        this.nothingWasSent = Native.kmip_error_nothing_was_sent(error);
        this.connectionFailure = Native.kmip_error_is_connection_failure(error);
        this.closedHere = Native.kmip_error_closed_here(error);
        this.notInVersion = Native.kmip_error_is_not_in_version(error);
        this.unreadAnswer = unreadAnswer(error);
        this.unreadEncoding = Native.kmip_error_has_unread_answer(error)
            ? Encoding.of(Native.kmip_error_unread_encoding(error)) : null;
        this.values = ErrorValues.of(error);
        this.problems = LoadProblem.all(error);
        this.sent = Sent.of(error);
    }

    /**
     * A copy of the answer the error kept, or null: the error is freed once
     * the exception is made, and erases its own copy then.
     */
    private static UnreadAnswer unreadAnswer(MemorySegment error) {
        byte[] text = Read.cTextBytes(Native.kmip_error_unread_answer_text(error));
        if (text == null) {
            return null;
        }
        byte[] bytes;
        try (Arena arena = Arena.ofConfined()) {
            bytes = Read.bytes(Native.kmip_error_unread_answer(arena, error), 0);
        }
        return new UnreadAnswer(
            Encoding.of(Native.kmip_error_unread_answer_encoding(error)),
            bytes == null ? new byte[0] : bytes,
            Native.kmip_error_unread_answer_length(error),
            text);
    }

    /**
     * A message of the library with the names of Java. A server's is as it
     * is: the names in it, if any, are in the server's own words.
     */
    private static String inJava(int status, String message) {
        if (status == ErrorKind.INVALID_ARGUMENT.number()) {
            return CNames.argument(message);
        }
        return Native.kmip_status_origin(status) == Abi.ORIGIN_SERVER ? message : CNames.translate(message);
    }

    private static String message(int status, MemorySegment error) {
        String message = Read.cText(Native.kmip_error_message(error));
        if (message != null) {
            return message;
        }
        String name = Read.cText(Native.kmip_status_name(status));
        return (Native.kmip_status_origin(status) == Abi.ORIGIN_SERVER ? SERVER_PREFIX : LIBRARY_PREFIX)
            + (name != null ? name : "status " + status);
    }

    /**
     * The {@code KmipException} inside what a future of an {@link AsyncPool}
     * threw or gave: {@code failure} itself if it is one, or the one it wraps
     * in a {@link java.util.concurrent.CompletionException} ({@code join()},
     * and what {@code exceptionally} and {@code handle} receive from an
     * earlier stage) or an {@link java.util.concurrent.ExecutionException}
     * ({@code get()}), however many of those wrap it. Empty for any other
     * failure, and for a {@code KmipException} that another exception wraps:
     * only the wrappers of futures are looked into.
     *
     * <pre>{@code
     * try {
     *     pool.get(id).send().join();
     * } catch (CompletionException failure) {
     *     KmipException error = KmipException.from(failure).orElseThrow(() -> failure);
     *     System.err.println(error.kind() + ": " + error.getMessage());
     * }
     * }</pre>
     *
     * @param failure what was thrown, or null
     * @return the {@code KmipException}, if that is what failed
     */
    public static Optional<KmipException> from(Throwable failure) {
        Throwable inside = failure;
        // Two may be the cause of each other.
        var seen = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<Throwable, Boolean>());
        while ((inside instanceof java.util.concurrent.CompletionException
            || inside instanceof java.util.concurrent.ExecutionException) && seen.add(inside)) {
            inside = inside.getCause();
        }
        return inside instanceof KmipException error ? Optional.of(error) : Optional.empty();
    }

    /**
     * The exception for an error the library lent (the one a completion
     * function receives): read, not freed.
     */
    static KmipException lent(int status, MemorySegment error) {
        return of(status, error);
    }

    /** The exception of an error the library only lends, which is not freed. */
    static KmipException lent(MemorySegment error) {
        return of(Native.kmip_error_status(error), error);
    }

    /** The exception of the origin of the status, read from the error. */
    private static KmipException of(int status, MemorySegment error) {
        return Native.kmip_status_origin(status) == Abi.ORIGIN_SERVER
            ? new KmipServerException(status, error)
            : new KmipLibraryException(status, error);
    }

    /**
     * Throws the error of a call that returned {@code status}, whose details
     * are where {@code slot} points, and frees them. Does nothing if the call
     * worked.
     */
    static void check(int status, MemorySegment slot) {
        if (status == 0) {
            return;
        }
        MemorySegment error = slot.get(ADDRESS, 0);
        try {
            throw of(status, error);
        } finally {
            Native.kmip_error_free(error);
        }
    }

    /**
     * What kind of failure it was.
     *
     * @return the kind
     */
    public ErrorKind kind() {
        return kind;
    }

    /**
     * Where it comes from: the server, whose KMIP answer is not a success, or
     * the library, with no KMIP answer to act on.
     *
     * @return the origin
     */
    public Origin origin() {
        return Origin.of(kind);
    }

    /**
     * Whether the server answered, and its answer is not a success.
     *
     * @return whether the origin is the server
     */
    public boolean isServer() {
        return origin() == Origin.SERVER;
    }

    /**
     * Whether there was no KMIP answer to act on: the library's error.
     *
     * @return whether the origin is the library
     */
    public boolean isLibrary() {
        return origin() == Origin.LIBRARY;
    }

    /**
     * The technical detail, apart from the message: what OpenSSL or the
     * operating system said, where in the server's answer the library could
     * not read it. Null if there is none. Never a secret.
     *
     * @return the detail, or null
     */
    public String detail() {
        return detail;
    }

    /**
     * The {@code kmip_status} the call returned: {@code kind().number()}.
     *
     * @return the status
     */
    public int status() {
        return kind.number();
    }

    /**
     * The name of the status ({@code "SERVER"}, {@code "TIMEOUT"}...).
     *
     * @return the name
     */
    public String statusName() {
        String name = Read.cText(Native.kmip_status_name(kind.number()));
        return name != null ? name : kind.name();
    }

    /**
     * What may fix it, or null if the library has nothing to add.
     *
     * @return the hint, or null
     */
    public String hint() {
        return hint;
    }

    /**
     * The <em>Result Status</em> of the server's answer, or 0 if the error is
     * not the server's ({@link io.github.kmipkit.spec.ResultStatus}).
     *
     * @return the result status, or 0
     */
    public int resultStatus() {
        return resultStatus;
    }

    /**
     * The <em>Result Reason</em> of the server's answer, or 0 if there is none
     * ({@link io.github.kmipkit.spec.ResultReason}).
     *
     * @return the result reason, or 0
     */
    public int resultReason() {
        return resultReason;
    }

    /**
     * The <em>Result Message</em> of the server's answer, or null.
     *
     * @return the result message, or null
     */
    public String resultMessage() {
        return resultMessage;
    }

    /**
     * The <em>Asynchronous Correlation Value</em> of an operation the server left
     * pending ({@link ErrorKind#PENDING}): what to give to Poll. Empty otherwise.
     *
     * @return a copy of the value
     */
    public byte[] correlationValue() {
        return correlationValue.clone();
    }

    /**
     * Whether it is certain that the server received nothing: the request can
     * be sent again without doing anything twice.
     *
     * @return whether nothing was sent
     */
    public boolean nothingWasSent() {
        return nothingWasSent;
    }

    /**
     * Says that the call this error ends had sent other requests before, so
     * that {@link #nothingWasSent()} is false. For kmipkit-agility: it is not
     * an API for programs and may change in any release.
     */
    public final void setLaterRequest() {
        nothingWasSent = false;
    }

    /**
     * Whether the connection is what failed (and connecting again may help).
     *
     * @return whether the connection failed
     */
    public boolean isConnectionFailure() {
        return connectionFailure;
    }

    /**
     * Whether the {@link Connection} of a listener ended because this program
     * closed it ({@link Connection#close()}), and not because it was lost: the
     * end that was asked for. From 1.5.0 on.
     *
     * @return whether the program closed it
     */
    public boolean closedHere() {
        return closedHere;
    }

    /**
     * Whether the library refused the request because something it uses does
     * not exist in the version of KMIP the connection speaks.
     *
     * @return whether it is not in the version
     */
    public boolean isNotInVersion() {
        return notInVersion;
    }

    /**
     * What the error knows as values, apart from its text: the identifiers
     * of an answer about another object, the versions the server offered,
     * where a profile is wrong... From 1.4.0 on.
     *
     * @return the values; empty if the failure has none of them
     */
    public Optional<ErrorValues> values() {
        return Optional.ofNullable(values);
    }

    /**
     * All that is wrong in the file of a vendor that was refused ({@link
     * Kmip#loadVendor}, {@link Kmip#validateVendor}), in the order of the file;
     * of a profile that was, the first thing only. From 1.6.0 on.
     *
     * @return the problems; empty for any other failure
     */
    public List<LoadProblem> problems() {
        return List.of(problems);
    }

    /**
     * How the request that the server refused was written: its operation, the
     * encoding, the settings in use and the profile. From 1.6.0 on.
     *
     * @return how; empty if the server did not refuse it, if this library did
     *     not write it, and in an exception that was serialized
     */
    public Optional<Sent> sent() {
        return Optional.ofNullable(sent);
    }

    /**
     * The start of an answer that arrived whole and could not be read
     * ({@link ErrorKind#INVALID_RESPONSE}: TTLV that is not valid, JSON or
     * XML that is not KMIP), exactly as the server sent it. Only if the call
     * was told to keep it ({@link ClientOptions#keepUnreadAnswer},
     * {@link Call#keepUnreadAnswer}, {@link Batch#keepUnreadAnswer}); empty
     * otherwise, and in an exception that was serialized.
     *
     * <p>It can hold secrets (keys, passwords, plaintext): for diagnosing a
     * server, never for a log others read. The message, the hint and
     * {@link #toString()} never show it.
     *
     * @return the answer, or empty
     */
    public Optional<UnreadAnswer> unreadAnswer() {
        return Optional.ofNullable(unreadAnswer);
    }

    /**
     * The encoding that an answer that could not be read arrived in, kept
     * ({@link #unreadAnswer()}) or not. From 1.6.0 on.
     *
     * @return the encoding; empty for any other failure
     */
    public Optional<Encoding> unreadEncoding() {
        return Optional.ofNullable(unreadEncoding);
    }

    /**
     * The class, the kind and the message, and the hint if there is one:
     * {@code KmipServerException[SERVER]: KMIP server: Get refused ...}. Never
     * the answer that could not be read.
     */
    @Override
    public String toString() {
        String text = getClass().getSimpleName() + "[" + kind + "]: " + getMessage();
        return hint == null ? text : text + " (hint: " + hint + ")";
    }
}
