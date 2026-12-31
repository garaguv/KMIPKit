package io.github.kmipkit.agility;

import io.github.kmipkit.Id;
import io.github.kmipkit.Left;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.util.ArrayList;
import java.util.List;

/**
 * What went wrong in a call of kmipkit-agility: its status (the numbers of
 * {@code kmipkit_agility.h}: {@link #INVALID_POLICY}, {@link #REFUSED}...),
 * and for a policy that cannot be read, where in its text.
 */
public final class AgilityException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    /** A server profile that does not exist, or a setting that cannot be used. */
    public static final int CONFIGURATION = 1;
    /**
     * A request that cannot be made in the KMIP version asked for, such as
     * a recipe's attribute that version does not have.
     */
    public static final int INVALID_REQUEST = 5;
    /** The guard refused: no policy in force has the recipe, or its policy is deprecated. */
    public static final int REFUSED = 14;
    /** An argument that cannot be used. */
    public static final int INVALID_ARGUMENT = 100;
    /** What the library, or this package, did not expect, such as an answer of a newer library. */
    public static final int INTERNAL = 101;
    /** A policy that cannot be read or is not valid. */
    public static final int INVALID_POLICY = 120;
    /** A file that cannot be read or written. */
    public static final int IO = 121;
    /**
     * A key that cannot be read, or a signature that cannot be made. A signed
     * policy whose signature is missing, of a key not trusted, or wrong is
     * {@link #INVALID_POLICY}.
     */
    public static final int SIGNATURE = 122;
    /** A store's source could not give its policies the first time. */
    public static final int UNAVAILABLE = 123;
    /**
     * {@link Admin#deprecate} or {@link Admin#restore} could not write the new
     * version, or {@link Admin#checkWithServer} has no answers.
     */
    public static final int FAILED = 124;
    /**
     * No <em>Active</em> key has the name; if a <em>Pre-Active</em> one has,
     * the message has its identifier.
     */
    public static final int NOT_FOUND = 125;
    /**
     * More than one <em>Active</em> key has the name; or, in {@link Guard#keyOrCreate}, more than one object
     * and none is <em>Active</em>. {@link #several()} has them.
     */
    public static final int SEVERAL = 126;
    /**
     * The key is not what the recipe says (from 1.6.0 on, <em>Sensitive</em> and
     * not <em>Extractable</em> too), or its mark names another recipe.
     */
    public static final int NOT_AS_RECIPE = 127;
    /** The server did not say something that has to be known, or says what cannot be. */
    public static final int NOT_KNOWN = 128;
    /** The new key could not protect data, for the dates it takes from the old one. */
    public static final int EXPIRED = 129;
    /** The failure of a request, told to the library, ends the task: that failure is thrown. */
    static final int SENDING = 130;
    /** There are keys of a migration that did not end: {@link #unfinished()} says which. */
    public static final int UNFINISHED = 131;
    /**
     * The server does not re-encrypt without giving the plaintext to the
     * program, which did not allow it
     * ({@link ReencryptOptions#throughTheClient(boolean)}).
     */
    public static final int PLAINTEXT_NEEDED = 132;
    /**
     * What the server encrypted again is not the data, or cannot be
     * decrypted: keep the old data.
     */
    public static final int WRONG_DATA = 133;
    /** The two signatures are not what was asked for: {@link #checks()} says what each is. */
    public static final int NOT_VERIFIED = 134;
    /**
     * {@link Guard#keyOrCreate} stopped after its <em>Create</em>, which was done or may have been:
     * {@link #left()} says what is in the server, {@link #during()} what did not go well, and
     * {@link #mayRepeat()} whether to make the call again; the cause is the exception of the request that
     * failed, if it is one. From 2.0.0 on.
     */
    public static final int INTERRUPTED = 135;

    /** The status. */
    private final int status;
    /** The line of the problem in the policy, from 1; 0 if none. */
    private final long line;
    /** Its column, from 1; 0 if none. */
    private final long column;
    /** The key of the policy it is in ({@code rules[2].allow}), or "". */
    private final String key;
    /** The keys, with UNFINISHED; or null. */
    private Unfinished unfinished;
    /** What each signature is, if they were looked at; or null. */
    private SignatureCheck[] checks;
    /** The objects with the name, with SEVERAL. */
    private Id[] several = {};
    /** The operation that did not go well, with INTERRUPTED; 0 if none. */
    private int during;
    /** Whether the same call can be made again. */
    private boolean mayRepeat;
    /** What the call made and is in the server, or may be. */
    private Left[] left = {};
    /** Which of the failures told to a task is its reason, 1 being the last; 0: none. */
    private long reason;

    AgilityException(int status, String message, long line, long column, String key) {
        super(message);
        this.status = status;
        this.line = line;
        this.column = column;
        this.key = key == null ? "" : key;
    }

    /** The exception of {@code error} (a kmip_agility_error, then freed). */
    static AgilityException from(int status, MemorySegment error) {
        if (error.equals(MemorySegment.NULL)) {
            return new AgilityException(status, "kmipkit-agility: status " + status, 0, 0, "");
        }
        try {
            AgilityException told = new AgilityException(
                status,
                Native.text((MemorySegment) Native.get(Native.ERROR_MESSAGE, error)),
                (long) Native.get(Native.ERROR_LINE, error),
                (long) Native.get(Native.ERROR_COLUMN, error),
                Native.text((MemorySegment) Native.get(Native.ERROR_KEY, error)));
            if (status == UNFINISHED) {
                told.unfinished = new Unfinished(
                    Native.id((MemorySegment) Native.get(Native.ERROR_NAMED, error)),
                    keys(Native.ERROR_REPLACED, error), keys(Native.ERROR_WAITING, error));
            }
            told.several = keys(Native.ERROR_SEVERAL, error).toArray(new Id[0]);
            told.during = (int) Native.get(Native.ERROR_DURING, error);
            told.mayRepeat = (boolean) Native.get(Native.ERROR_MAY_REPEAT, error);
            told.reason = (long) Native.get(Native.ERROR_CAUSE, error);
            told.left = left(error).toArray(new Left[0]);
            int one = (int) Native.get(Native.ERROR_CHECK, error, 0L);
            int other = (int) Native.get(Native.ERROR_CHECK, error, 1L);
            if (one != 0 || other != 0) {
                told.checks = new SignatureCheck[] {
                    SignatureCheck.of(one, why(error, 0)), SignatureCheck.of(other, why(error, 1))};
            }
            return told;
        } finally {
            Native.run(Native.ERROR_FREE, error);
        }
    }

    /** The identifiers {@code function} gives of {@code error}, up to its NULL. */
    private static List<Id> keys(MethodHandle function, MemorySegment error) {
        List<Id> keys = new ArrayList<>();
        for (long index = 0;; index++) {
            Id key = Native.id((MemorySegment) Native.get(function, error, index));
            if (key == null) {
                return List.copyOf(keys);
            }
            keys.add(key);
        }
    }

    private static List<Left> left(MemorySegment error) {
        List<Left> left = new ArrayList<>();
        for (long index = 0;; index++) {
            MemorySegment its = (MemorySegment) Native.get(Native.ERROR_LEFT, error, index);
            if (its.equals(MemorySegment.NULL)) {
                return left;
            }
            left.add(Native.left(its));
        }
    }

    /** Which of the failures told to a task is its reason, 1 being the last; 0: none. */
    long reason() {
        return reason;
    }

    private static String why(MemorySegment error, long index) {
        return Native.text((MemorySegment) Native.get(Native.ERROR_CHECK_WHY, error, index));
    }

    /**
     * The status: one of the constants of this class, or another of the
     * core's.
     *
     * @return the status
     */
    public int status() {
        return status;
    }

    /**
     * For a policy that cannot be read, the line of the problem, from 1.
     *
     * @return the line, or 0
     */
    public long line() {
        return line;
    }

    /**
     * Its column, from 1.
     *
     * @return the column, or 0
     */
    public long column() {
        return column;
    }

    /**
     * The key of the policy the problem is in ({@code rules[2].allow}).
     *
     * @return the key, or ""
     */
    public String key() {
        return key;
    }

    /**
     * The keys of the migration that did not end.
     *
     * @return the keys, or null if the status is not {@link #UNFINISHED}
     */
    public Unfinished unfinished() {
        return unfinished;
    }

    /**
     * What each of the two signatures is, with {@link #NOT_VERIFIED}.
     *
     * @return the two, in their order, or null if they were not looked at:
     *     one key, or one signature, twice, or two keys of the same
     *     algorithm and length
     */
    public List<SignatureCheck> checks() {
        return checks == null ? null : List.of(checks);
    }

    /**
     * The objects that have the name, with {@link #SEVERAL}. From 2.0.0 on.
     *
     * @return their identifiers; empty with any other status
     */
    public List<Id> several() {
        return List.of(several);
    }

    /**
     * The operation that did not go well, with {@link #INTERRUPTED}. From 2.0.0 on.
     *
     * @return the operation ({@link io.github.kmipkit.spec.Operation}), or null
     */
    public Integer during() {
        return during == 0 ? null : during;
    }

    /**
     * Whether to make the same call again can make nothing twice, with {@link #INTERRUPTED}. From 2.0.0 on.
     *
     * @return whether it can be made again
     */
    public boolean mayRepeat() {
        return mayRepeat;
    }

    /**
     * What the call made and is in the server, or may be: with {@link #INTERRUPTED}, and with {@link #SEVERAL}
     * if {@link Guard#keyOrCreate} made one of the keys. From 2.0.0 on.
     *
     * @return what is left; empty if nothing
     */
    public List<Left> left() {
        return List.of(left);
    }
}
