package io.github.kmipkit.verify;

/**
 * Why a check stops before passing: the failure of a step, carrying its
 * {@link Outcome}. Steps throw it; the harness catches it and records the
 * outcome. Only the first one counts: a body that catches one to look at it
 * goes on as if nothing had failed (what the C verifier calls forgive()).
 */
public final class Fail extends Exception {
    private static final long serialVersionUID = 1L;

    private final transient Outcome outcome;

    public Fail(Outcome outcome) {
        super(outcome.text(), null, false, false);
        this.outcome = outcome;
    }

    /** Everything was exchanged, and the result is not what it must be. */
    public static Fail wrong(String what) {
        return new Fail(Outcome.wrong(what));
    }

    /** The check cannot be done, and why: no failure. */
    public static Fail notRun(String why) {
        return new Fail(Outcome.notRun(why));
    }

    /**
     * The server refused {@code step} with this Result Reason (0: none) and
     * Result Message (may be null), for the checks that read the response
     * message themselves.
     */
    public static Fail refused(String step, int reason, String message) {
        return new Fail(Outcome.refused(step, reason, message));
    }

    public Outcome outcome() {
        return outcome;
    }

    /** Whether the server refused a request. */
    public boolean wasRefused() {
        return outcome.isRefused();
    }

    /** Whether the library failed, not the server. */
    public boolean wasLibraryError() {
        return outcome.kind() == Outcome.Kind.LIBRARY;
    }

    /** The name of the Result Reason of a refusal; "" if it is not one. */
    public String refusalReason() {
        return outcome.isRefused() ? outcome.reason() : "";
    }

    /** The Result Message of a refusal; "" if it is not one. */
    public String refusalMessage() {
        return outcome.isRefused() ? outcome.message() : "";
    }
}
