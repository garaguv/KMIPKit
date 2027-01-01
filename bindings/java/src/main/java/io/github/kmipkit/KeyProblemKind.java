package io.github.kmipkit;

/** What is not as it should be after a key was rotated ({@link KeyProblem#kind()}). From 2.0.0 on. */
public enum KeyProblemKind {
    /** The new key has not a name of the one it replaces, or not alone: another program
     * rotated that one first, or the server does not move names. */
    NAME_NOT_MOVED(Abi.KEY_PROBLEM_NAME_NOT_MOVED),

    /** The new key is not <em>Active</em>. */
    NOT_ACTIVE(Abi.KEY_PROBLEM_NOT_ACTIVE),

    /** The <em>Protect Stop Date</em> or the <em>Deactivation Date</em> of the new key has passed. */
    DATES(Abi.KEY_PROBLEM_DATES),

    /** Something could not be read, so it is not known to be right. */
    UNREAD(Abi.KEY_PROBLEM_UNREAD),

    /** The new key is not of the type, the algorithm, the length or the usage of the one it
     * replaces; or it may leave the server, and that one could not; or the server answered
     * with the one to replace. It was not activated. */
    NOT_AS_REPLACED(Abi.KEY_PROBLEM_NOT_AS_REPLACED);

    private final int number;

    KeyProblemKind(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_KEY_PROBLEM_*}).
     *
     * @return the number
     */
    public int number() {
        return number;
    }

    static KeyProblemKind of(int number) {
        for (KeyProblemKind kind : values()) {
            if (kind.number == number) {
                return kind;
            }
        }
        return UNREAD;
    }
}
