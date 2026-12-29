package io.github.kmipkit.agility;

/**
 * What happened to a policy of a {@link Store}.
 *
 * @param policy the name of the policy; empty for a file of the folder that does not say it
 * @param kind what happened
 * @param message in words: the new fingerprint, or why
 */
public record Change(String policy, Kind kind, String message) {
    /** What happened. */
    public enum Kind {
        /** A new version was read, checked whole and put in force. */
        APPLIED,
        /** A new version is invalid, or below the floor: the previous one stays. */
        INVALID,
        /** The policy cannot be had, or the serial of its new version cannot be written. */
        UNAVAILABLE,
        /** It can be had again, unchanged. */
        AVAILABLE,
        /** A new version says {@code deprecated: true}: it is no longer applied. */
        DEPRECATED,
        /** The source no longer gives it, and it is no longer applied. */
        WITHDRAWN,
        /**
         * The source no longer gives it, and it stays in force: with signatures, or because
         * another needs it.
         */
        KEPT,
        /**
         * A kind of a newer library that this package does not know yet:
         * the message says what happened. Never a number of the C ABI.
         */
        OTHER;

        static Kind of(int number) {
            return number >= 1 && number <= KEPT.ordinal() + 1 ? values()[number - 1] : OTHER;
        }
    }
}
