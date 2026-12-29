package io.github.kmipkit;

/** What is wrong with the TTLV of a message ({@link ErrorValues#ttlvProblem()}). From 1.4.0 on. */
public enum TtlvProblem {
    /** The bytes end in the middle of an item. */
    TRUNCATED(Abi.TTLV_PROBLEM_TRUNCATED),

    /** Bytes remain after the message. */
    TRAILING_BYTES(Abi.TTLV_PROBLEM_TRAILING_BYTES),

    /** The message is larger than {@link ClientOptions#maxMessageSize}, or an item to send than 4 GiB. */
    TOO_LARGE(Abi.TTLV_PROBLEM_TOO_LARGE),

    /** Structures are nested deeper than {@link ClientOptions#maxDepth}. */
    TOO_DEEP(Abi.TTLV_PROBLEM_TOO_DEEP),

    /** The tag is in a range KMIP leaves unused. */
    INVALID_TAG(Abi.TTLV_PROBLEM_INVALID_TAG),

    /** The type is not one of KMIP. */
    UNKNOWN_ITEM_TYPE(Abi.TTLV_PROBLEM_UNKNOWN_ITEM_TYPE),

    /** The type of the item cannot have that length. */
    INVALID_LENGTH(Abi.TTLV_PROBLEM_INVALID_LENGTH),

    /** A boolean is neither 0 nor 1. */
    INVALID_BOOLEAN(Abi.TTLV_PROBLEM_INVALID_BOOLEAN),

    /** A text is not UTF-8. */
    INVALID_UTF8(Abi.TTLV_PROBLEM_INVALID_UTF8),

    /** What a structure contains does not end where it does. */
    STRUCTURE_OVERRUN(Abi.TTLV_PROBLEM_STRUCTURE_OVERRUN),

    /** The message does not start with a structure. */
    NOT_A_STRUCTURE(Abi.TTLV_PROBLEM_NOT_A_STRUCTURE),

    /** The message has more items than {@link ClientOptions#maxMessageItems}. From 1.6.0 on. */
    TOO_MANY_ITEMS(Abi.TTLV_PROBLEM_TOO_MANY_ITEMS),

    /** One this version has no name for: the kmipkit_c is a newer one. The message says which. From 1.5.0 on. */
    UNKNOWN(-1);

    private final int number;

    TtlvProblem(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_TTLV_PROBLEM_*}); -1 for {@link #UNKNOWN}.
     *
     * @return the number
     */
    public int number() {
        return number;
    }

    /** The one with that number; null for 0, no problem. */
    static TtlvProblem of(int number) {
        for (TtlvProblem value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        return number == 0 ? null : UNKNOWN;
    }
}
