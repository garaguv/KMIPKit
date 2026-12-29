package io.github.kmipkit;

/**
 * The format of a tape ({@link Tape}): which <em>Application Namespace</em> its
 * key is in, and how long its KAD can be. From 1.6.0 on.
 */
public enum TapeFormat {
    /** {@code LIBRARY-LTO}: any format. The profile gives it no limits. */
    LTO(Abi.TAPE_FORMAT_LTO),

    /** {@code LIBRARY-LTO4}: at most 32 unauthenticated and 12 authenticated bytes. */
    LTO4(Abi.TAPE_FORMAT_LTO4),

    /** {@code LIBRARY-LTO5}: at most 32 unauthenticated and 60 authenticated bytes. */
    LTO5(Abi.TAPE_FORMAT_LTO5),

    /** {@code LIBRARY-LTO6}: at most 32 unauthenticated and 60 authenticated bytes. */
    LTO6(Abi.TAPE_FORMAT_LTO6),

    /** {@code LIBRARY-LTO7}. The profile gives it no limits. */
    LTO7(Abi.TAPE_FORMAT_LTO7);

    private final int number;

    TapeFormat(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_TAPE_FORMAT_*}).
     *
     * @return the number
     */
    public int number() {
        return number;
    }
}
