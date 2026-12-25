package io.github.kmipkit;

/**
 * Whether the header of a request has a <em>Time Stamp</em>
 * ({@link HeaderFields#timeStamp}). KMIP makes it optional in the request of
 * a client and requires it in that of a server: with nothing said, only a
 * <em>Put</em> and a <em>Notify</em> have one, the time of this machine.
 * From 1.4.0 on.
 */
public enum TimeStamp {
    /** The header has none. */
    OMITTED(Abi.TIME_STAMP_OMITTED),

    /** The time of this machine when the message is made. */
    NOW(Abi.TIME_STAMP_NOW),

    /** The time given to {@link HeaderFields#timeStampAt}. */
    AT(Abi.TIME_STAMP_AT);

    private final int number;

    TimeStamp(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_TIME_STAMP_*}).
     *
     * @return the number
     */
    public int number() {
        return number;
    }
}
