package io.github.kmipkit;

/** How a key is wrapped with an AES one ({@link Client#getWrappedKey(Id, Id, WrapMode)}). From 2.0.0 on. */
public enum WrapMode {
    /** AES Key Wrap with padding (RFC 5649), which takes a key of any size, and is what
     * {@code createAesKeyFor} gives a key to wrap. */
    PADDED(Abi.WRAP_MODE_PADDED),

    /** AES Key Wrap (RFC 3394), which takes a key of 16 bytes or more, in eights. */
    UNPADDED(Abi.WRAP_MODE_UNPADDED),

    /** It is not said, and the server takes what the wrapping key says: for a key that is not
     * of AES, or a server that refuses the other two. */
    OF_THE_KEY(Abi.WRAP_MODE_OF_THE_KEY);

    private final int number;

    WrapMode(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_WRAP_MODE_*}).
     *
     * @return the number
     */
    public int number() {
        return number;
    }
}
