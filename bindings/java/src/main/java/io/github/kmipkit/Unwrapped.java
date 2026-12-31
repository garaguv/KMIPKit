package io.github.kmipkit;

/** What the parts of both clients do with bytes and sizes. */
final class Unwrapped {
    private static final byte[] NOTHING = {};

    private Unwrapped() {}

    /** What the server gave for a part, which is often nothing. */
    static byte[] bytes(byte[] piece) {
        return piece == null ? NOTHING : piece;
    }

    static long size(int partSize) {
        if (partSize < 0) {
            throw new IllegalArgumentException("the size of a part is not negative");
        }
        return partSize;
    }
}
