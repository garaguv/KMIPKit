package io.github.kmipkit;

import java.util.Arrays;
import java.util.Optional;

/** How KMIP messages are written: the three encodings of the specification and its profiles. */
public enum Encoding {
    /** TTLV, the binary encoding of the specification. */
    TTLV(Abi.ENCODING_TTLV),

    /** JSON, as the KMIP profiles define it. */
    JSON(Abi.ENCODING_JSON),

    /** XML, as the KMIP profiles define it. */
    XML(Abi.ENCODING_XML);

    private final int number;

    Encoding(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_ENCODING_*}).
     *
     * @return the number
     */
    public int number() {
        return number;
    }

    /**
     * The one with that number.
     *
     * @param number a number of the C ABI
     * @return the one with that number
     * @throws IllegalArgumentException if no one has it
     */
    public static Encoding of(int number) {
        for (Encoding value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no Encoding is " + number);
    }

    /** The one with that number; empty for {@code KMIP_ENCODING_UNKNOWN}. */
    static Optional<Encoding> known(int number) {
        return Arrays.stream(values()).filter(value -> value.number == number).findFirst();
    }
}
