package io.github.kmipkit;

/**
 * How strictly a response in JSON or XML is read. Whatever this says, every
 * form the KMIP Profiles define is read. A setting of a connection ({@link
 * ClientOptions}), a call ({@link Call}) or a batch ({@link Batch}); see
 * docs/profiles.md.
 */
public enum TextReading {
    /**
     * Two forms the Profiles do not define are read too (the default): a name
     * that differs from KMIP's only in underscores or in upper and lower case
     * ({@code SHA256} for {@code SHA_256}), and a hexadecimal number with fewer
     * digits than its width.
     * Neither can be read as something else.
     */
    LENIENT(Abi.TEXT_READING_LENIENT),

    /**
     * Only what the Profiles define: a response with those forms is an error.
     */
    STRICT(Abi.TEXT_READING_STRICT);

    private final int number;

    TextReading(int number) {
        this.number = number;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_TEXT_READING_*}).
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
    public static TextReading of(int number) {
        for (TextReading value : values()) {
            if (value.number == number) {
                return value;
            }
        }
        throw new IllegalArgumentException("no TextReading is " + number);
    }
}
