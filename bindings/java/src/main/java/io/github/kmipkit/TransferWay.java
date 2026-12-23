package io.github.kmipkit;

import java.util.List;

/**
 * How a {@link Transfer} makes an object in the target.
 *
 * <p>A number that a newer native library gives and this jar does not know is
 * kept: {@link #number()}. Those it knows are the constants, one object each,
 * which {@code ==} compares. Since 1.3.0.
 */
public final class TransferWay {
    /** With <em>Import</em>, which takes the state, the dates and the identifier. */
    public static final TransferWay IMPORT = new TransferWay(Abi.TRANSFER_WAY_IMPORT, "IMPORT");

    /** With <em>Register</em>, and its state rebuilt with other operations. */
    public static final TransferWay REGISTER = new TransferWay(Abi.TRANSFER_WAY_REGISTER, "REGISTER");

    private static final List<TransferWay> KNOWN = List.of(IMPORT, REGISTER);

    private final int number;
    private final String name;

    private TransferWay(int number, String name) {
        this.number = number;
        this.name = name;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_TRANSFER_WAY_*}).
     *
     * @return the number
     */
    public int number() {
        return number;
    }

    /**
     * The one with that number: a constant of this class, if it is one's.
     *
     * @param number a number of the C ABI
     * @return the one with that number
     */
    public static TransferWay of(int number) {
        for (TransferWay value : KNOWN) {
            if (value.number == number) {
                return value;
            }
        }
        return new TransferWay(number, "TransferWay " + Integer.toUnsignedString(number));
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof TransferWay value && value.number == number;
    }

    @Override
    public int hashCode() {
        return number;
    }

    /**
     * Its name, as that of the constant.
     *
     * @return the name
     */
    @Override
    public String toString() {
        return name;
    }
}
