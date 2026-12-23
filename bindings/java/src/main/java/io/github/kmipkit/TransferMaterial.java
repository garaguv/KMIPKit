package io.github.kmipkit;

import java.util.List;

/**
 * How the material of an object travels in a {@link Transfer}.
 *
 * <p>A number that a newer native library gives and this jar does not know is
 * kept: {@link #number()}. Those it knows are the constants, one object each,
 * which {@code ==} compares. Since 1.3.0.
 */
public final class TransferMaterial {
    /** Wrapped by the source with the key both servers have. */
    public static final TransferMaterial WRAPPED = new TransferMaterial(Abi.TRANSFER_MATERIAL_WRAPPED, "WRAPPED");

    /** Wrapped with another key, as the source keeps it. */
    public static final TransferMaterial AS_STORED = new TransferMaterial(Abi.TRANSFER_MATERIAL_AS_STORED, "AS_STORED");

    /** Not secret: a certificate, a public key. */
    public static final TransferMaterial PUBLIC = new TransferMaterial(Abi.TRANSFER_MATERIAL_PUBLIC, "PUBLIC");

    /** In clear through the memory of this process. */
    public static final TransferMaterial CLEAR = new TransferMaterial(Abi.TRANSFER_MATERIAL_CLEAR, "CLEAR");

    private static final List<TransferMaterial> KNOWN = List.of(WRAPPED, AS_STORED, PUBLIC, CLEAR);

    private final int number;
    private final String name;

    private TransferMaterial(int number, String name) {
        this.number = number;
        this.name = name;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_TRANSFER_MATERIAL_*}).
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
    public static TransferMaterial of(int number) {
        for (TransferMaterial value : KNOWN) {
            if (value.number == number) {
                return value;
            }
        }
        return new TransferMaterial(number, "TransferMaterial " + Integer.toUnsignedString(number));
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof TransferMaterial value && value.number == number;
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
