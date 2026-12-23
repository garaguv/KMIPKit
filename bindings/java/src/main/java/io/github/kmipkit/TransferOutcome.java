package io.github.kmipkit;

import java.util.List;

/**
 * What happened to an object of a {@link Transfer}.
 *
 * <p>A number that a newer native library gives and this jar does not know is
 * kept: {@link #number()}. Those it knows are the constants, one object each,
 * which {@code ==} compares. Since 1.3.0.
 */
public final class TransferOutcome {
    /** This run put the object in the target, and both servers say the same of it. */
    public static final TransferOutcome MOVED = new TransferOutcome(Abi.TRANSFER_OUTCOME_MOVED, "MOVED");

    /** It was there already, by an earlier run, and both servers say the same of it. */
    public static final TransferOutcome ALREADY_THERE = new TransferOutcome(Abi.TRANSFER_OUTCOME_ALREADY_THERE, "ALREADY_THERE");

    /** Only in a rehearsal: it would be moved. */
    public static final TransferOutcome WOULD_MOVE = new TransferOutcome(Abi.TRANSFER_OUTCOME_WOULD_MOVE, "WOULD_MOVE");

    /**
     * It is in the target, and the servers do not say the same of it or it could
     * not be compared: the reason says which.
     */
    public static final TransferOutcome DIFFERS = new TransferOutcome(Abi.TRANSFER_OUTCOME_DIFFERS, "DIFFERS");

    /** It is not in the target, or it is not known. */
    public static final TransferOutcome NOT_MOVED = new TransferOutcome(Abi.TRANSFER_OUTCOME_NOT_MOVED, "NOT_MOVED");

    private static final List<TransferOutcome> KNOWN = List.of(MOVED, ALREADY_THERE, WOULD_MOVE, DIFFERS, NOT_MOVED);

    private final int number;
    private final String name;

    private TransferOutcome(int number, String name) {
        this.number = number;
        this.name = name;
    }

    /**
     * The number the C ABI gives it ({@code KMIP_TRANSFER_OUTCOME_*}).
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
    public static TransferOutcome of(int number) {
        for (TransferOutcome value : KNOWN) {
            if (value.number == number) {
                return value;
            }
        }
        return new TransferOutcome(number, "TransferOutcome " + Integer.toUnsignedString(number));
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof TransferOutcome value && value.number == number;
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
