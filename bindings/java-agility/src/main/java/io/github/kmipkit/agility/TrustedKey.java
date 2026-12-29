package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.List;

/** A public key that signed policies are checked with. */
public final class TrustedKey extends Owned {
    private TrustedKey(MemorySegment pointer) {
        super(pointer, Native.TRUSTED_KEY_FREE);
    }

    /**
     * The public key in {@code pem}.
     *
     * @param pem the key, PEM
     * @return the key
     * @throws AgilityException {@link AgilityException#SIGNATURE} if it is not a key
     */
    public static TrustedKey fromPem(byte[] pem) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            MemorySegment bytes = arena.allocateFrom(JAVA_BYTE, pem);
            Native.check(arena, error -> (int) Native.TRUSTED_KEY_FROM_PEM.invokeExact(
                bytes, (long) pem.length, out, error));
            return new TrustedKey(out.get(ADDRESS, 0));
        }
    }

    /** A copy of {@code keys}, which every policy must be signed by; an empty list would ask for no signature. */
    static List<TrustedKey> signers(List<TrustedKey> keys) {
        List<TrustedKey> signers = List.copyOf(keys);
        if (signers.isEmpty()) {
            throw new IllegalArgumentException("the list of the keys that sign policies is empty");
        }
        return signers;
    }
}
