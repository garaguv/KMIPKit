package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;

/** A private key that signs policies (docs/rust/agility.md#signed-policies). */
public final class SigningKey extends Owned {
    private SigningKey(MemorySegment pointer) {
        super(pointer, Native.SIGNING_KEY_FREE);
    }

    /**
     * The private key in {@code pem}, of any algorithm OpenSSL signs with.
     *
     * @param pem the key, PEM
     * @return the key
     * @throws AgilityException {@link AgilityException#SIGNATURE} if it is not a key
     */
    public static SigningKey fromPem(byte[] pem) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            MemorySegment bytes = arena.allocateFrom(JAVA_BYTE, pem);
            try {
                Native.check(arena, error -> (int) Native.SIGNING_KEY_FROM_PEM.invokeExact(
                    bytes, (long) pem.length, out, error));
            } finally {
                bytes.fill((byte) 0);
            }
            return new SigningKey(out.get(ADDRESS, 0));
        }
    }

    /**
     * {@code text} with its signature as the last line. A key that signs a
     * digest signs the SHA-256.
     *
     * @param text the policy
     * @return the signed policy
     */
    public String sign(String text) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.SIGNING_KEY_SIGN.invokeExact(
                pointer(), Native.c(arena, text), out, error), this);
            return Native.owned(out.get(ADDRESS, 0));
        }
    }

    /**
     * As {@link #sign}, with the digest named {@code digest}. From 1.4.0 on,
     * with kmipkit_agility_c 1.3.0 or later.
     *
     * @param text the policy
     * @param digest {@code "sha256"}, {@code "sha384"}, {@code "sha512"},
     *     {@code "sha3-256"}, {@code "sha3-384"}, {@code "sha3-512"} or
     *     {@code "sm3"}; null for a key that signs the text itself (Ed25519,
     *     ML-DSA)
     * @return the signed policy
     * @throws AgilityException {@link AgilityException#SIGNATURE} for any other
     *     digest, or if the key does not sign that way
     */
    public String signWith(String text, String digest) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            MemorySegment named = digest == null ? MemorySegment.NULL : Native.c(arena, digest);
            Native.check(arena, error -> (int) Native.SIGNING_KEY_SIGN_WITH.invokeExact(
                pointer(), Native.c(arena, text), named, out, error), this);
            return Native.owned(out.get(ADDRESS, 0));
        }
    }
}
