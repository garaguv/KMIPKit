package io.github.kmipkit;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;

/**
 * Whether a server is ready for post-quantum cryptography, as far as it says so
 * ({@link Client#postQuantumReadiness()}). Null is that it is not known. From 2.0.0
 * on.
 *
 * @param ready all of the three that follow: false if one is not, and null if one is
 *     not known and none is false
 * @param connection whether this connection agreed on its keys with a post-quantum
 *     group: what goes through it now is safe from who records it to open it later
 * @param server whether the server says that it is quantum safe: its <em>Quantum
 *     Safe Capability</em>, or the profile <em>Quantum Safe Server</em>
 * @param encapsulation whether it can agree on a secret with ML-KEM and the like:
 *     <em>Encapsulate</em> and <em>Decapsulate</em>, of KMIP 3.0
 * @param explanation the same in plain words, for people
 */
public record PostQuantumReadiness(
        Boolean ready, Boolean connection, Boolean server, Boolean encapsulation, String explanation) {

    /** A copy of the {@code kmip_readiness} that the library lends a completion. */
    static PostQuantumReadiness lent(MemorySegment readiness) {
        return new PostQuantumReadiness(answer(readiness, 0), answer(readiness, 1), answer(readiness, 2),
            answer(readiness, 3), Read.cText(Native.kmip_readiness_explanation(readiness)));
    }

    /** The same of one that the library gave, which is freed. */
    static PostQuantumReadiness take(MemorySegment slot) {
        MemorySegment readiness = slot.get(ValueLayout.ADDRESS, 0);
        try {
            return lent(readiness);
        } finally {
            Native.kmip_readiness_free(readiness);
        }
    }

    private static Boolean answer(MemorySegment readiness, int of) {
        return switch (Native.kmip_readiness_answer(readiness, of)) {
            case 1 -> Boolean.TRUE;
            case 2 -> Boolean.FALSE;
            default -> null;
        };
    }

    @Override
    public String toString() {
        return explanation;
    }
}
