package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.io.Serializable;
import java.lang.foreign.MemorySegment;
import java.util.List;

/**
 * What {@link Client#rotateKey(Id)} did: the server has the new key, whatever
 * {@code problems} says. From 2.0.0 on.
 *
 * @param uniqueIdentifier the new key; of a pair, the private one
 * @param publicKey of a pair, the new public key; else null
 * @param state the state of the new key ({@link io.github.kmipkit.spec.State}); 0 if it
 *     could not be read
 * @param publicState of a pair, the state of the new public key; 0 if it could not be read
 * @param replaced the key it replaces, which the server keeps: what decrypts the data that
 *     was encrypted before
 * @param replacedPublicKey of a pair, the public key that was replaced; else null
 * @param replacedState the state the server left the replaced key in; 0 if it could not be
 *     read
 * @param replacedPublicState of a pair, the state of the replaced public key; 0 if it could
 *     not be read
 * @param problems what is not as it should be although the new key was made. Empty if
 *     nothing is
 */
public record RotatedKey(Id uniqueIdentifier, Id publicKey, int state, int publicState, Id replaced,
                         Id replacedPublicKey, int replacedState, int replacedPublicState,
                         List<KeyProblem> problems) implements Serializable {
    private static final long UNIQUE_IDENTIFIER = at("unique_identifier");
    private static final long IS_PAIR = at("is_pair");
    private static final long PUBLIC_KEY = at("public_key");
    private static final long STATE = at("state");
    private static final long PUBLIC_STATE = at("public_state");
    private static final long REPLACED = at("replaced");
    private static final long REPLACED_PUBLIC_KEY = at("replaced_public_key");
    private static final long REPLACED_STATE = at("replaced_state");
    private static final long REPLACED_PUBLIC_STATE = at("replaced_public_state");
    private static final long PROBLEMS = at("problems");

    private static long at(String field) {
        return Layouts.offset(Structs.KMIP_ROTATED_KEY, field);
    }

    static RotatedKey read(MemorySegment rotated) {
        boolean pair = rotated.get(JAVA_BOOLEAN, IS_PAIR);
        return new RotatedKey(Read.id(rotated, UNIQUE_IDENTIFIER),
            pair ? Read.id(rotated, PUBLIC_KEY) : null,
            rotated.get(JAVA_INT, STATE),
            rotated.get(JAVA_INT, PUBLIC_STATE),
            Read.id(rotated, REPLACED),
            pair ? Read.id(rotated, REPLACED_PUBLIC_KEY) : null,
            rotated.get(JAVA_INT, REPLACED_STATE),
            rotated.get(JAVA_INT, REPLACED_PUBLIC_STATE),
            Read.list(rotated, PROBLEMS, Structs.KMIP_KEY_PROBLEM, KeyProblem::read));
    }
}
