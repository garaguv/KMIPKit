package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.io.Serializable;
import java.lang.foreign.MemorySegment;

/**
 * Something that is not as it should be although the new key was made
 * ({@link RotatedKey#problems()}). From 2.0.0 on.
 *
 * @param kind what it is, for a program to decide by
 * @param message the same in words, with the identifier of the key
 */
public record KeyProblem(KeyProblemKind kind, String message) implements Serializable {
    private static final long KIND = Layouts.offset(Structs.KMIP_KEY_PROBLEM, "kind");
    private static final long MESSAGE = Layouts.offset(Structs.KMIP_KEY_PROBLEM, "message");

    static KeyProblem read(MemorySegment problem) {
        return new KeyProblem(KeyProblemKind.of(problem.get(JAVA_INT, KIND)), Read.text(problem, MESSAGE));
    }
}
