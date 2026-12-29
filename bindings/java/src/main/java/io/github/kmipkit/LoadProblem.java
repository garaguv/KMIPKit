package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.io.Serializable;
import java.lang.foreign.MemorySegment;
import java.util.stream.LongStream;

/**
 * One thing that is wrong in the file of a vendor or of a profile
 * ({@link KmipException#problems()}). From 1.6.0 on.
 *
 * @param line the line, from 1; 0 when it is about the whole file
 * @param column the column, from 1; 0 with no line
 * @param key the key it is in: {@code "tags[0].value"}; null if none
 * @param message what is wrong
 */
public record LoadProblem(int line, int column, String key, String message) implements Serializable {
    private static final long LINE = Layouts.offset(Structs.KMIP_LOAD_PROBLEM, "line");
    private static final long COLUMN = Layouts.offset(Structs.KMIP_LOAD_PROBLEM, "column");
    private static final long KEY = Layouts.offset(Structs.KMIP_LOAD_PROBLEM, "key");
    private static final long MESSAGE = Layouts.offset(Structs.KMIP_LOAD_PROBLEM, "message");

    /** A copy of those of an error. */
    static LoadProblem[] all(MemorySegment error) {
        return LongStream.range(0, Native.kmip_error_problem_count(error))
            .mapToObj(index -> of(Native.kmip_error_problem_at(error, index))).toArray(LoadProblem[]::new);
    }

    @SuppressWarnings("restricted") // a structure of the error, read while it is there
    private static LoadProblem of(MemorySegment pointer) {
        MemorySegment problem = pointer.reinterpret(Structs.KMIP_LOAD_PROBLEM.byteSize());
        return new LoadProblem((int) problem.get(JAVA_LONG, LINE), (int) problem.get(JAVA_LONG, COLUMN),
            Read.text(problem, KEY), Read.text(problem, MESSAGE));
    }
}
