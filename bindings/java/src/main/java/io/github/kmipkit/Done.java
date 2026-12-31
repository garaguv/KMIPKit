package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.io.Serializable;
import java.lang.foreign.MemorySegment;

/**
 * Something a call of several requests did to an object of the program
 * ({@link ErrorValues#done()}). From 2.0.0 on.
 *
 * @param operation what was asked for ({@link io.github.kmipkit.spec.Operation})
 * @param object the object; null if it is of none
 * @param sure false if its answer did not come
 */
public record Done(int operation, Id object, boolean sure) implements Serializable {
    private static final long OPERATION = Layouts.offset(Structs.KMIP_DONE, "operation");
    private static final long HAS_OBJECT = Layouts.offset(Structs.KMIP_DONE, "has_object");
    private static final long OBJECT = Layouts.offset(Structs.KMIP_DONE, "object");
    private static final long SURE = Layouts.offset(Structs.KMIP_DONE, "sure");

    static Done read(MemorySegment done) {
        return new Done(done.get(JAVA_INT, OPERATION),
            done.get(JAVA_BOOLEAN, HAS_OBJECT) ? Read.id(done, OBJECT) : null,
            done.get(JAVA_BOOLEAN, SURE));
    }
}
