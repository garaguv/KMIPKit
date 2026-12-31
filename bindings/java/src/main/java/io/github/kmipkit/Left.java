package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.io.Serializable;
import java.lang.foreign.MemorySegment;

/**
 * Something a call of several requests made and could not take away
 * ({@link ErrorValues#left()}). From 2.0.0 on.
 *
 * @param object its identifier; null if it is not known: look for its name
 * @param name its <em>Name</em>, or null if the call gave it none
 * @param objectType what it is ({@link io.github.kmipkit.spec.ObjectType})
 * @param sure false if it may exist, now or in a while
 * @param why why it was not taken away
 */
public record Left(Id object, String name, int objectType, boolean sure, String why) implements Serializable {
    private static final long HAS_OBJECT = Layouts.offset(Structs.KMIP_LEFT, "has_object");
    private static final long OBJECT = Layouts.offset(Structs.KMIP_LEFT, "object");
    private static final long NAME = Layouts.offset(Structs.KMIP_LEFT, "name");
    private static final long OBJECT_TYPE = Layouts.offset(Structs.KMIP_LEFT, "object_type");
    private static final long SURE = Layouts.offset(Structs.KMIP_LEFT, "sure");
    private static final long WHY = Layouts.offset(Structs.KMIP_LEFT, "why");

    static Left read(MemorySegment left) {
        return new Left(left.get(JAVA_BOOLEAN, HAS_OBJECT) ? Read.id(left, OBJECT) : null,
            Read.text(left, NAME),
            left.get(JAVA_INT, OBJECT_TYPE),
            left.get(JAVA_BOOLEAN, SURE),
            Read.text(left, WHY));
    }
}
