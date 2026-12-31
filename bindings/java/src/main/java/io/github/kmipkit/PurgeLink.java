package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.io.Serializable;
import java.lang.foreign.MemorySegment;

/**
 * What an object is linked to ({@link PurgePlan#links()}). From 2.0.0 on.
 *
 * @param linkType how ({@link io.github.kmipkit.spec.LinkType})
 * @param object to which object
 */
public record PurgeLink(int linkType, Id object) implements Serializable {
    private static final long LINK_TYPE = Layouts.offset(Structs.KMIP_PURGE_LINK, "link_type");
    private static final long OBJECT = Layouts.offset(Structs.KMIP_PURGE_LINK, "object");

    static PurgeLink read(MemorySegment link) {
        return new PurgeLink(link.get(JAVA_INT, LINK_TYPE), Read.id(link, OBJECT));
    }
}
