package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;

import java.io.Serializable;
import java.lang.foreign.MemorySegment;
import java.util.List;

/**
 * What {@link Client#purge(PurgePlan)} did. From 2.0.0 on.
 *
 * @param uniqueIdentifier the object that was
 * @param done what was done to it, in order
 * @param confirmed whether the server, asked after, says that there is no such
 *     object: that it no longer shows it to this client, and nothing of its disks
 */
public record Purged(Id uniqueIdentifier, List<Done> done, boolean confirmed) implements Serializable {
    private static final long UNIQUE_IDENTIFIER = Layouts.offset(Structs.KMIP_PURGED, "unique_identifier");
    private static final long DONE = Layouts.offset(Structs.KMIP_PURGED, "done");
    private static final long CONFIRMED = Layouts.offset(Structs.KMIP_PURGED, "confirmed");

    static Purged read(MemorySegment purged) {
        return new Purged(Read.id(purged, UNIQUE_IDENTIFIER),
            Read.list(purged, DONE, Structs.KMIP_DONE, Done::read),
            purged.get(JAVA_BOOLEAN, CONFIRMED));
    }
}
