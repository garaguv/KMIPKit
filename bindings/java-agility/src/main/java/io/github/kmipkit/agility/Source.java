package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.file.Path;
import java.util.List;

/**
 * What a {@link Store} reads its policies from. A store takes its source:
 * close one only if it was never given to a store.
 */
public final class Source extends Owned {
    private Source(MemorySegment pointer) {
        super(pointer, Native.SOURCE_FREE);
    }

    /**
     * A folder: every policy in it (each {@code *.yaml} and {@code *.yml}
     * file), each the file that says its {@code name:}.
     *
     * @param path the folder
     * @return the source
     */
    public static Source folder(Path path) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.SOURCE_FOLDER.invokeExact(
                Native.c(arena, path), out, error));
            return new Source(out.get(ADDRESS, 0));
        }
    }

    /**
     * A KMIP server: the policies {@code names}, each the <em>Opaque
     * Object</em> whose <em>Name</em> it is.
     *
     * @param connection how the store connects (copied now)
     * @param names the policies' names
     * @return the source
     */
    public static Source kmip(Connection connection, List<String> names) {
        List<String> policies = List.copyOf(names);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            MemorySegment array = arena.allocate(ADDRESS, Math.max(1, policies.size()));
            for (int index = 0; index < policies.size(); index++) {
                array.setAtIndex(ADDRESS, index, Native.c(arena, policies.get(index)));
            }
            connection.with(arena, server -> Native.check(arena, error -> (int) Native.SOURCE_KMIP.invokeExact(
                server, array, (long) policies.size(), out, error)));
            return new Source(out.get(ADDRESS, 0));
        }
    }

    /**
     * A central server of policies (docs/agility/central-server.md): every
     * policy it gives this program, by the Common Name of its certificate,
     * and each new version it sends.
     *
     * @param connection how the store connects (copied now)
     * @return the source
     */
    public static Source central(Connection connection) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            connection.with(arena, server -> Native.check(arena, error -> (int) Native.SOURCE_CENTRAL.invokeExact(
                server, out, error)));
            return new Source(out.get(ADDRESS, 0));
        }
    }
}
