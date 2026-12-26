package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.Callable;

/**
 * What a {@link Store} reads its policies from. A store takes its source:
 * close one only if it was never given to a store.
 */
public final class Source extends Owned {
    /** The function that gives its connections, or null; kept alive here, and then by its store. */
    final Asking asking;

    private Source(MemorySegment pointer) {
        super(pointer, Native.SOURCE_FREE);
        this.asking = null;
    }

    private Source(MemorySegment pointer, Asking asking) {
        super(pointer, Native.SOURCE_FREE, forget(asking.number));
        this.asking = asking;
    }

    private static Runnable forget(long number) {
        return () -> Asking.forget(number);
    }

    /** The source that {@code make} makes with a kmip_agility_connection that asks {@code connection}. */
    private static Source asking(Callable<Connection> connection, Maker make) {
        Asking asking = new Asking(connection, new ThreadLocal<>());
        try (Arena arena = Arena.ofConfined()) {
            return new Source(make.make(arena, asking.toNative(arena)), asking);
        } catch (RuntimeException | Error failed) {
            Asking.forget(asking.number);
            throw failed;
        }
    }

    private interface Maker {
        MemorySegment make(Arena arena, MemorySegment server);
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
        return of(connection, kmip(names));
    }

    /**
     * The same, connecting each time as {@code connection} says then: for a
     * password, a certificate in memory or a host that changes while the
     * store lives (docs/java/agility.md).
     *
     * <p>The store calls it for each connection it opens, on the thread that
     * opens it: the program's or one of the library's, maybe two at once. If
     * it throws, the store does not connect, and says why with the message of
     * the exception, also in the logs: it must have no password. The store
     * waits for it, also to close. It cannot use its store.
     *
     * @param connection what gives how to connect
     * @param names the policies' names
     * @return the source
     * @throws UnsupportedOperationException if the library is older than 1.5.0
     * @since 1.5.0
     */
    public static Source kmip(Callable<Connection> connection, List<String> names) {
        return asking(connection, kmip(names));
    }

    private static Maker kmip(List<String> names) {
        List<String> policies = List.copyOf(names);
        return (arena, server) -> {
            MemorySegment out = arena.allocate(ADDRESS);
            MemorySegment array = arena.allocate(ADDRESS, Math.max(1, policies.size()));
            for (int index = 0; index < policies.size(); index++) {
                array.setAtIndex(ADDRESS, index, Native.c(arena, policies.get(index)));
            }
            Native.check(arena, error -> (int) Native.SOURCE_KMIP.invokeExact(
                server, array, (long) policies.size(), out, error));
            return out.get(ADDRESS, 0);
        };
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
        return of(connection, Source::central);
    }

    /**
     * The same, connecting each time as {@code connection} says then, as in
     * {@link #kmip(Callable, List)}.
     *
     * @param connection what gives how to connect
     * @return the source
     * @throws UnsupportedOperationException if the library is older than 1.5.0
     * @since 1.5.0
     */
    public static Source central(Callable<Connection> connection) {
        return asking(connection, Source::central);
    }

    private static MemorySegment central(Arena arena, MemorySegment server) {
        MemorySegment out = arena.allocate(ADDRESS);
        Native.check(arena, error -> (int) Native.SOURCE_CENTRAL.invokeExact(server, out, error));
        return out.get(ADDRESS, 0);
    }

    private static Source of(Connection connection, Maker make) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment[] made = new MemorySegment[1];
            connection.with(arena, server -> made[0] = make.make(arena, server));
            return new Source(made[0]);
        }
    }
}
