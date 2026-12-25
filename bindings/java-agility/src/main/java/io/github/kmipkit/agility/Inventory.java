package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;

import io.github.kmipkit.AsyncPool;
import io.github.kmipkit.Client;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;

/**
 * The keys a client sees ({@link Guard#inventory(Client)}, or {@link #read(Client)} without policies).
 *
 * @param keys the keys
 * @param complete false if the server did not give every key it says it has
 * @param json the library's JSON of it, which {@link #csv()} and {@link #cbom()} write out; null if it was
 *     made without one (from 1.2.0 on)
 */
public record Inventory(List<InventoryKey> keys, boolean complete, String json) {
    /**
     * An inventory without its JSON, as before 1.2.0: it cannot be written out.
     *
     * @param keys the keys
     * @param complete false if the server did not give every key it says it has
     */
    public Inventory(List<InventoryKey> keys, boolean complete) {
        this(keys, complete, null);
    }

    /**
     * Whether the other has the same keys and is as complete, as before 1.2.0: {@link #json()} says the same
     * again, and is not looked at.
     *
     * @param other another inventory
     * @return whether they are equal
     */
    @Override
    public boolean equals(Object other) {
        return other instanceof Inventory that && complete == that.complete && keys.equals(that.keys);
    }

    @Override
    public int hashCode() {
        return Objects.hash(keys, complete);
    }

    /**
     * {@link #read(Client, int)} with pages of 500 keys.
     *
     * @param client the client
     * @return the keys
     */
    public static Inventory read(Client client) {
        return read(client, 0);
    }

    /**
     * The keys {@code client} sees, compared with nothing: for a program without policies that wants to know
     * what is in the server. It needs no {@link Guard}. It only reads: a <em>Locate</em> for each page, then a
     * request for each key. It fails only if the keys cannot be listed: one that cannot be read has its
     * {@link InventoryKey#error()}. From 1.4.0 on, with {@code kmipkit_agility_c} 1.3.0.
     *
     * @param client the client
     * @param pageSize how many each <em>Locate</em> asks for; 0 for 500
     * @return the keys
     */
    public static Inventory read(Client client, int pageSize) {
        return Steps.now(read(Steps.Sender.of(client), pageSize));
    }

    /**
     * {@link #read(Client, int)} over the connections of {@code pool}: no
     * thread waits.
     *
     * @param pool the asynchronous pool
     * @param pageSize how many keys each <em>Locate</em> asks for; 0 for 500
     * @return the keys
     */
    public static CompletableFuture<Inventory> readAsync(AsyncPool pool, int pageSize) {
        return read(Steps.Sender.of(pool), pageSize);
    }

    private static CompletableFuture<Inventory> read(Steps.Sender sender, int pageSize) {
        Native.requireInventory();
        int size = (int) Native.count(pageSize, "pageSize");
        int version = sender.version();
        return Steps.start(sender, false, (arena, out) -> Native.check(arena, error ->
            (int) Native.INVENTORY_START.invokeExact(size, version, out, error))).thenApply(done -> of(done.jsonText()));
    }

    /** The inventory the library's JSON says. */
    static Inventory of(String text) {
        Map<?, ?> json = (Map<?, ?>) Json.read(text);
        return new Inventory(
            ((List<?>) json.get("keys")).stream().map(key -> InventoryKey.of((Map<?, ?>) key)).toList(),
            (Boolean) json.get("complete"), text);
    }

    /**
     * The inventory as CSV: a header, then a row for each key (docs/agility.md, "The inventory").
     * From 1.2.0 on; no request is sent.
     *
     * @return the CSV
     * @throws IllegalStateException if it has no {@link #json()}
     */
    public String csv() {
        return export(1);
    }

    /**
     * The inventory as a CycloneDX 1.6 CBOM in JSON (docs/agility.md, "The inventory"). From 1.2.0 on;
     * no request is sent.
     *
     * @return the CBOM
     * @throws IllegalStateException if it has no {@link #json()}
     */
    public String cbom() {
        return export(2);
    }

    /**
     * {@link #cbom()} with the certificates of the same server (docs/agility.md, "The certificates in the
     * CBOM"). From 1.4.0 on, with {@code kmipkit_agility_c} 1.3.0; no request is sent.
     *
     * @param certificates what {@link Certificates#list} gave
     * @return the CBOM
     * @throws IllegalStateException if one of the two has no {@code json()}
     */
    public String cbom(CertificateInventory certificates) {
        Native.requireInventory();
        written(json);
        written(certificates.json());
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.INVENTORY_CBOM.invokeExact(
                Native.c(arena, json), Native.c(arena, certificates.json()), out, error));
            return Native.owned(out.get(ADDRESS, 0));
        }
    }

    private static void written(String json) {
        if (json == null) {
            throw new IllegalStateException("an inventory made without its JSON cannot be written out");
        }
    }

    private String export(int format) {
        written(json);
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.INVENTORY_EXPORT.invokeExact(
                Native.c(arena, json), format, out, error));
            return Native.owned(out.get(ADDRESS, 0));
        }
    }
}
