package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;

import io.github.kmipkit.AsyncPool;
import io.github.kmipkit.Client;
import io.github.kmipkit.KmipVersion;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;

/**
 * The keys a client sees ({@link Guard#inventory(Client)}, or {@link #read(Client)} without policies).
 *
 * @param keys the keys
 * @param complete false if the server did not give every key it says it has
 * @param json the library's JSON of it, as it was read; null if it was made without one (from 1.2.0 on).
 *     {@link #csv()} and {@link #cbom()} do not look at it: they write the {@code keys} there are
 */
public record Inventory(List<InventoryKey> keys, boolean complete, String json) {
    /**
     * An inventory of these keys: some of those read, or as the program changed them.
     *
     * @param keys the keys
     * @param complete false if the server did not give every key it says it has
     */
    public Inventory(List<InventoryKey> keys, boolean complete) {
        this(keys, complete, null);
    }

    /**
     * Whether the other has the same keys and is as complete. {@link #json()} is not looked at: one made by the
     * program has none, and is equal to the one read that has its keys.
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
     * {@link InventoryKey#error()}. From 1.4.0 on.
     *
     * @param client the client
     * @param pageSize how many each <em>Locate</em> asks for; 0 for 500
     * @return the keys
     */
    public static Inventory read(Client client, int pageSize) {
        return read(client, pageSize, null);
    }

    /**
     * {@link #read(Client, int)} with a time limit of its own. From 1.6.0 on.
     *
     * @param client the client
     * @param pageSize how many each <em>Locate</em> asks for; 0 for 500
     * @param timeLimit how long it may take in all; null or zero for an hour, and negative for as long as it
     *     takes. If the server has not ended its list by then, it fails; if it has, those left have their
     *     {@link InventoryKey#error()}
     * @return the keys
     */
    public static Inventory read(Client client, int pageSize, Duration timeLimit) {
        return Steps.now(Steps.inventory(null, Steps.Sender.of(client), pageSize, timeLimit));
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
        return readAsync(pool, pageSize, null);
    }

    /**
     * {@link #read(Client, int, Duration)} over the connections of {@code pool}: no thread waits. From 1.6.0 on.
     *
     * @param pool the asynchronous pool
     * @param pageSize how many keys each <em>Locate</em> asks for; 0 for 500
     * @param timeLimit how long it may take in all; null or zero for an hour, and negative for as long as it takes
     * @return the keys
     */
    public static CompletableFuture<Inventory> readAsync(AsyncPool pool, int pageSize, Duration timeLimit) {
        return Steps.inventory(null, Steps.Sender.of(pool), pageSize, timeLimit);
    }

    /**
     * {@link #read(Client, int, Duration)} a request at a time, that the program sends. From 1.6.0 on.
     *
     * @param version the version of KMIP of the client that sends them
     * @param pageSize how many each <em>Locate</em> asks for; 0 for 500
     * @param timeLimit how long it may take in all; null or zero for an hour, and negative for as long as it takes
     * @return the task, with nothing sent yet
     */
    public static Steps<Inventory> readSteps(KmipVersion version, int pageSize, Duration timeLimit) {
        return Steps.of(version, sender -> Steps.inventory(null, sender, pageSize, timeLimit));
    }

    /** The inventory the library's JSON says. */
    static Inventory of(String text) {
        Map<?, ?> json = (Map<?, ?>) Json.read(text);
        return new Inventory(
            ((List<?>) json.get("keys")).stream().map(key -> InventoryKey.of((Map<?, ?>) key)).toList(),
            (Boolean) json.get("complete"), text);
    }

    /**
     * The {@link #keys()} as CSV: a header, then a row for each (docs/agility.md, "The inventory").
     * From 1.2.0 on; no request is sent.
     *
     * @return the CSV
     */
    public String csv() {
        return export(1);
    }

    /**
     * The {@link #keys()} as a CycloneDX 1.6 CBOM in JSON (docs/agility.md, "The inventory"). From 1.2.0 on;
     * no request is sent.
     *
     * @return the CBOM
     */
    public String cbom() {
        return export(2);
    }

    /**
     * {@link #cbom()} with the certificates of the same server (docs/agility.md, "The certificates in the
     * CBOM"). From 1.4.0 on; no request is sent.
     *
     * @param certificates what {@link Certificates#list} gave
     * @return the CBOM
     */
    public String cbom(CertificateInventory certificates) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.INVENTORY_CBOM.invokeExact(
                Native.c(arena, written()), Native.c(arena, certificates.written()), out, error));
            return Native.owned(out.get(ADDRESS, 0));
        }
    }

    /** The JSON the library reads, of the keys there are now. */
    private String written() {
        return Json.write(Map.of("complete", complete, "keys", keys.stream().map(InventoryKey::json).toList()));
    }

    private String export(int format) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.INVENTORY_EXPORT.invokeExact(
                Native.c(arena, written()), format, out, error));
            return Native.owned(out.get(ADDRESS, 0));
        }
    }
}
