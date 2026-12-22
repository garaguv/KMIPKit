package io.github.kmipkit.agility;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * The keys a client sees ({@link Guard#inventory(io.github.kmipkit.Client)}).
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

    private String export(int format) {
        if (json == null) {
            throw new IllegalStateException("an inventory made without its JSON cannot be written out");
        }
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ADDRESS);
            Native.check(arena, error -> (int) Native.INVENTORY_EXPORT.invokeExact(
                Native.c(arena, json), format, out, error));
            return Native.owned(out.get(ADDRESS, 0));
        }
    }
}
