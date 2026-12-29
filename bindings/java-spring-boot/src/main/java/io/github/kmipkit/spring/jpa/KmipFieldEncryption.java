package io.github.kmipkit.spring.jpa;

import io.github.kmipkit.BlindIndex;
import io.github.kmipkit.Client;
import io.github.kmipkit.Envelope;
import io.github.kmipkit.Pool;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Predicate;
import java.util.stream.Stream;

/**
 * The envelope and the pool the converters of this package seal and open
 * with. A JPA provider makes converters itself, without Spring, so they
 * find these here: the starter sets them when the context has an
 * {@link Envelope} and a {@link Pool}; a program without Spring calls
 * {@link #use(Envelope, Pool)} before it opens its entity manager factory.
 */
public final class KmipFieldEncryption {
    private record Column(String context, int key) {}

    private record Setting(Envelope envelope, Pool pool, List<byte[]> indexKeys, Map<String, List<byte[]>> columnIndexKeys,
            Map<Column, BlindIndex> indexes) {}

    /** The last is the one used; those before it are of contexts still open. */
    private static volatile List<Setting> settings = List.of();

    private KmipFieldEncryption() {}

    /**
     * Sets the envelope and the pool the converters use from now on, in the
     * whole program.
     *
     * @param envelope the envelope, with the KMS key of the columns
     * @param pool the pool each value takes a client from
     */
    public static synchronized void use(Envelope envelope, Pool pool) {
        use(envelope, pool, List.of());
    }

    /**
     * The same, with the keys of the fingerprints of {@link #index(String)}
     * (the starter gives those of {@code kmipkit.envelope.index-keys}).
     *
     * @param envelope the envelope, with the KMS key of the columns
     * @param pool the pool each value takes a client from
     * @param indexKeys what {@link BlindIndex#newKey(Envelope, Client)} gave, for every column: one, or two while it
     *     is being changed
     */
    public static synchronized void use(Envelope envelope, Pool pool, List<byte[]> indexKeys) {
        use(envelope, pool, indexKeys, Map.of());
    }

    /**
     * The same, with keys that are of one column each (the starter gives those
     * of {@code kmipkit.envelope.column-index-keys}). From 1.6.0 on.
     *
     * @param envelope the envelope, with the KMS key of the columns
     * @param pool the pool each value takes a client from
     * @param indexKeys the keys of the columns that {@code columnIndexKeys} does not name; empty if there are none
     * @param columnIndexKeys by the context of the column, such as {@code customers.iban}, what
     *     {@link BlindIndex#newKey(Envelope, Client, byte[])} or {@link BlindIndex#bindKey} gave for it: one, or two
     *     while it is being changed. A key that is not of its column is an error, one of 1.5 too
     */
    public static synchronized void use(Envelope envelope, Pool pool, List<byte[]> indexKeys,
            Map<String, List<byte[]>> columnIndexKeys) {
        Map<String, List<byte[]>> ofColumns = new HashMap<>();
        columnIndexKeys.forEach((context, keys) -> ofColumns.put(context, keys.stream().map(byte[]::clone).toList()));
        Setting now = new Setting(Objects.requireNonNull(envelope, "envelope"), Objects.requireNonNull(pool, "pool"),
            indexKeys.stream().map(byte[]::clone).toList(), ofColumns, new ConcurrentHashMap<>());
        settings = Stream.concat(settings.stream().filter(one -> one.envelope != envelope || one.pool != pool), Stream.of(now))
            .toList();
    }

    /**
     * The fingerprints of a column, to find a row by the exact value of an
     * encrypted one (docs/java/field-encryption.md): the entity computes them
     * before it is written, and the queries compare them. The KMS is asked the
     * first time for each column.
     *
     * @param context the context of the column, such as {@code customers.iban}
     * @return its index, with the first key; not to be closed
     */
    public static BlindIndex index(String context) {
        return index(context, 0);
    }

    /**
     * The same with another of the keys, while the key is being changed.
     *
     * @param context the context of the column, such as {@code customers.iban}
     * @param key which key: 0 is the first
     * @return its index; not to be closed
     */
    public static BlindIndex index(String context, int key) {
        Setting now = setting();
        List<byte[]> own = now.columnIndexKeys.get(context);
        List<byte[]> keys = own != null ? own : now.indexKeys;
        if (key < 0 || key >= keys.size()) {
            throw new IllegalStateException("no key number " + key + " for the fingerprints of " + context + ": there are "
                + keys.size() + "; set kmipkit.envelope.column-index-keys[" + context + "] or kmipkit.envelope.index-keys, "
                + "or call KmipFieldEncryption.use(envelope, pool, indexKeys, columnIndexKeys)");
        }
        Column column = new Column(context, key);
        BlindIndex index = now.indexes.get(column);
        if (index != null) {
            return index;
        }
        // Not inside of the map, where the other threads would wait for this one with no limit.
        try (Client client = now.pool.get()) {
            byte[] name = context.getBytes(StandardCharsets.UTF_8);
            index = own != null ? BlindIndex.openBound(now.envelope, client, keys.get(key), name)
                : new BlindIndex(now.envelope, client, keys.get(key), name);
        }
        BlindIndex first = index;
        boolean stays;
        synchronized (KmipFieldEncryption.class) {
            stays = settings.stream().anyMatch(one -> one == now);
            if (stays) {
                first = now.indexes.putIfAbsent(column, index);
            }
        }
        if (first == null) {
            return index;
        }
        index.close();
        // Its setting was forgotten, or replaced, meanwhile: nobody would close an index put there now.
        return stays ? first : index(context, key);
    }

    /**
     * Forgets this envelope and this pool, with their keys (the starter calls
     * it when its context closes). If they were the ones used, those set before
     * them and not forgotten are used again.
     *
     * @param envelope the envelope given to {@link #use(Envelope, Pool)}
     * @param pool the pool given to {@link #use(Envelope, Pool)}
     */
    public static synchronized void forget(Envelope envelope, Pool pool) {
        Predicate<Setting> these = one -> one.envelope == envelope && one.pool == pool;
        List<Setting> gone = settings.stream().filter(these).toList();
        settings = settings.stream().filter(these.negate()).toList();
        gone.forEach(one -> one.indexes.values().forEach(BlindIndex::close));
    }

    static byte[] seal(byte[] value, byte[] context) {
        Setting now = setting();
        try (Client client = now.pool.get()) {
            return now.envelope.seal(client, value, context);
        }
    }

    static byte[] open(byte[] sealed, byte[] context) {
        Setting now = setting();
        try (Client client = now.pool.get()) {
            return now.envelope.open(client, sealed, context);
        }
    }

    private static Setting setting() {
        List<Setting> now = settings;
        if (now.isEmpty()) {
            throw new IllegalStateException("no envelope for the encrypted columns: set kmipkit.envelope.key, "
                + "mark one of several Envelope or Pool beans @Primary, or call KmipFieldEncryption.use(envelope, pool)");
        }
        return now.getLast();
    }
}
