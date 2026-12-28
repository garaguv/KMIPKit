package io.github.kmipkit.spring.jpa;

import io.github.kmipkit.BlindIndex;
import io.github.kmipkit.Client;
import io.github.kmipkit.Envelope;
import io.github.kmipkit.Pool;
import java.nio.charset.StandardCharsets;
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

    private record Setting(Envelope envelope, Pool pool, List<byte[]> indexKeys, Map<Column, BlindIndex> indexes) {}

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
     * @param indexKeys what {@link BlindIndex#newKey} gave: one, or two while it is being changed
     */
    public static synchronized void use(Envelope envelope, Pool pool, List<byte[]> indexKeys) {
        Setting now = new Setting(Objects.requireNonNull(envelope, "envelope"), Objects.requireNonNull(pool, "pool"),
            indexKeys.stream().map(byte[]::clone).toList(), new ConcurrentHashMap<>());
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
        if (key < 0 || key >= now.indexKeys.size()) {
            throw new IllegalStateException("no key number " + key + " for the fingerprints of " + context + ": there are "
                + now.indexKeys.size() + "; set kmipkit.envelope.index-keys, "
                + "or call KmipFieldEncryption.use(envelope, pool, indexKeys)");
        }
        Column column = new Column(context, key);
        BlindIndex index = now.indexes.get(column);
        if (index != null) {
            return index;
        }
        // Not inside of the map, where the other threads would wait for this one with no limit.
        try (Client client = now.pool.get()) {
            index = new BlindIndex(now.envelope, client, now.indexKeys.get(key), context.getBytes(StandardCharsets.UTF_8));
        }
        BlindIndex first = now.indexes.putIfAbsent(column, index);
        if (first == null) {
            return index;
        }
        index.close();
        return first;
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
