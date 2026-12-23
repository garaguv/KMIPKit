package io.github.kmipkit.spring.jpa;

import io.github.kmipkit.Client;
import io.github.kmipkit.Envelope;
import io.github.kmipkit.Pool;
import java.util.List;
import java.util.Objects;
import java.util.stream.Stream;

/**
 * The envelope and the pool the converters of this package seal and open
 * with. A JPA provider makes converters itself, without Spring, so they
 * find these here: the starter sets them when the context has an
 * {@link Envelope} and a {@link Pool}; a program without Spring calls
 * {@link #use(Envelope, Pool)} before it opens its entity manager factory.
 */
public final class KmipFieldEncryption {
    private record Setting(Envelope envelope, Pool pool) {}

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
        Setting now = new Setting(Objects.requireNonNull(envelope, "envelope"), Objects.requireNonNull(pool, "pool"));
        settings = Stream.concat(settings.stream().filter(one -> !one.equals(now)), Stream.of(now)).toList();
    }

    /**
     * Forgets this envelope and this pool (the starter calls it when its
     * context closes). If they were the ones used, those set before them and
     * not forgotten are used again.
     *
     * @param envelope the envelope given to {@link #use(Envelope, Pool)}
     * @param pool the pool given to {@link #use(Envelope, Pool)}
     */
    public static synchronized void forget(Envelope envelope, Pool pool) {
        settings = settings.stream().filter(one -> one.envelope != envelope || one.pool != pool).toList();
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
