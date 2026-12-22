package io.github.kmipkit.spring.jpa;

import io.github.kmipkit.Client;
import io.github.kmipkit.Envelope;
import io.github.kmipkit.Pool;
import java.util.Objects;

/**
 * The envelope and the pool the converters of this package seal and open
 * with. A JPA provider makes converters itself, without Spring, so they
 * find these here: the starter sets them when the context has an
 * {@link Envelope} and a {@link Pool}; a program without Spring calls
 * {@link #use(Envelope, Pool)} before it opens its entity manager factory.
 */
public final class KmipFieldEncryption {
    private record Setting(Envelope envelope, Pool pool) {}

    private static volatile Setting setting;

    private KmipFieldEncryption() {}

    /**
     * Sets the envelope and the pool the converters use from now on, in the
     * whole program.
     *
     * @param envelope the envelope, with the KMS key of the columns
     * @param pool the pool each value takes a client from
     */
    public static synchronized void use(Envelope envelope, Pool pool) {
        setting = new Setting(Objects.requireNonNull(envelope, "envelope"), Objects.requireNonNull(pool, "pool"));
    }

    /**
     * Forgets the envelope and the pool, if they are these (the starter
     * calls it when its context closes).
     *
     * @param envelope the envelope given to {@link #use(Envelope, Pool)}
     * @param pool the pool given to {@link #use(Envelope, Pool)}
     */
    public static synchronized void forget(Envelope envelope, Pool pool) {
        Setting now = setting;
        if (now != null && now.envelope == envelope && now.pool == pool) {
            setting = null;
        }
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
        Setting now = setting;
        if (now == null) {
            throw new IllegalStateException("no envelope for the encrypted columns: set kmipkit.envelope.key, "
                + "mark one of several Envelope beans @Primary, or call KmipFieldEncryption.use(envelope, pool)");
        }
        return now;
    }
}
