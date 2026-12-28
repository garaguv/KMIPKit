package io.github.kmipkit.agility;

import io.github.kmipkit.Item;
import java.util.List;

/**
 * The options of {@link Guard#reencrypt(io.github.kmipkit.Client, String,
 * String, Encrypted, ReencryptOptions)}.
 *
 * @param throughTheClient whether the plaintext may come to this program and
 *     go back, if the server cannot do without it
 * @param cryptographicParameters those of the new data; null for the key's
 *     own. For a mode with an IV, with <em>Random IV</em>
 * @param oldKeys the old keys whose data is encrypted again, each with the
 *     parameters of its data: the key and the parameters that the data says have
 *     to be those of one of them. Without any, the key has to be the one in use,
 *     or one it replaced, as the server's links say, and the data has to have a
 *     tag that the server checks. From 1.6.0 on
 */
public record ReencryptOptions(boolean throughTheClient, Item cryptographicParameters, List<OldKey> oldKeys) {
    /** Copies the list. */
    public ReencryptOptions {
        oldKeys = List.copyOf(oldKeys);
    }

    /** The plaintext does not leave the server, and the parameters are the key's own. */
    public ReencryptOptions() {
        this(false, null);
    }

    /**
     * Without old keys, as before 1.6.0.
     *
     * @param throughTheClient whether the plaintext may come to this program
     * @param cryptographicParameters those of the new data, or null
     */
    public ReencryptOptions(boolean throughTheClient, Item cryptographicParameters) {
        this(throughTheClient, cryptographicParameters, List.of());
    }

    /**
     * The same, with {@code allowed} for {@link #throughTheClient()}.
     *
     * @param allowed whether the plaintext may come
     * @return the options
     */
    public ReencryptOptions throughTheClient(boolean allowed) {
        return new ReencryptOptions(allowed, cryptographicParameters, oldKeys);
    }

    /**
     * The same, with these {@link #cryptographicParameters()}.
     *
     * @param parameters the <em>Cryptographic Parameters</em>
     * @return the options
     */
    public ReencryptOptions cryptographicParameters(Item parameters) {
        return new ReencryptOptions(throughTheClient, parameters, oldKeys);
    }

    /**
     * The same, with these {@link #oldKeys()}. From 1.6.0 on.
     *
     * @param keys the old keys, each with the parameters of its data
     * @return the options
     */
    public ReencryptOptions oldKeys(List<OldKey> keys) {
        return new ReencryptOptions(throughTheClient, cryptographicParameters, keys);
    }
}
