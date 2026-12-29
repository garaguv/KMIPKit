package io.github.kmipkit.agility;

import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import java.util.Objects;

/**
 * An old key, and how the data under it was encrypted: what the program knows
 * of it, and not what the data says ({@link ReencryptOptions#oldKeys()}). From
 * 1.6.0 on.
 *
 * @param uniqueIdentifier {@link Id#of} or {@link Id#reference}
 * @param cryptographicParameters those the data under it has to say, all of
 *     them; null if it has to say none, and they are the key's own
 */
public record OldKey(Id uniqueIdentifier, Item cryptographicParameters) {
    /** Checks that there is a key. */
    public OldKey {
        Objects.requireNonNull(uniqueIdentifier, "uniqueIdentifier");
        Native.isReference(uniqueIdentifier, "uniqueIdentifier");
    }

    /**
     * With the identifier of a key.
     *
     * @param uniqueIdentifier the identifier of the key
     * @param cryptographicParameters those the data under it has to say, or null
     */
    public OldKey(String uniqueIdentifier, Item cryptographicParameters) {
        this(Id.of(uniqueIdentifier), cryptographicParameters);
    }
}
