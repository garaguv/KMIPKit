package io.github.kmipkit.agility;

import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import java.util.Arrays;
import java.util.Objects;

/**
 * A signature, and what verifies it. The array is not copied.
 *
 * @param publicKey the identifier of the public key of the one that signed
 * @param signature the signature
 * @param cryptographicParameters those it was made with; null for the key's
 *     own. If they come with the data, trust them as little as
 *     {@code publicKey}: somebody else may choose a weak hash
 * @param reference whether {@code publicKey} is a <em>Reference</em> of KMIP 3.0, as a server that names its
 *     keys so gives it, and not an <em>Identifier</em>. From 1.4.0 on, with {@code kmipkit_agility_c} 1.3.0
 */
public record KeySignature(String publicKey, byte[] signature, Item cryptographicParameters, boolean reference) {
    /** Checks that there is a key and a signature. */
    public KeySignature {
        Objects.requireNonNull(publicKey, "publicKey");
        Objects.requireNonNull(signature, "signature");
    }

    /**
     * With the identifier of a public key, as before 1.4.0.
     *
     * @param publicKey the identifier of the public key
     * @param signature the signature
     * @param cryptographicParameters those it was made with, or null
     */
    public KeySignature(String publicKey, byte[] signature, Item cryptographicParameters) {
        this(publicKey, signature, cryptographicParameters, false);
    }

    /**
     * With a public key that may be a reference. From 1.4.0 on.
     *
     * @param publicKey {@link Id#of} or {@link Id#reference}
     * @param signature the signature
     * @param cryptographicParameters those it was made with, or null
     */
    public KeySignature(Id publicKey, byte[] signature, Item cryptographicParameters) {
        this(publicKey.text(), signature, cryptographicParameters, Native.isReference(publicKey, "publicKey"));
    }

    /**
     * The public key as a request of the core takes it. From 1.4.0 on.
     *
     * @return the identifier, or the reference
     */
    public Id id() {
        return reference ? Id.reference(publicKey) : Id.of(publicKey);
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof KeySignature that && id().equals(that.id())
            && Arrays.equals(signature, that.signature)
            && Objects.equals(cryptographicParameters, that.cryptographicParameters);
    }

    @Override
    public int hashCode() {
        return 31 * publicKey.hashCode() + Arrays.hashCode(signature);
    }

    @Override
    public String toString() {
        return "KeySignature[" + id() + ", <" + signature.length + " bytes>]";
    }
}
