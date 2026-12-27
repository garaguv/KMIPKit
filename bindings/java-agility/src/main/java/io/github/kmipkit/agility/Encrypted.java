package io.github.kmipkit.agility;

import io.github.kmipkit.EncryptResponse;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import java.util.Arrays;
import java.util.Objects;

/**
 * Data a key encrypted, and all that <em>Decrypt</em> needs: what a program
 * keeps, whole. A field the data does not have is null. The arrays are not
 * copied.
 *
 * @param uniqueIdentifier the identifier of the key, and not its name, which
 *     will lead to another
 * @param data the ciphertext
 * @param ivCounterNonce its <em>IV/Counter/Nonce</em>
 * @param authenticatedEncryptionTag its <em>Authenticated Encryption Tag</em>
 * @param authenticatedEncryptionAdditionalData what was authenticated with it
 * @param cryptographicParameters those it was encrypted with; null for the
 *     key's own
 * @param reference whether {@code uniqueIdentifier} is a <em>Reference</em> of KMIP 3.0, as a server that
 *     names its keys so gives it, and not an <em>Identifier</em>. From 1.4.0 on, with
 *     {@code kmipkit_agility_c} 1.3.0
 */
public record Encrypted(String uniqueIdentifier, byte[] data, byte[] ivCounterNonce,
        byte[] authenticatedEncryptionTag, byte[] authenticatedEncryptionAdditionalData,
        Item cryptographicParameters, boolean reference) {
    /** Checks that there is data, and a key. */
    public Encrypted {
        Objects.requireNonNull(uniqueIdentifier, "uniqueIdentifier");
        Objects.requireNonNull(data, "data");
    }

    /**
     * With the identifier of a key, as before 1.4.0.
     *
     * @param uniqueIdentifier the identifier of the key
     * @param data the ciphertext
     * @param ivCounterNonce its <em>IV/Counter/Nonce</em>, or null
     * @param authenticatedEncryptionTag its <em>Authenticated Encryption Tag</em>, or null
     * @param authenticatedEncryptionAdditionalData what was authenticated with it, or null
     * @param cryptographicParameters those it was encrypted with, or null
     */
    public Encrypted(String uniqueIdentifier, byte[] data, byte[] ivCounterNonce, byte[] authenticatedEncryptionTag,
            byte[] authenticatedEncryptionAdditionalData, Item cryptographicParameters) {
        this(uniqueIdentifier, data, ivCounterNonce, authenticatedEncryptionTag,
            authenticatedEncryptionAdditionalData, cryptographicParameters, false);
    }

    /**
     * With a key that may be a reference. From 1.4.0 on.
     *
     * @param uniqueIdentifier {@link Id#of} or {@link Id#reference}
     * @param data the ciphertext
     * @param ivCounterNonce its <em>IV/Counter/Nonce</em>, or null
     * @param authenticatedEncryptionTag its <em>Authenticated Encryption Tag</em>, or null
     * @param authenticatedEncryptionAdditionalData what was authenticated with it, or null
     * @param cryptographicParameters those it was encrypted with, or null
     */
    public Encrypted(Id uniqueIdentifier, byte[] data, byte[] ivCounterNonce, byte[] authenticatedEncryptionTag,
            byte[] authenticatedEncryptionAdditionalData, Item cryptographicParameters) {
        this(uniqueIdentifier.text(), data, ivCounterNonce, authenticatedEncryptionTag,
            authenticatedEncryptionAdditionalData, cryptographicParameters,
            Native.isReference(uniqueIdentifier, "uniqueIdentifier"));
    }

    /**
     * The key as a request of the core takes it. From 1.4.0 on.
     *
     * @return the identifier, or the reference
     */
    public Id id() {
        return reference ? Id.reference(uniqueIdentifier) : Id.of(uniqueIdentifier);
    }

    /**
     * What <em>Encrypt</em> answered, with what an answer does not have.
     *
     * @param answer the answer, which has to name the key with the identifier
     *     the server assigned, or a <em>Reference</em> of KMIP 3.0 to it: a
     *     <em>Name</em> will lead to another key
     * @param additionalData the <em>Authenticated Encryption Additional
     *     Data</em> of the request, or null
     * @param cryptographicParameters those of the request, or null
     * @return the data, to keep
     * @throws IllegalArgumentException if the answer names the key in another way
     */
    public static Encrypted of(EncryptResponse answer, byte[] additionalData, Item cryptographicParameters) {
        return new Encrypted(
            Guard.named(answer.uniqueIdentifier()),
            answer.data(), answer.ivCounterNonce(), answer.authenticatedEncryptionTag(), additionalData,
            cryptographicParameters);
    }

    private Object[] fields() {
        return new Object[] {id(), data, ivCounterNonce, authenticatedEncryptionTag,
            authenticatedEncryptionAdditionalData, cryptographicParameters};
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof Encrypted that && Arrays.deepEquals(fields(), that.fields());
    }

    @Override
    public int hashCode() {
        return Arrays.deepHashCode(fields());
    }

    /** The key, and how many bytes: never the bytes. */
    @Override
    public String toString() {
        return "Encrypted[" + id() + ", <" + data.length + " bytes>]";
    }
}
