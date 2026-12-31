package io.github.kmipkit;

import java.util.Objects;

/**
 * What {@link Client#encryptAesGcm(String, byte[])} and
 * {@link Client#encryptChaCha20Poly1305(String, byte[])} give: the encrypted data
 * and all that decrypting it needs, but the additional data if there was any. None
 * of it is a secret. To keep it, a program stores the four fields as it likes, and
 * makes it again from them.
 *
 * <p>For files, for data of any size and for what another program has to open, there
 * is {@link Envelope}, which has a format of its own. From 2.0.0 on.
 *
 * @param key the key it was encrypted with
 * @param iv the nonce that the server made, of 12 bytes
 * @param data the encrypted data, as long as the data was
 * @param tag the authentication tag, of 16 bytes
 */
public record EncryptedData(Id key, byte[] iv, byte[] data, byte[] tag) {
    /** Each is required. */
    public EncryptedData {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(iv, "iv");
        Objects.requireNonNull(data, "data");
        Objects.requireNonNull(tag, "tag");
    }

    /**
     * With the key by its identifier, as text.
     *
     * @param key the identifier of the key
     * @param iv the nonce
     * @param data the encrypted data
     * @param tag the authentication tag
     */
    public EncryptedData(String key, byte[] iv, byte[] data, byte[] tag) {
        this(Id.of(key), iv, data, tag);
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof EncryptedData that && Show.same(key, that.key) && Show.same(iv, that.iv)
            && Show.same(data, that.data) && Show.same(tag, that.tag);
    }

    @Override
    public int hashCode() {
        return Show.hash(key, iv, data, tag);
    }

    @Override
    public String toString() {
        return "EncryptedData[key=" + key + ", " + data.length + " bytes]";
    }
}
