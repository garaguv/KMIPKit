package io.github.kmipkit;

import java.util.Objects;

/**
 * The shortcut of <em>Encrypt</em>: what {@code encrypt(id, data)} returns.
 * Rust: {@code Call<EncryptRequest>}.
 *
 * <pre>{@code
 * EncryptResponse encrypted = client.encrypt(key, data)
 *     .parameters(new CryptographicParameters().blockCipherMode(BlockCipherMode.GCM)
 *         .ivLength(96).tagLength(16).item())
 *     .additionalData("customer 42".getBytes(StandardCharsets.UTF_8))
 *     .send();
 * }</pre>
 *
 * @param <T> what {@link #send()} returns: {@link EncryptResponse}, or its future
 */
public final class EncryptCall<T> extends CryptographicCall<EncryptRequest, T, EncryptCall<T>> {
    private static final Fields<EncryptRequest> FIELDS = new Fields<>(EncryptRequest::cryptographicParameters,
        EncryptRequest::initIndicator, EncryptRequest::correlationValue, EncryptRequest::finalIndicator);

    EncryptCall(EncryptRequest request, Via<EncryptRequest, T> via) {
        super(request, via, FIELDS);
    }

    @Override
    EncryptCall<T> self() {
        return this;
    }

    /**
     * Gives the IV, counter or nonce, if the mode needs one and the server
     * should not generate it: <em>IV/Counter/Nonce</em>. Rust: {@code .iv(bytes)}.
     *
     * @param iv the bytes
     * @return this shortcut
     */
    public EncryptCall<T> iv(byte[] iv) {
        request().ivCounterNonce(Objects.requireNonNull(iv, "iv"));
        return this;
    }

    /**
     * Gives additional data to authenticate but not encrypt (AEAD modes):
     * <em>Authenticated Encryption Additional Data</em>. Rust:
     * {@code .additional_data(bytes)}.
     *
     * @param data the bytes
     * @return this shortcut
     */
    public EncryptCall<T> additionalData(byte[] data) {
        request().authenticatedEncryptionAdditionalData(Objects.requireNonNull(data, "data"));
        return this;
    }
}
