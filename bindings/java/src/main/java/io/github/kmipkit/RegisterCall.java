package io.github.kmipkit;

import io.github.kmipkit.spec.Tag;

/**
 * The shortcut of <em>Register</em>: what {@code register(object)} returns.
 * Rust: {@code Call<RegisterRequest>}.
 *
 * <pre>{@code
 * Item object = Structures.symmetricKey(Structures.keyBlock(
 *     KeyFormatType.RAW, material, CryptographicAlgorithm.AES, 256));
 * RegisterResponse registered = client.register(object)
 *     .name("imported")
 *     .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
 *     .send();
 * }</pre>
 *
 * @param <T> what {@link #send()} returns: {@link RegisterResponse}, or its future
 */
public final class RegisterCall<T> extends NamedCall<RegisterRequest, T, RegisterCall<T>> {
    RegisterCall(RegisterRequest request, Via<RegisterRequest, T> via) {
        super(request, via, RegisterRequest::attributes, RegisterRequest::attributes);
    }

    @Override
    RegisterCall<T> self() {
        return this;
    }

    /**
     * Says what the object may be used for: the attribute <em>Cryptographic
     * Usage Mask</em>. Rust: {@code .usage(mask)}.
     *
     * @param mask bits of {@link io.github.kmipkit.spec.CryptographicUsageMask}
     * @return this shortcut
     */
    public RegisterCall<T> usage(int mask) {
        attributes().addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, mask);
        return this;
    }
}
