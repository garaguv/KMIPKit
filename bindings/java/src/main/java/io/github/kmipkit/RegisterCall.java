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
        attributes().addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, mask).settled();
        return this;
    }

    /**
     * Makes the new object Active, ready to use, in this one request, without an
     * Activate: its Activation Date is one that has passed. The answer does not
     * have the state. If a server does not take the date as one that has passed,
     * the object is there and is Pre-Active: its attribute State says so, and an
     * Activate activates it.
     * A server may refuse the date instead, as PyKMIP 0.11.0 does (Invalid Field):
     * nothing is made then, and the program asks again without it and sends an
     * Activate.
     * Rust: {@code .active()}.
     *
     * @return this shortcut
     */
    public RegisterCall<T> active() {
        attributes().addActive().settled();
        return this;
    }
}
