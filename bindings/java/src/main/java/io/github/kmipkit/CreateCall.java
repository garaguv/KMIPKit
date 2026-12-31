package io.github.kmipkit;

import io.github.kmipkit.spec.Tag;

/**
 * The shortcut of <em>Create</em>: what {@code create(objectType)},
 * {@code createSymmetricKey(algorithm, length, purpose)} and {@code createAesKey(length, purpose)}
 * return. Rust: {@code Call<CreateRequest>}.
 *
 * <pre>{@code
 * CreateResponse created = client.createAesKey(256, KeyPurpose.ENCRYPT)
 *     .name("backups")
 *     .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
 *     .send();
 * }</pre>
 *
 * @param <T> what {@link #send()} returns: {@link CreateResponse}, or its future
 */
public final class CreateCall<T> extends NamedCall<CreateRequest, T, CreateCall<T>> {
    CreateCall(CreateRequest request, Via<CreateRequest, T> via) {
        super(request, via, CreateRequest::attributes, CreateRequest::attributes);
    }

    @Override
    CreateCall<T> self() {
        return this;
    }

    /**
     * Says what the new object may be used for: the attribute
     * <em>Cryptographic Usage Mask</em>, for example
     * {@code CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT}.
     * Rust: {@code .usage(mask)}.
     *
     * @param mask bits of {@link io.github.kmipkit.spec.CryptographicUsageMask}
     * @return this shortcut
     */
    public CreateCall<T> usage(int mask) {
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
    public CreateCall<T> active() {
        attributes().addActive().settled();
        return this;
    }
}
