package io.github.kmipkit;

import io.github.kmipkit.spec.Tag;

/**
 * The shortcut of <em>Create</em>: what {@code create(objectType)},
 * {@code createSymmetricKey(algorithm, length)} and {@code createAesKey(length)}
 * return. Rust: {@code Call<CreateRequest>}.
 *
 * <pre>{@code
 * CreateResponse created = client.createAesKey(256)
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
        attributes().addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, mask);
        return this;
    }
}
