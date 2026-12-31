package io.github.kmipkit;

/**
 * The shortcut of <em>Derive Key</em>: what {@code deriveAesKeyHkdf} returns. The attributes given
 * ({@link #name(String)}, {@link #attribute(Item)}) are of the new key. Rust:
 * {@code Call<DeriveKeyRequest>}. From 2.0.0 on.
 *
 * @param <T> what {@link #send()} returns: {@link DeriveKeyResponse}, or its future
 */
public final class DeriveKeyCall<T> extends NamedCall<DeriveKeyRequest, T, DeriveKeyCall<T>> {
    DeriveKeyCall(DeriveKeyRequest request, Via<DeriveKeyRequest, T> via) {
        super(request, via, DeriveKeyRequest::attributes, DeriveKeyRequest::attributes);
    }

    @Override
    DeriveKeyCall<T> self() {
        return this;
    }

    /**
     * Makes the new key Active, ready to use, in this one request: as
     * {@link RegisterCall#active()}. Rust: {@code .active()}.
     *
     * @return this shortcut
     */
    public DeriveKeyCall<T> active() {
        attributes().addActive().settled();
        return this;
    }
}
