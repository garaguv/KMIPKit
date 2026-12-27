package io.github.kmipkit;

/**
 * The shortcut of <em>Re-key</em>: what {@code reKey(id)} returns. The
 * attributes given ({@link #name(String)}, {@link #attribute(Item)}) are for
 * the new key. Rust: {@code Call<ReKeyRequest>}.
 *
 * @param <T> what {@link #send()} returns: {@link ReKeyResponse}, or its future
 */
public final class ReKeyCall<T> extends NamedCall<ReKeyRequest, T, ReKeyCall<T>> {
    ReKeyCall(ReKeyRequest request, Via<ReKeyRequest, T> via) {
        super(request, via, ReKeyRequest::attributes, ReKeyRequest::attributes);
    }

    @Override
    ReKeyCall<T> self() {
        return this;
    }
}
