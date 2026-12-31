package io.github.kmipkit;

/**
 * The shortcut of <em>Import</em>: what {@code importWrappedKey} returns. The attributes given
 * ({@link #name(String)}, {@link #attribute(Item)}) are of the new key. Rust:
 * {@code Call<ImportRequest>}. From 2.0.0 on.
 *
 * @param <T> what {@link #send()} returns: {@link ImportResponse}, or its future
 */
public final class ImportCall<T> extends NamedCall<ImportRequest, T, ImportCall<T>> {
    ImportCall(ImportRequest request, Via<ImportRequest, T> via) {
        super(request, via, ImportRequest::attributes, ImportRequest::attributes);
    }

    @Override
    ImportCall<T> self() {
        return this;
    }

    /**
     * Makes the new key Active, ready to use, in this one request: as
     * {@link RegisterCall#active()}. Rust: {@code .active()}.
     *
     * @return this shortcut
     */
    public ImportCall<T> active() {
        attributes().addActive().settled();
        return this;
    }
}
