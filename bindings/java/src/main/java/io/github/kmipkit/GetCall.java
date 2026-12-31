package io.github.kmipkit;

import java.util.Objects;

/**
 * The shortcut of <em>Get</em>: what {@code get(id)} returns. Without
 * refinement the server returns the object in the form it chooses. Rust:
 * {@code Call<GetRequest>}.
 *
 * <pre>{@code
 * GetResponse got = client.get(publicKey).keyFormat(KeyFormatType.PKCS_1).send();
 * }</pre>
 *
 * @param <T> what {@link #send()} returns: {@link GetResponse}, or its future
 */
public final class GetCall<T> extends Shortcut<GetRequest, T, GetCall<T>> {
    GetCall(GetRequest request, Via<GetRequest, T> via) {
        super(request, via);
    }

    @Override
    GetCall<T> self() {
        return this;
    }

    /**
     * Asks for the key in this format: <em>Key Format Type</em>. Rust:
     * {@code .key_format(format)}.
     *
     * @param format a value of {@link io.github.kmipkit.spec.KeyFormatType}
     * @return this shortcut
     */
    public GetCall<T> keyFormat(int format) {
        request().keyFormatType(format);
        return this;
    }

    /**
     * Asks for a key that was registered wrapped either as registered or
     * unwrapped: <em>Key Wrap Type</em>. Rust: {@code .key_wrap_type(type)}.
     *
     * @param wrapType a value of {@link io.github.kmipkit.spec.KeyWrapType}
     * @return this shortcut
     */
    public GetCall<T> keyWrapType(int wrapType) {
        request().keyWrapType(wrapType);
        return this;
    }

    /**
     * Asks for an elliptic curve public key with this compression: <em>Key
     * Compression Type</em>. Rust: {@code .key_compression(type)}.
     *
     * @param compression a value of {@link io.github.kmipkit.spec.KeyCompressionType}
     * @return this shortcut
     */
    public GetCall<T> keyCompression(int compression) {
        request().keyCompressionType(compression);
        return this;
    }

    /**
     * Asks the server to wrap the key before returning it: the <em>Key
     * Wrapping Specification</em> item (docs/java/keys.md shows one). Rust:
     * {@code .wrapped_with(specification)}.
     *
     * @param specification the <em>Key Wrapping Specification</em>
     * @return this shortcut
     */
    public GetCall<T> wrappedWith(Item specification) {
        request().keyWrappingSpecification(Objects.requireNonNull(specification, "specification"));
        return this;
    }

    /**
     * {@link #wrappedWith(Item)}, with a structure by its fields too. From 1.7.0 on.
     *
     * @param specification the item, or the structure
     * @return the shortcut, to refine and {@code send()}
     */
    public GetCall<T> wrappedWith(ItemSource specification) {
        return wrappedWith(Starts.item(specification));
    }
}
