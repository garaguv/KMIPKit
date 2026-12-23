package io.github.kmipkit;

import java.util.Objects;
import java.util.function.BiConsumer;

/**
 * A shortcut of one of the six cryptographic operations: {@link EncryptCall},
 * {@link DecryptCall}, {@link SignCall}, {@link SignatureVerifyCall},
 * {@link MacCall}, {@link MacVerifyCall}. Each takes the
 * <em>Cryptographic Parameters</em> and can carry its data in several
 * requests ({@link #firstPart()}, {@link #nextPart(byte[])},
 * {@link #lastPart()}).
 *
 * @param <Q> the request of the operation
 * @param <T> what {@link #send()} returns
 * @param <S> the class of the shortcut itself
 */
public abstract class CryptographicCall<Q extends Request<?>, T, S extends CryptographicCall<Q, T, S>>
        extends Shortcut<Q, T, S> {
    /** The setters of the request for the fields this class fills. */
    record Fields<Q>(BiConsumer<Q, Item> parameters, BiConsumer<Q, Boolean> init,
            BiConsumer<Q, byte[]> correlation, BiConsumer<Q, Boolean> last) {}

    private final Fields<Q> fields;

    CryptographicCall(Q request, Via<Q, T> via, Fields<Q> fields) {
        super(request, via);
        this.fields = fields;
    }

    /**
     * Gives the <em>Cryptographic Parameters</em> (mode, padding, hashing
     * algorithm...), built with {@link CryptographicParameters#item()};
     * without them, the server uses those of the key. Rust:
     * {@code .parameters(parameters)}.
     *
     * @param parameters the <em>Cryptographic Parameters</em> item
     * @return this shortcut
     */
    public S parameters(Item parameters) {
        fields.parameters().accept(request(), Objects.requireNonNull(parameters, "parameters"));
        return self();
    }

    /**
     * {@link #parameters(Item)} with the item {@code parameters} builds.
     * From 1.3.0 on.
     *
     * @param parameters the <em>Cryptographic Parameters</em>, by their fields
     * @return this shortcut
     */
    public S parameters(CryptographicParameters parameters) {
        return parameters(Objects.requireNonNull(parameters, "parameters").item());
    }

    /**
     * Marks this request as the first of several that carry the data in
     * parts: <em>Init Indicator</em> true. The response has the
     * <em>Correlation Value</em> to give to {@link #nextPart(byte[])}. Rust:
     * {@code .first_part()}.
     *
     * @return this shortcut
     */
    public S firstPart() {
        fields.init().accept(request(), Boolean.TRUE);
        return self();
    }

    /**
     * Continues the operation whose previous response had this
     * <em>Correlation Value</em>. Rust: {@code .next_part(value)}.
     *
     * @param correlationValue the value of the previous response
     * @return this shortcut
     */
    public S nextPart(byte[] correlationValue) {
        fields.correlation().accept(request(), Objects.requireNonNull(correlationValue, "correlationValue"));
        return self();
    }

    /**
     * Marks this request as the last part: <em>Final Indicator</em> true; the
     * response has the final result. Rust: {@code .last_part()}.
     *
     * @return this shortcut
     */
    public S lastPart() {
        fields.last().accept(request(), Boolean.TRUE);
        return self();
    }
}
