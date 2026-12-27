package io.github.kmipkit;

import java.io.Serializable;
import java.util.Objects;

/**
 * A <em>Unique Identifier</em>: almost always the text a server gave
 * ({@link #of(String)}); the other forms KMIP allows are the other kinds.
 *
 * @param text the text, for the kinds that have one ({@link IdKind#TEXT},
 *     {@link IdKind#REFERENCE}, {@link IdKind#NAME}); null otherwise
 * @param kind which form it is
 * @param number the value of the <em>Unique Identifier</em> enumeration
 *     ({@link IdKind#PLACEHOLDER}) or the index ({@link IdKind#INDEX}); 0 otherwise
 */
public record Id(String text, IdKind kind, int number) implements Serializable {
    /** Checks that the identifier has what its kind needs. */
    public Id {
        Objects.requireNonNull(kind, "kind");
        boolean textual = kind == IdKind.TEXT || kind == IdKind.REFERENCE || kind == IdKind.NAME;
        if (textual && text == null) {
            throw new IllegalArgumentException("an identifier of kind " + kind + " has a text");
        }
    }

    /**
     * The identifier a server gave.
     *
     * @param text the identifier
     * @return the identifier
     */
    public static Id of(String text) {
        return new Id(Objects.requireNonNull(text, "text"), IdKind.TEXT, 0);
    }

    /**
     * The text of {@code id}, for {@code what} takes only an identifier a
     * server gave.
     *
     * @throws IllegalArgumentException if it is of another kind
     */
    static String serverText(Id id, String what) {
        if (Objects.requireNonNull(id, "id").kind() != IdKind.TEXT) {
            throw new IllegalArgumentException(what + " takes the identifier a server returned, not " + id);
        }
        return id.text();
    }

    /**
     * A value of the <em>Unique Identifier</em> enumeration: the object of an
     * earlier operation of the batch.
     *
     * @param value a value of {@link io.github.kmipkit.spec.UniqueIdentifier}
     *     ({@code ID_PLACEHOLDER}...)
     * @return the identifier
     */
    public static Id placeholder(int value) {
        return new Id(null, IdKind.PLACEHOLDER, value);
    }

    /**
     * The nth identifier of the batch.
     *
     * @param index the index
     * @return the identifier
     */
    public static Id index(int index) {
        return new Id(null, IdKind.INDEX, index);
    }

    /**
     * A <em>Reference</em> (KMIP 3.0).
     *
     * @param text the reference
     * @return the identifier
     */
    public static Id reference(String text) {
        return new Id(text, IdKind.REFERENCE, 0);
    }

    /**
     * A <em>Name Reference</em> (KMIP 3.0): the <em>Name</em> of the object.
     *
     * @param name the name
     * @return the identifier
     */
    public static Id name(String name) {
        return new Id(name, IdKind.NAME, 0);
    }

    /** The text, for an identifier a server gave; the kind and number otherwise. */
    @Override
    public String toString() {
        return switch (kind) {
            case TEXT -> text;
            case REFERENCE, NAME -> kind + ":" + text;
            case PLACEHOLDER, INDEX -> kind + ":" + number;
        };
    }
}
