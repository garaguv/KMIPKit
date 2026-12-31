package io.github.kmipkit;

import java.util.Objects;
import java.util.function.BiConsumer;
import java.util.function.Function;

/**
 * A shortcut whose request has a list of attributes: those of the new object
 * ({@link CreateCall}, {@link RegisterCall}, {@link ReKeyCall},
 * {@link CertifyCall}), of both keys ({@link CreateKeyPairCall}: the
 * <em>Common Attributes</em>), or those to look for ({@link LocateCall}).
 * The attributes are added after those the shortcut fills, in the order
 * given.
 *
 * @param <Q> the request of the operation
 * @param <T> what {@link #send()} returns
 * @param <S> the class of the shortcut itself
 */
public abstract class AttributesCall<Q extends Request<?>, T, S extends AttributesCall<Q, T, S>>
        extends Shortcut<Q, T, S> {
    private final Function<Q, Attributes> list;
    private final BiConsumer<Q, Attributes> setList;

    /** {@code list} reads the list of the request, {@code setList} sets it. */
    AttributesCall(Q request, Via<Q, T> via, Function<Q, Attributes> list, BiConsumer<Q, Attributes> setList) {
        super(request, via);
        this.list = list;
        this.setList = setList;
    }

    /** The list of attributes of the request, made if it has none. */
    final Attributes attributes() {
        Attributes attributes = list.apply(request());
        if (attributes == null) {
            attributes = new Attributes();
            setList.accept(request(), attributes);
        }
        return attributes;
    }

    /**
     * Adds an attribute ({@link Attributes#addItem(Item)}): a value with the
     * tag of its attribute ({@code Item.bool(Tag.EXTRACTABLE, false)}), a
     * structure ({@link CryptographicParameters#item()}), a vendor's
     * attribute. Rust: {@code .attribute(attribute)}.
     *
     * @param attribute the attribute
     * @return this shortcut
     */
    public S attribute(Item attribute) {
        attributes().addItem(Objects.requireNonNull(attribute, "attribute"));
        // Of what is looked for, two dates are a range.
        if (!(this instanceof LocateCall)) {
            attributes().settled();
        }
        return self();
    }

    /**
     * {@link #attribute(Item)}, with a structure by its fields too. From 1.7.0 on.
     *
     * @param attribute the item, or the structure
     * @return the shortcut, to refine and {@code send()}
     */
    public S attribute(ItemSource attribute) {
        return attribute(Starts.item(attribute));
    }

    /**
     * Says for how many years, 1 to 136, what the new object protects has to be safe, and
     * how well, also against a quantum computer ({@link Attributes#addProtection(int, int)}).
     * KMIP does not say what the server does with it: it may refuse the key, which is its
     * error as it came, keep what it was told, or drop it.
     * {@link Client#getProtection(String)} says what it kept.
     * Rust: {@code .protected_for(years, level)}. From 2.0.0 on.
     *
     * @param years the years, of 365.25 days
     * @param level a value of {@link io.github.kmipkit.spec.ProtectionLevel}
     * @return this shortcut
     * @throws KmipException ({@link ErrorKind#INVALID_REQUEST}) for another number of years
     */
    public S protectedFor(int years, int level) {
        attributes().addProtection(years, level);
        return self();
    }

    /**
     * Adds a vendor attribute, by its name and its value
     * ({@link Attributes#addVendorAttribute(VendorAttributeName, Object)}).
     * Rust: {@code .vendor_attribute(name, value)}.
     *
     * @param name the name ({@code VendorAttributeName.of("example", "tier")}, or a constant of a product)
     * @param value the value ({@link Item#vendorAttribute(VendorAttributeName, Object)} says what it can be)
     * @return this shortcut
     */
    public S vendorAttribute(VendorAttributeName name, Object value) {
        attributes().addVendorAttribute(name, value);
        return self();
    }
}
