package io.github.kmipkit;

import java.util.Objects;

/**
 * The name of a vendor attribute: its <em>Vendor Identification</em> and its
 * <em>Attribute Name</em>. The names of a product are constants of this class
 * ({@code Cosmian.Attribute.REQUESTED_VALIDITY_DAYS}); any other is
 * {@code VendorAttributeName.of("example", "tier")}.
 * Rust: {@code VendorAttributeName}.
 *
 * @param vendorIdentification the <em>Vendor Identification</em>
 * @param attributeName the <em>Attribute Name</em>
 */
public record VendorAttributeName(String vendorIdentification, String attributeName) {
    /**
     * The name of a vendor attribute; neither part can be null.
     */
    public VendorAttributeName {
        Objects.requireNonNull(vendorIdentification, "vendorIdentification");
        Objects.requireNonNull(attributeName, "attributeName");
    }

    /**
     * The name of a vendor attribute.
     *
     * @param vendorIdentification the <em>Vendor Identification</em>
     * @param attributeName the <em>Attribute Name</em>
     * @return the name
     */
    public static VendorAttributeName of(String vendorIdentification, String attributeName) {
        return new VendorAttributeName(vendorIdentification, attributeName);
    }

    /** The item with this tag that names the attribute, with what is given after the name. */
    Item item(int tag, Item... more) {
        Item[] fields = new Item[2 + more.length];
        fields[0] = Item.text(io.github.kmipkit.spec.Tag.VENDOR_IDENTIFICATION, vendorIdentification);
        fields[1] = Item.text(io.github.kmipkit.spec.Tag.ATTRIBUTE_NAME, attributeName);
        System.arraycopy(more, 0, fields, 2, more.length);
        return Item.structure(tag, fields);
    }
}
