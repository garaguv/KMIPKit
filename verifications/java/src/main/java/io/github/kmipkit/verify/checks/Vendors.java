package io.github.kmipkit.verify.checks;

import io.github.kmipkit.Attributes;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.vendors.Cosmian;
import io.github.kmipkit.verify.Area;
import io.github.kmipkit.verify.Fail;
import io.github.kmipkit.verify.Kit;
import io.github.kmipkit.verify.Session;
import java.util.List;

/**
 * What a product adds to KMIP, the one that --vendor names: here what no other
 * check is near to. The rows of its algorithms are where those of KMIP are, in
 * {@link Algorithms}, {@link Objects} and {@link Operations}.
 *
 * <p>The cases in files (docs/vendor-cases.md) are only of the program in Rust.
 */
public final class Vendors {
    private Vendors() {}

    public static void run(Session s) {
        // [vendor-cosmian/vendor-attribute-tag/set-read-and-located]
        // The tag of Cosmian KMS is an attribute of a vendor: it is written, read by its name, and
        // Locate finds the key by its value.
        // KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Locate (6.1.27 in 2.0,
        // 6.1.28 in 2.1, 6.1.34 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="AddAttribute"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <NewAttribute>
        //       <Attribute>
        //         <VendorIdentification type="TextString" value="cosmian"/>
        //         <AttributeName type="TextString" value="tag"/>
        //         <AttributeValue type="TextString" value="[&quot;$NAME_0&quot;]"/>
        //       </Attribute>
        //     </NewAttribute>
        //   </RequestPayload>
        s.check(Area.VENDOR_COSMIAN, "Vendor Attribute: tag", "set, read and located by",
            "Create (AES-256); Add Attribute (the Vendor Attribute); Get Attributes, by its "
                + "name; Locate, by its value, which must find the key and nothing else",
            Vendors::tagSet);
        // [vendor-cosmian/vendor-attribute-tag/deleted]
        // The tag of Cosmian KMS is deleted by its name: it is not read any more, and Locate finds
        // nothing by it.
        // KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Delete Attribute (6.1.13
        // in 2.0 and 2.1, 6.1.18 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="DeleteAttribute"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference>
        //       <VendorIdentification type="TextString" value="cosmian"/>
        //       <AttributeName type="TextString" value="tag"/>
        //     </AttributeReference>
        //   </RequestPayload>
        s.check(Area.VENDOR_COSMIAN, "Vendor Attribute: tag", "deleted",
            "Create (AES-256); Add Attribute (the Vendor Attribute); Delete Attribute, by its "
                + "name; Get Attributes, by its name, and Locate, by its value, which must find "
                + "nothing",
            Vendors::tagDeleted);
        // [vendor-cosmian/opaque-data-type-vendor]
        // An object with the type of opaque data of Cosmian KMS is given back the same.
        // KMIP: Opaque Object (2.3 in 2.0 and 2.1, 2.2.3 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="OpaqueObject"/>
        //     <Attributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <OpaqueObject>
        //       <OpaqueDataType type="Enumeration" value="0x80123456"/>
        //       <OpaqueDataValue type="ByteString" value="(100 bytes)"/>
        //     </OpaqueObject>
        //   </RequestPayload>
        s.check(Area.VENDOR_COSMIAN, "Opaque Data Type: Vendor", "100 bytes",
            "Register (Opaque Object, Opaque Data Type 0x80123456); Get", Vendors::opaque);
        record Pair(int algorithm, int bits, int curve) {}
        for (Pair pair : List.of(
                new Pair(CryptographicAlgorithm.ED25519, 256, Cosmian.RecommendedCurve.CURVE_ED25519),
                new Pair(CryptographicAlgorithm.ED448, 456, Cosmian.RecommendedCurve.CURVE_ED448))) {
            // [vendor-cosmian/curve]
            // The public key says the curve of the pair, with the value that Cosmian KMS adds to
            // those of KMIP.
            // It makes 2 checks: Ed25519 | Ed448.
            // KMIP: Cryptographic Domain Parameters (4.14 in 2.0 and 2.1, 4.16 in 3.0); Recommended
            // Curve Enumeration (11.44 in 2.0, 11.45 in 2.1, 11.47 in 3.0).
            // It sends, in KMIP 2.1, for Ed25519:
            //   <Operation type="Enumeration" value="GetAttributes"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <AttributeReference type="Enumeration" value="CryptographicDomainParameters"/>
            //   </RequestPayload>
            s.check(Area.VENDOR_COSMIAN, "Recommended Curve: Curve Ed25519 and Curve Ed448",
                Kit.enumName(Tag.CRYPTOGRAPHIC_ALGORITHM, pair.algorithm()),
                "Create Key Pair; Get Attributes (Cryptographic Domain Parameters) of the public key",
                x -> curve(x, pair.algorithm(), pair.bits(), pair.curve()));
        }
        for (String row : List.of("Those of the product", "Those of --vendor-cases")) {
            s.notRun(Area.VENDOR_CASES, row, "every case", "the requests of the cases", "only the program in Rust");
        }
    }

    /** Its value is a JSON array of texts. */
    private static String json(String tag) {
        return "[\"" + tag + "\"]";
    }

    private record Tagged(String id, String tag) {}

    /** A new key with a tag that no other object has. */
    private static Tagged tagged(Session s) throws Fail {
        String tag = s.name();
        String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        Envelopes.step(s, "Add Attribute", c ->
            c.addAttribute(id, Item.vendorAttribute(Cosmian.Attribute.TAG, json(tag))).send());
        return new Tagged(id, tag);
    }

    /** The tag of an object as the server gives it; empty if it has none. */
    private static String tagOf(Session s, String id) throws Fail {
        Item value = Envelopes.step(s, "Get Attributes", c ->
            c.getAttributes(id).attribute(Cosmian.Attribute.TAG).send()).attributes()
            .vendorAttribute(Cosmian.Attribute.TAG);
        return value == null ? "" : value.textValue();
    }

    private static List<Id> withTheTag(Session s, String tag) throws Fail {
        return Operations.locate(s, new Attributes().addVendorAttribute(Cosmian.Attribute.TAG, json(tag)));
    }

    private static void tagSet(Session s) throws Fail {
        Tagged key = tagged(s);
        String read = tagOf(s, key.id());
        Session.ensure(read.contains(key.tag()),
            () -> "Get Attributes returned " + read + ", without the tag " + key.tag());
        List<Id> found = withTheTag(s, key.tag());
        Session.ensure(found.size() == 1 && key.id().equals(Kit.text(found.get(0))),
            () -> "Locate by the tag found " + found.size() + " objects, and not the key alone");
    }

    private static void tagDeleted(Session s) throws Fail {
        Tagged key = tagged(s);
        Envelopes.step(s, "Delete Attribute", c -> c.deleteAttribute(key.id(), Cosmian.Attribute.TAG).send());
        String read = tagOf(s, key.id());
        Session.ensure(!read.contains(key.tag()),
            () -> "Get Attributes returned " + read + " after Delete Attribute");
        Session.ensure(withTheTag(s, key.tag()).isEmpty(),
            "Locate by the tag finds the key after Delete Attribute");
    }

    private static void opaque(Session s) throws Fail {
        Item object = Item.structure(Tag.OPAQUE_OBJECT,
            Item.enumeration(Tag.OPAQUE_DATA_TYPE, Cosmian.OpaqueDataType.VENDOR),
            Item.bytes(Tag.OPAQUE_DATA_VALUE, Kit.bytes(21, 100)));
        Item got = Kit.get(s, Kit.register(s, object, null));
        Session.ensure(got.equals(object), () -> "Get returned " + Kit.describe(got));
    }

    private static void curve(Session s, int algorithm, int bits, int wanted) throws Fail {
        Kit.Pair pair = Kit.keyPair(s, algorithm, bits, 0, CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY);
        Item found = Kit.attribute(s, pair.publicId(), Tag.CRYPTOGRAPHIC_DOMAIN_PARAMETERS);
        int curve = found == null ? 0 : Kit.childEnumeration(found, Tag.RECOMMENDED_CURVE);
        Session.ensure(curve != 0, "the public key has no Recommended Curve");
        Session.ensure(curve == wanted, () -> "the Recommended Curve is " + Kit.enumName(Tag.RECOMMENDED_CURVE, curve));
    }
}
