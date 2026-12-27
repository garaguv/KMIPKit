package io.github.kmipkit.verify.checks;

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
        s.check(Area.VENDOR_COSMIAN, "Opaque Data Type: Vendor", "100 bytes",
            "Register (Opaque Object, Opaque Data Type 0x80123456); Get", Vendors::opaque);
        record Pair(int algorithm, int bits, int curve) {}
        for (Pair pair : List.of(
                new Pair(CryptographicAlgorithm.ED25519, 256, Cosmian.RECOMMENDED_CURVE_CURVE_ED25519),
                new Pair(CryptographicAlgorithm.ED448, 456, Cosmian.RECOMMENDED_CURVE_CURVE_ED448))) {
            s.check(Area.VENDOR_COSMIAN, "Recommended Curve: Curve Ed25519 and Curve Ed448",
                Kit.enumName(Tag.CRYPTOGRAPHIC_ALGORITHM, pair.algorithm()),
                "Create Key Pair; Get Attributes (Cryptographic Domain Parameters) of the public key",
                x -> curve(x, pair.algorithm(), pair.bits(), pair.curve()));
        }
        for (String row : List.of("Those of the product", "Those of --vendor-cases")) {
            s.notRun(Area.VENDOR_CASES, row, "every case", "the requests of the cases", "only the program in Rust");
        }
    }

    private static void opaque(Session s) throws Fail {
        Item object = Item.structure(Tag.OPAQUE_OBJECT,
            Item.enumeration(Tag.OPAQUE_DATA_TYPE, Cosmian.OPAQUE_DATA_TYPE_VENDOR),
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
