package io.github.kmipkit.verify.checks;

import io.github.kmipkit.Attributes;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.DecryptRequest;
import io.github.kmipkit.DecryptResponse;
import io.github.kmipkit.EncryptRequest;
import io.github.kmipkit.EncryptResponse;
import io.github.kmipkit.ExportRequest;
import io.github.kmipkit.GetAttributesRequest;
import io.github.kmipkit.GetAttributesResponse;
import io.github.kmipkit.GetRequest;
import io.github.kmipkit.GetResponse;
import io.github.kmipkit.HashRequest;
import io.github.kmipkit.HashResponse;
import io.github.kmipkit.ImportRequest;
import io.github.kmipkit.ImportResponse;
import io.github.kmipkit.Item;
import io.github.kmipkit.MacRequest;
import io.github.kmipkit.MacResponse;
import io.github.kmipkit.QueryRequest;
import io.github.kmipkit.SignatureVerifyRequest;
import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.CertificateRequestType;
import io.github.kmipkit.spec.CertificateType;
import io.github.kmipkit.spec.CredentialType;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.HashingAlgorithm;
import io.github.kmipkit.spec.ItemType;
import io.github.kmipkit.spec.KeyCompressionType;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.LinkType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.PaddingMethod;
import io.github.kmipkit.spec.QueryFunction;
import io.github.kmipkit.spec.RecommendedCurve;
import io.github.kmipkit.spec.SecretDataType;
import io.github.kmipkit.spec.SplitKeyMethod;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.spec.ValidityIndicator;
import io.github.kmipkit.verify.Area;
import io.github.kmipkit.verify.Ec;
import io.github.kmipkit.verify.Fail;
import io.github.kmipkit.verify.Kit;
import io.github.kmipkit.verify.Local;
import io.github.kmipkit.verify.Options;
import io.github.kmipkit.verify.Outcome;
import io.github.kmipkit.verify.Reach;
import io.github.kmipkit.verify.Session;
import io.github.kmipkit.verify.Way;
import java.math.BigInteger;
import java.security.Key;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.DSAParams;
import java.security.interfaces.DSAPrivateKey;
import java.security.interfaces.DSAPublicKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Managed objects, base objects, transparent key structures and key format
 * types. The counterpart of verifications/runners/rust/src/checks/objects.rs and of
 * verifications/runners/c/checks_objects.c, whose report text this one matches: the
 * same checks, in the same order.
 */
public final class Objects {
    private Objects() {}

    private static final int SIGN = CryptographicUsageMask.SIGN;
    private static final int VERIFY = CryptographicUsageMask.VERIFY;

    /** What a private key that is registered to be used may do, and its public key. */
    private static final int PRIVATE_USAGE = SIGN | CryptographicUsageMask.DECRYPT | CryptographicUsageMask.UNWRAP_KEY;
    private static final int PUBLIC_USAGE = VERIFY | CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.WRAP_KEY;

    /** The curve of the EC keys these checks register. */
    private static final Ec.Curve CURVE = Ec.Curve.P256;

    public static void run(Session s) {
        objectTypes(s);
        baseObjects(s);
        transparentKeys(s);
        symmetricFormats(s);
        rsaFormats(s);
        ecFormats(s);
        otherFormats(s);
    }

    // ---- Small things

    /** A number as KMIP writes a Big Integer: two's complement, which is what toByteArray gives. */
    private static Item bigInteger(int tag, BigInteger value) {
        return Item.bigInteger(tag, value.toByteArray());
    }

    /** The number in the Big Integer {@code tag} of a transparent key structure; null if it has none. */
    private static BigInteger numberOf(Item material, int tag) {
        byte[] bytes = Kit.childBytes(material, tag);
        return bytes != null ? new BigInteger(1, bytes) : null;
    }

    static byte[] joined(byte[] first, byte[] second) {
        byte[] out = Arrays.copyOf(first, first.length + second.length);
        System.arraycopy(second, 0, out, first.length, second.length);
        return out;
    }

    /** What an absent Data of a response adds to the parts joined: nothing. */
    private static byte[] orEmpty(byte[] bytes) {
        return bytes != null ? bytes : new byte[0];
    }

    /** The Integer {@code tag} directly inside {@code parent}; -1 if there is none. */
    private static int childInteger(Item parent, int tag) {
        Item child = parent != null ? parent.child(tag) : null;
        Integer value = child != null ? child.integerValue() : null;
        return value != null ? value : -1;
    }

    /** Fails unless Get returned the kind of object {@code tag} is the item of. */
    private static void expectObject(Item object, int tag) throws Fail {
        Session.ensure(object != null && object.tag() == tag, () -> "Get returned a " + Kit.describe(object));
    }

    private static String formatName(int format) {
        return Kit.enumName(Tag.KEY_FORMAT_TYPE, format);
    }

    private static int formatOf(Item block) {
        return Kit.childEnumeration(block, Tag.KEY_FORMAT_TYPE);
    }

    private static void expectFormat(Item block, int format) throws Fail {
        int found = formatOf(block);
        Session.ensure(found == format,
            () -> "the key came in the format " + formatName(found) + ", expected " + formatName(format));
    }

    /** The curve of a Recommended Curve; fails the check for one this suite does not use. */
    private static Ec.Curve curveOf(int recommended) throws Fail {
        Ec.Curve curve = Ec.Curve.ofRecommended(recommended);
        if (curve == null) {
            throw Fail.wrong("the key is on the curve " + Kit.enumName(Tag.RECOMMENDED_CURVE, recommended));
        }
        return curve;
    }

    // ---- Keys out of key blocks

    /** The RSA fields of a Transparent RSA Private Key, in the order Local.rsaPrivate takes them. */
    private static final int[] RSA_FIELDS = {Tag.MODULUS, Tag.PUBLIC_EXPONENT, Tag.PRIVATE_EXPONENT, Tag.P, Tag.Q,
        Tag.PRIME_EXPONENT_P, Tag.PRIME_EXPONENT_Q, Tag.CRT_COEFFICIENT};

    /**
     * The private key a key block holds, read as its format says (PKCS#8,
     * PKCS#1, SEC 1, Transparent RSA or EC), whose numbers must fit together.
     */
    public static PrivateKey privateOf(Session s, Item block) throws Fail {
        PrivateKey key = readPrivate(block);
        Session.ensure(Local.works(key), "the private key does not belong to its public key");
        return key;
    }

    private static PrivateKey readPrivate(Item block) throws Fail {
        int format = formatOf(block);
        Item material = Kit.keyMaterial(block);
        if (material != null && material.type() == ItemType.BYTE_STRING) {
            // The message is the one of the C verifier, so that reports match.
            try {
                return Local.privateKeyFromDer(material.bytesValue(), format);
            } catch (Fail f) {
                throw Fail.wrong("OpenSSL cannot read the " + formatName(format) + " private key: " + f.getMessage());
            }
        }
        if (material != null && material.type() == ItemType.STRUCTURE
                && format == KeyFormatType.TRANSPARENT_RSA_PRIVATE_KEY && material.child(Tag.MODULUS) != null
                && material.child(Tag.PRIVATE_EXPONENT) != null && material.child(Tag.PUBLIC_EXPONENT) != null) {
            byte[][] numbers = new byte[RSA_FIELDS.length][];
            boolean all = true;
            for (int i = 0; i < RSA_FIELDS.length; i++) {
                numbers[i] = Kit.childBytes(material, RSA_FIELDS[i]);
                all &= numbers[i] != null;
            }
            // Without the CRT values the key can still be held.
            return all ? Local.rsaPrivate(numbers[0], numbers[1], numbers[2], numbers[3], numbers[4], numbers[5],
                numbers[6], numbers[7]) : Local.rsaPrivate(numbers[0], numbers[1], numbers[2]);
        }
        if (material != null && material.type() == ItemType.STRUCTURE
                && format == KeyFormatType.TRANSPARENT_EC_PRIVATE_KEY && material.child(Tag.D) != null) {
            Ec.Curve curve = curveOf(Kit.childEnumeration(material, Tag.RECOMMENDED_CURVE));
            return Local.ecPrivate(curve, Kit.childBytes(material, Tag.D));
        }
        throw Fail.wrong("the " + formatName(format) + " key block does not hold a private key this suite can read");
    }

    /** The same for a public key. */
    public static PublicKey publicOf(Session s, Item block) throws Fail {
        int format = formatOf(block);
        Item material = Kit.keyMaterial(block);
        if (material != null && material.type() == ItemType.BYTE_STRING) {
            // A PKCS#1 RSAPublicKey, or a SubjectPublicKeyInfo.
            try {
                return format == KeyFormatType.PKCS_1 ? Local.rsaPublicFromPkcs1(material.bytesValue())
                    : Local.publicKeyFromDer(material.bytesValue());
            } catch (Fail f) {
                throw Fail.wrong("OpenSSL cannot read the " + formatName(format) + " public key: " + f.getMessage());
            }
        }
        if (material != null && material.type() == ItemType.STRUCTURE
                && format == KeyFormatType.TRANSPARENT_RSA_PUBLIC_KEY && material.child(Tag.MODULUS) != null
                && material.child(Tag.PUBLIC_EXPONENT) != null) {
            return Local.rsaPublic(Kit.childBytes(material, Tag.MODULUS), Kit.childBytes(material, Tag.PUBLIC_EXPONENT));
        }
        if (material != null && material.type() == ItemType.STRUCTURE
                && format == KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY && material.child(Tag.Q_STRING) != null) {
            Ec.Curve curve = curveOf(Kit.childEnumeration(material, Tag.RECOMMENDED_CURVE));
            return Local.ecPublic(curve, Kit.childBytes(material, Tag.Q_STRING));
        }
        throw Fail.wrong("the " + formatName(format) + " key block does not hold a public key this suite can read");
    }

    /**
     * Fails unless both are the same key: their public parts are compared,
     * so one may be private and the other public.
     */
    private static void sameKey(Key found, Key expected) throws Fail {
        Session.ensure(Local.publicEquals(found, expected), "the key returned is not the key that was stored");
    }

    /** The key in a key block: the private one, or the public one. */
    private static Key keyOf(Session s, Item block, boolean isPrivate) throws Fail {
        return isPrivate ? privateOf(s, block) : publicOf(s, block);
    }

    /** Fails unless the public key {@code id} of the server is {@code key}. */
    private static void isPublicKey(Session s, String id, Key key) throws Fail {
        byte[] der = Kit.publicKeyInfo(s, id);
        PublicKey found;
        try {
            found = Local.publicKeyFromDer(der);
        } catch (Fail f) {
            throw Fail.wrong("OpenSSL cannot read the public key: " + f.getMessage());
        }
        sameKey(found, key);
    }

    /**
     * Get in the format {@code asked} (0: the server's choice) and fail
     * unless the key block comes in the format {@code expected} (0:
     * whichever) and holds the key {@code key}.
     */
    private static void getIsKey(Session s, String id, int asked, int expected, boolean isPrivate, Key key)
            throws Fail {
        Item block = Kit.getBlock(s, id, asked);
        if (expected != 0) {
            expectFormat(block, expected);
        }
        sameKey(keyOf(s, block, isPrivate), key);
    }

    /** Registers a local key pair (PKCS#8 and SubjectPublicKeyInfo) and activates both keys. */
    private static Kit.Pair registerPair(Session s, KeyPair key, int algorithm, int bits) throws Fail {
        Item privateObject = Kit.makeKey(Tag.PRIVATE_KEY,
            Kit.makeKeyBlock(KeyFormatType.PKCS_8, Local.privateKeyToPkcs8(key.getPrivate()), algorithm, bits));
        String privateId = Kit.register(s, privateObject, Kit.keyAttributes(algorithm, bits, PRIVATE_USAGE));
        Item publicObject = Kit.makeKey(Tag.PUBLIC_KEY,
            Kit.makeKeyBlock(KeyFormatType.X_509, Local.publicKeyToDer(key.getPublic()), algorithm, bits));
        String publicId = Kit.register(s, publicObject, Kit.keyAttributes(algorithm, bits, PUBLIC_USAGE));
        Kit.activate(s, privateId);
        Kit.activate(s, publicId);
        return new Kit.Pair(privateId, publicId);
    }

    /** Registers and activates the RSA key pair of the run (Local.rsa()). */
    public static Kit.Pair registerRsa(Session s) throws Fail {
        return registerPair(s, Local.rsa(), CryptographicAlgorithm.RSA, 2048);
    }

    /**
     * Registers and activates the RSA public key of the run as a wrapping key,
     * with these Cryptographic Parameters as an attribute.
     */
    public static String registerRsaPublic(Session s, Item parameters) throws Fail {
        Item block = Kit.makeKeyBlock(KeyFormatType.X_509, Local.publicKeyToDer(Local.rsa().getPublic()),
            CryptographicAlgorithm.RSA, 2048);
        String id = Kit.register(s, Kit.makeKey(Tag.PUBLIC_KEY, block),
            Kit.keyAttributes(CryptographicAlgorithm.RSA, 2048, PUBLIC_USAGE).addItem(parameters));
        Kit.activate(s, id);
        return id;
    }

    /** Registers and activates the EC key pair of the run on {@code curve} (Local.ec(curve)). */
    public static Kit.Pair registerEc(Session s, Ec.Curve curve) throws Fail {
        int bits = switch (curve) {
            case P384 -> 384;
            case P521 -> 521;
            default -> 256;
        };
        return registerPair(s, Local.ec(curve), CryptographicAlgorithm.EC, bits);
    }

    // ---- Managed objects

    private static void symmetricCreateAndGet(Session s) throws Fail {
        String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        expectObject(Kit.get(s, id), Tag.SYMMETRIC_KEY);
    }

    private static void symmetricRegisterAndGet(Session s) throws Fail {
        byte[] material = Kit.bytes(20, 32);
        String id = Kit.registerSymmetric(s, CryptographicAlgorithm.AES, material, Kit.CIPHER_USAGE);
        Session.ensure(Arrays.equals(Kit.getBytes(s, id), material), "Get returned other key material");
    }

    /** A Secret Data that is a password in a key block of {@code format}, with neither algorithm nor length. */
    static Item passwordObject(int format, byte[] secret) {
        return Item.structure(Tag.SECRET_DATA, Item.enumeration(Tag.SECRET_DATA_TYPE, SecretDataType.PASSWORD),
            Kit.makeKeyBlock(format, secret, 0, 0));
    }

    private static void secretRegisterAndGet(Session s) throws Fail {
        byte[] secret = Kit.text("a secret that is not a key");
        Attributes attributes = new Attributes().addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.DERIVE_KEY);
        String id = Kit.register(s, passwordObject(KeyFormatType.RAW, secret), attributes);
        Item got = Kit.get(s, id);
        expectObject(got, Tag.SECRET_DATA);
        int type = Kit.childEnumeration(got, Tag.SECRET_DATA_TYPE);
        Session.ensure(type == SecretDataType.PASSWORD,
            () -> "the Secret Data Type is " + Kit.enumName(Tag.SECRET_DATA_TYPE, type));
        Session.ensure(Arrays.equals(Kit.blockBytes(got.child(Tag.KEY_BLOCK)), secret), "Get returned another secret");
    }

    private static void secretCreateAndGet(Session s) throws Fail {
        Attributes attributes = new Attributes().addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
            .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.DERIVE_KEY).addName(s.name());
        String id = Kit.text(s.go("Create",
            new CreateRequest().objectType(ObjectType.SECRET_DATA).attributes(attributes)).uniqueIdentifier());
        s.track(id);
        Item got = Kit.get(s, id);
        expectObject(got, Tag.SECRET_DATA);
        byte[] bytes = Kit.blockBytes(got.child(Tag.KEY_BLOCK));
        Session.ensure(bytes.length == 32, () -> "the secret has " + bytes.length + " bytes, expected 32");
    }

    private static void privateCreateAndGet(Session s) throws Fail {
        Kit.Pair pair = Kit.createKeyPair(s, CryptographicAlgorithm.RSA, 2048, 0, SIGN, VERIFY);
        Item privateBlock = Kit.getBlock(s, pair.privateId(), 0);
        PrivateKey privateKey = privateOf(s, privateBlock);
        Item publicBlock = Kit.getBlock(s, pair.publicId(), 0);
        sameKey(privateKey, publicOf(s, publicBlock));
    }

    private static void privateRegisterAndGet(Session s) throws Fail {
        Kit.Pair pair = registerRsa(s);
        Item object = Kit.get(s, pair.privateId());
        expectObject(object, Tag.PRIVATE_KEY);
        sameKey(privateOf(s, Kit.keyBlock(object)), Local.rsa().getPrivate());
    }

    private static void publicRegisterAndGet(Session s) throws Fail {
        Kit.Pair pair = registerRsa(s);
        Item object = Kit.get(s, pair.publicId());
        expectObject(object, Tag.PUBLIC_KEY);
        sameKey(publicOf(s, Kit.keyBlock(object)), Local.rsa().getPrivate());
    }

    /** A Certificate object with an X.509 certificate. */
    static Item certificateObject(byte[] der) {
        return Item.structure(Tag.CERTIFICATE, Item.enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509),
            Item.bytes(Tag.CERTIFICATE_VALUE, der));
    }

    private static void certificateRegisterAndGet(Session s) throws Fail {
        byte[] der = Local.certificate(Local.rsa(), "kmipkit-interop-certificate");
        String id = Kit.register(s, certificateObject(der), null);
        Item got = Kit.get(s, id);
        expectObject(got, Tag.CERTIFICATE);
        int type = Kit.childEnumeration(got, Tag.CERTIFICATE_TYPE);
        Session.ensure(type == CertificateType.X_509,
            () -> "the Certificate Type is " + Kit.enumName(Tag.CERTIFICATE_TYPE, type));
        Session.ensure(Arrays.equals(Kit.childBytes(got, Tag.CERTIFICATE_VALUE), der),
            "Get returned another certificate");
    }

    private static void requestRegisterAndGet(Session s) throws Fail {
        byte[] der = Local.certificateRequest(Local.rsa(), "kmipkit-interop-request");
        Item object = Item.structure(Tag.CERTIFICATE_REQUEST,
            Item.enumeration(Tag.CERTIFICATE_REQUEST_TYPE, CertificateRequestType.PKCS_10),
            Item.bytes(Tag.CERTIFICATE_REQUEST_VALUE, der));
        String id = Kit.register(s, object, null);
        Item got = Kit.get(s, id);
        expectObject(got, Tag.CERTIFICATE_REQUEST);
        int type = Kit.childEnumeration(got, Tag.CERTIFICATE_REQUEST_TYPE);
        Session.ensure(type == CertificateRequestType.PKCS_10,
            () -> "the Certificate Request Type is " + Kit.enumName(Tag.CERTIFICATE_REQUEST_TYPE, type));
        Session.ensure(Arrays.equals(Kit.childBytes(got, Tag.CERTIFICATE_REQUEST_VALUE), der),
            "Get returned another certificate request");
    }

    /** An extension value: the standard defines no Opaque Data Type. */
    private static final int VENDOR_OPAQUE_DATA_TYPE = 0x80000001;

    private static void opaqueRegisterAndGet(Session s) throws Fail {
        byte[] value = Kit.bytes(21, 100);
        Item object = Item.structure(Tag.OPAQUE_OBJECT, Item.enumeration(Tag.OPAQUE_DATA_TYPE, VENDOR_OPAQUE_DATA_TYPE),
            Item.bytes(Tag.OPAQUE_DATA_VALUE, value));
        String id = Kit.register(s, object, null);
        Item got = Kit.get(s, id);
        expectObject(got, Tag.OPAQUE_OBJECT);
        Session.ensure(Arrays.equals(Kit.childBytes(got, Tag.OPAQUE_DATA_VALUE), value), "Get returned other data");
        int type = Kit.childEnumeration(got, Tag.OPAQUE_DATA_TYPE);
        Session.ensure(type == VENDOR_OPAQUE_DATA_TYPE, () -> String.format("the Opaque Data Type is 0x%08X", type));
    }

    private static void splitRegisterAndGet(Session s) throws Fail {
        byte[] material = Kit.bytes(22, 32);
        Item object = Item.structure(Tag.SPLIT_KEY, Item.integer(Tag.SPLIT_KEY_PARTS, 3),
            Item.integer(Tag.KEY_PART_IDENTIFIER, 1), Item.integer(Tag.SPLIT_KEY_THRESHOLD, 3),
            Item.enumeration(Tag.SPLIT_KEY_METHOD, SplitKeyMethod.XOR),
            Kit.makeKeyBlock(KeyFormatType.RAW, material, CryptographicAlgorithm.AES, 256));
        String id = Kit.register(s, object, Kit.keyAttributes(CryptographicAlgorithm.AES, 256, Kit.CIPHER_USAGE));
        Item got = Kit.get(s, id);
        expectObject(got, Tag.SPLIT_KEY);
        int parts = childInteger(got, Tag.SPLIT_KEY_PARTS);
        int part = childInteger(got, Tag.KEY_PART_IDENTIFIER);
        int threshold = childInteger(got, Tag.SPLIT_KEY_THRESHOLD);
        int method = Kit.childEnumeration(got, Tag.SPLIT_KEY_METHOD);
        // The Rust verifier prints the whole Split Key here, with its key
        // material masked; the values compared say the same.
        Session.ensure(parts == 3 && part == 1 && threshold == 3 && method == SplitKeyMethod.XOR,
            () -> "the split key came back with other values: Split Key Parts " + parts + ", Key Part Identifier "
                + part + ", Split Key Threshold " + threshold + ", Split Key Method "
                + Kit.enumName(Tag.SPLIT_KEY_METHOD, method));
        Session.ensure(Arrays.equals(Kit.blockBytes(got.child(Tag.KEY_BLOCK)), material),
            "Get returned other key material");
    }

    private static void pgpCreateGetRegister(Session s) throws Fail {
        Attributes attributes = new Attributes().addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.RSA)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 2048).addName(s.name());
        String id = Kit.text(s.go("Create",
            new CreateRequest().objectType(ObjectType.PGP_KEY).attributes(attributes)).uniqueIdentifier());
        s.track(id);
        Item key = Kit.get(s, id);
        expectObject(key, Tag.PGP_KEY);
        int version = childInteger(key, Tag.PGP_KEY_VERSION);
        s.note("PGP Key Version " + version + ", key block format " + formatName(formatOf(key.child(Tag.KEY_BLOCK))));
        String copy = Kit.register(s, key, null);
        Item again = Kit.get(s, copy);
        expectObject(again, Tag.PGP_KEY);
        int copied = childInteger(again, Tag.PGP_KEY_VERSION);
        Session.ensure(copied == version, () -> "the registered copy has PGP Key Version " + copied);
        Session.ensure(java.util.Objects.equals(Kit.keyMaterial(again.child(Tag.KEY_BLOCK)),
            Kit.keyMaterial(key.child(Tag.KEY_BLOCK))), "the registered copy has other key material");
    }

    /** A public key of RFC 4880, with the name {@code kmipkit-interop}: a new one, of nobody. */
    private static final byte[] OPENPGP = Kit.text(String.join("\n",
        "-----BEGIN PGP PUBLIC KEY BLOCK-----",
        "",
        "mQENBGs08xkBCAC5XWQtrUWdhRbApIeX+gzKvIuT+95qc7iJ+I2D/vEvbLRwAhTx",
        "91y3/4dBs/6m8Na0doB8/MuUOkwK2IpqjcXZF+nYahly7iFCH4dWxe09hKEokgj5",
        "pBhcPEi6OLJjmP74A54uzIq8+EwYPoRyVVn+po70d1nzfpMYrweVmbf2zQGZiwRZ",
        "rdevS0eAvhWvbYrC+8YkprsR+53BR1quuf0ZYOdTIYoRTn2yWyKHmf92Z2Zo13Ys",
        "R1dDDGIhNgNdzVTz0W3xx7JNAexss2cNhOVwFqQKMpxKxoS9wkicJcanHucsblS/",
        "vnITE39SwcXW9ksn9ZrovErmrYK/XeQXer8bABEBAAG0D2ttaXBraXQtaW50ZXJv",
        "cIkBTgQTAQoAOBYhBK/zfNXaXgikxy6BI6V7fzY34IxYBQJrNPMZAhsDBQsJCAcC",
        "BhUKCQgLAgQWAgMBAh4BAheAAAoJEKV7fzY34IxY7j4IAI3QZ5HxgL8Vf4xKR5kQ",
        "T1fk5+hXSnYOfZwGki3IkoaWS8skQIeko2B9HA2INBq7lIOlkijG2NPrY4Lm4y4V",
        "QjX8YPpKMXXVoYssZqi8u52758xnkizG3cd2RSNy1BXUCXl8BIUc8nxgWciHgkve",
        "qm4jafeZqHHkZ95oen61gYxfhHpCEhDT+h9h87jFTBcCNIq8eFXU33INfa0WAgIu",
        "pmSws92NvWtrQyTbyFg/qaJQVbFBzN9xOla/v/ZT28BlacFbC/CGUgNxK08iAQzp",
        "bhvrrAN3nhWtA15Fms+72Kq4CW9T3Jg0jrLAGYWURSLirvL9Xnt1kwhP007pHWsh",
        "8qQ=",
        "=1heq",
        "-----END PGP PUBLIC KEY BLOCK-----"));

    /**
     * The packets of an OpenPGP key, armored or not. A server may write the armor
     * again: other lines, other headers, no checksum (RFC 9580, 6.1).
     */
    private static byte[] openPgpPackets(byte[] key) {
        String armor = new String(key, java.nio.charset.StandardCharsets.ISO_8859_1).strip();
        if (!armor.startsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----")) {
            return key;
        }
        String body = armor.lines().map(String::strip)
            .filter(line -> !(line.startsWith("-----") || line.startsWith("=") || line.contains(":")))
            .collect(java.util.stream.Collectors.joining());
        try {
            return java.util.Base64.getDecoder().decode(body);
        } catch (IllegalArgumentException e) {
            return new byte[0];
        }
    }

    private static void pgpRegisterMadeHere(Session s) throws Fail {
        int rsa = CryptographicAlgorithm.RSA;
        Item object = Item.structure(Tag.PGP_KEY, Item.integer(Tag.PGP_KEY_VERSION, 4),
            Kit.makeKeyBlock(KeyFormatType.RAW, OPENPGP, rsa, 2048));
        String id = Kit.register(s, object, Kit.keyAttributes(rsa, 2048, CryptographicUsageMask.VERIFY));
        Item found = Kit.get(s, id);
        expectObject(found, Tag.PGP_KEY);
        int version = childInteger(found, Tag.PGP_KEY_VERSION);
        Session.ensure(version == 4, () -> "the key returned has PGP Key Version " + version);
        byte[] key = Kit.keyBytes(s, found);
        Session.ensure(key != null && Arrays.equals(openPgpPackets(key), openPgpPackets(OPENPGP)),
            "the key returned is not the key that was stored");
    }

    private static void objectTypes(Session s) {
        final Area area = Area.OBJECT_TYPE;

        // [managed-objects/symmetric-key/create-and-get]
        // Get gives a Symmetric Key for a key that the server made.
        // KMIP: Symmetric Key (2.9 in 2.0 and 2.1, 2.2.9 in 3.0); Create (6.1.8).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //   </RequestPayload>
        s.check(area, "Symmetric Key", "Create and Get", "Create (Symmetric Key, AES-256); Get",
            Objects::symmetricCreateAndGet);
        // [managed-objects/symmetric-key/register-and-get]
        // Get gives the same bytes that were registered.
        // KMIP: Symmetric Key (2.9 in 2.0 and 2.1, 2.2.9 in 3.0); Register (6.1.39 in 2.0, 6.1.43
        // in 2.1, 6.1.50 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <SymmetricKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="Raw"/>
        //         <KeyValue>
        //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         <CryptographicLength type="Integer" value="256"/>
        //       </KeyBlock>
        //     </SymmetricKey>
        //   </RequestPayload>
        s.check(area, "Symmetric Key", "Register and Get", "Register (Symmetric Key, Raw); Get",
            Objects::symmetricRegisterAndGet);

        // [managed-objects/secret-data/register-and-get]
        // Get gives the same Secret Data, a password: its type and its bytes.
        // KMIP: Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in
        // 2.1, 6.1.50 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SecretData"/>
        //     <Attributes>
        //       <CryptographicUsageMask type="Integer" value="DeriveKey"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <SecretData>
        //       <SecretDataType type="Enumeration" value="Password"/>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="Raw"/>
        //         <KeyValue>
        //           <KeyMaterial type="ByteString" value="(26 bytes)"/>
        //         </KeyValue>
        //       </KeyBlock>
        //     </SecretData>
        //   </RequestPayload>
        s.check(area, "Secret Data", "Register and Get", "Register (Secret Data, Password, Raw); Get",
            Objects::secretRegisterAndGet);
        // [managed-objects/secret-data/create-and-get]
        // The server makes a secret of 256 bits, and Get gives it as Secret Data of 32 bytes.
        // It makes 2 checks: Secret Data | Secret Data (Create).
        // KMIP: Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in 3.0); Create (6.1.8).
        // It sends, in KMIP 2.1, for Secret Data:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SecretData"/>
        //     <Attributes>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="DeriveKey"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //   </RequestPayload>
        s.check(area, "Secret Data", "Create and Get", "Create (Secret Data, Cryptographic Length 256); Get",
            Objects::secretCreateAndGet);
        s.also(Area.KEY_GENERATION, "Secret Data (Create)");

        // [managed-objects/private-key/create-key-pair-and-get]
        // Get gives the private key of a pair that the server made, and it is that of its public
        // key.
        // It makes 2 checks: Private Key | Public Key.
        // KMIP: Private Key (2.5 in 2.0 and 2.1, 2.2.5 in 3.0); Create Key Pair (6.1.9 in 2.0 and
        // 2.1, 6.1.11 in 3.0).
        // It sends, in KMIP 2.1, for Private Key:
        //   <Operation type="Enumeration" value="CreateKeyPair"/>
        //   <RequestPayload>
        //     <CommonAttributes>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <CryptographicLength type="Integer" value="2048"/>
        //     </CommonAttributes>
        //     <PrivateKeyAttributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0-private"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //       <CryptographicUsageMask type="Integer" value="Sign"/>
        //     </PrivateKeyAttributes>
        //     <PublicKeyAttributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0-public"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //       <CryptographicUsageMask type="Integer" value="Verify"/>
        //     </PublicKeyAttributes>
        //   </RequestPayload>
        s.check(area, "Private Key", "Create Key Pair and Get", "Create Key Pair (RSA 2048); Get the private key",
            Objects::privateCreateAndGet);
        s.also(area, "Public Key");
        // [managed-objects/private-key/register-and-get]
        // Get gives the same private key that was registered.
        // KMIP: Private Key (2.5 in 2.0 and 2.1, 2.2.5 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in
        // 2.1, 6.1.50 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="PrivateKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <CryptographicLength type="Integer" value="2048"/>
        //       <CryptographicUsageMask type="Integer" value="Sign Decrypt UnwrapKey"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <PrivateKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="PKCS_8"/>
        //         <KeyValue>
        //           <KeyMaterial type="ByteString" value="(1217 bytes)"/>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //         <CryptographicLength type="Integer" value="2048"/>
        //       </KeyBlock>
        //     </PrivateKey>
        //   </RequestPayload>
        s.check(area, "Private Key", "Register and Get", "Register (Private Key, RSA 2048, PKCS#8); Get",
            Objects::privateRegisterAndGet);
        // [managed-objects/public-key]
        // Get gives the same public key that was registered.
        // KMIP: Public Key (2.6 in 2.0 and 2.1, 2.2.6 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in
        // 2.1, 6.1.50 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="PublicKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <CryptographicLength type="Integer" value="2048"/>
        //       <CryptographicUsageMask type="Integer" value="Verify Encrypt WrapKey"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <PublicKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="X_509"/>
        //         <KeyValue>
        //           <KeyMaterial type="ByteString" value="(294 bytes)"/>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //         <CryptographicLength type="Integer" value="2048"/>
        //       </KeyBlock>
        //     </PublicKey>
        //   </RequestPayload>
        s.check(area, "Public Key", "Register and Get",
            "Register (Public Key, RSA 2048, SubjectPublicKeyInfo as X.509); Get", Objects::publicRegisterAndGet);

        // [managed-objects/certificate]
        // Get gives the same X.509 certificate that was registered, byte for byte.
        // It makes 2 checks: Certificate | Certificate: X.509.
        // KMIP: Certificate (2.1 in 2.0 and 2.1, 2.2.1 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in
        // 2.1, 6.1.50 in 3.0).
        // It sends, in KMIP 2.1, for Certificate:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="Certificate"/>
        //     <Attributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <Certificate>
        //       <CertificateType type="Enumeration" value="X_509"/>
        //       <CertificateValue type="ByteString" value="(bytes)"/>
        //     </Certificate>
        //   </RequestPayload>
        s.check(area, "Certificate", "Register and Get", "Register (Certificate, X.509 DER); Get",
            Objects::certificateRegisterAndGet);
        s.also(Area.KEY_FORMAT, "Certificate: X.509");

        // [managed-objects/certificate-request]
        // Get gives the same PKCS#10 request that was registered, byte for byte.
        // It makes 2 checks: Certificate Request | Certificate Request: PKCS#10.
        // KMIP: Certificate Request (2.2 in 2.0 and 2.1, 2.2.2 in 3.0); Register (6.1.39 in 2.0,
        // 6.1.43 in 2.1, 6.1.50 in 3.0).
        // It sends, in KMIP 2.1, for Certificate Request:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="CertificateRequest"/>
        //     <Attributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <CertificateRequest>
        //       <CertificateRequestType type="Enumeration" value="PKCS_10"/>
        //       <CertificateRequestValue type="ByteString" value="(667 bytes)"/>
        //     </CertificateRequest>
        //   </RequestPayload>
        s.check(area, "Certificate Request", "Register and Get", "Register (Certificate Request, PKCS#10 DER); Get",
            Objects::requestRegisterAndGet);
        s.also(Area.KEY_FORMAT, "Certificate Request: PKCS#10");

        // [managed-objects/opaque-object]
        // Get gives the same bytes that were registered, and their type, which is of a vendor.
        // KMIP: Opaque Object (2.3 in 2.0 and 2.1, 2.2.3 in 3.0); Register (6.1.39 in 2.0, 6.1.43
        // in 2.1, 6.1.50 in 3.0).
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
        //       <OpaqueDataType type="Enumeration" value="0x80000001"/>
        //       <OpaqueDataValue type="ByteString" value="(100 bytes)"/>
        //     </OpaqueObject>
        //   </RequestPayload>
        s.check(area, "Opaque Object", "Register and Get", "Register (Opaque Object, a vendor Opaque Data Type); Get",
            Objects::opaqueRegisterAndGet);

        // [managed-objects/split-key/register-and-get]
        // Get gives the same part of a key that was registered: which one it is, of how many, the
        // threshold and its bytes.
        // KMIP: Split Key (2.8 in 2.0 and 2.1, 2.2.8 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in
        // 2.1, 6.1.50 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SplitKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <SplitKey>
        //       <SplitKeyParts type="Integer" value="3"/>
        //       <KeyPartIdentifier type="Integer" value="1"/>
        //       <SplitKeyThreshold type="Integer" value="3"/>
        //       <SplitKeyMethod type="Enumeration" value="XOR"/>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="Raw"/>
        //         <KeyValue>
        //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         <CryptographicLength type="Integer" value="256"/>
        //       </KeyBlock>
        //     </SplitKey>
        //   </RequestPayload>
        s.check(area, "Split Key", "Register and Get",
            "Register (Split Key: part 1 of 3, threshold 3, XOR, Raw key block); Get", Objects::splitRegisterAndGet);

        // [managed-objects/pgp-key/create-get-and-register-what-get]
        // The server makes a PGP key, and what Get gives of it can be registered again as it came.
        // KMIP: PGP Key (2.4 in 2.0 and 2.1, 2.2.4 in 3.0); Create (6.1.8).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="PGPKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <CryptographicLength type="Integer" value="2048"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //   </RequestPayload>
        s.check(area, "PGP Key", "Create, Get, and Register what Get returned",
            "Create (PGP Key, RSA 2048); Get; Register (PGP Key, the same key block); Get",
            Objects::pgpCreateGetRegister);
        // [managed-objects/pgp-key/register-a-key-block-made-here]
        // The server takes a PGP key whose bytes it is not asked to understand.
        // KMIP: PGP Key (2.4 in 2.0 and 2.1, 2.2.4 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
        // 6.1.50 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="PGPKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <CryptographicLength type="Integer" value="2048"/>
        //       <CryptographicUsageMask type="Integer" value="Verify"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <PGPKey>
        //       <PGPKeyVersion type="Integer" value="4"/>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="Raw"/>
        //         <KeyValue>
        //           <KeyMaterial type="ByteString" value="(928 bytes)"/>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //         <CryptographicLength type="Integer" value="2048"/>
        //       </KeyBlock>
        //     </PGPKey>
        //   </RequestPayload>
        s.check(area, "PGP Key", "Register a key block made here",
            "Register (PGP Key, version 4, an ASCII-armored public key of RFC 4880); Get, which gives the same "
                + "key", Objects::pgpRegisterMadeHere);
    }

    // ---- Base objects

    private static void vendorAttribute(Session s) throws Fail {
        // A vendor attribute travels as an Attribute structure.
        Item vendor = Item.structure(Tag.ATTRIBUTE, Item.text(Tag.VENDOR_IDENTIFICATION, "kmipkit"),
            Item.text(Tag.ATTRIBUTE_NAME, "interop-note"), Item.text(Tag.ATTRIBUTE_VALUE, "set by the client"));
        Attributes attributes = new Attributes().addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256).addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, Kit.CIPHER_USAGE)
            .addItem(vendor);
        String id = Kit.text(s.go("Create",
            new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(attributes)).uniqueIdentifier());
        s.track(id);

        Item reference = Item.structure(Tag.ATTRIBUTE_REFERENCE, Item.text(Tag.VENDOR_IDENTIFICATION, "kmipkit"),
            Item.text(Tag.ATTRIBUTE_NAME, "interop-note"));
        GetAttributesResponse answer = s.go("Get Attributes",
            new GetAttributesRequest().uniqueIdentifier(id).attributeReferences(List.of(reference)));
        List<Item> found = answer.attributes() != null ? answer.attributes().items() : List.of();
        Session.ensure(Kit.itemsContain(found, vendor), () -> "Get Attributes returned " + Kit.itemsLine(found));
    }

    private static void credentialInHeader(Session s) throws Fail {
        Item credential = Item.structure(Tag.CREDENTIAL,
            Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.USERNAME_AND_PASSWORD),
            Item.structure(Tag.CREDENTIAL_VALUE, Item.text(Tag.USERNAME, "kmipkit-interop-user"),
                Item.text(Tag.PASSWORD, "not checked by a server that trusts the certificate")));
        try {
            s.withCredential(credential);
            s.go("Query", new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_SERVER_INFORMATION)));
        } finally {
            // The next check does not inherit the credential.
            s.reconnect();
        }
    }

    private static void deviceInHeader(Session s) throws Fail {
        Item credential = Item.structure(Tag.CREDENTIAL,
            Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.DEVICE),
            Item.structure(Tag.CREDENTIAL_VALUE,
                Item.text(Tag.DEVICE_SERIAL_NUMBER, "kmipkit-interop-serial"),
                Item.text(Tag.PASSWORD, "not checked by a server that trusts the certificate"),
                Item.text(Tag.DEVICE_IDENTIFIER, "kmipkit-interop-device"),
                Item.text(Tag.NETWORK_IDENTIFIER, "kmipkit-interop-network"),
                Item.text(Tag.MACHINE_IDENTIFIER, "kmipkit-interop-machine"),
                Item.text(Tag.MEDIA_IDENTIFIER, "kmipkit-interop-media")));
        try {
            s.withCredential(credential);
            s.go("Query", new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_SERVER_INFORMATION)));
        } finally {
            // The next check does not inherit the credential.
            s.reconnect();
        }
    }

    private static void noCredential(Session s) throws Fail {
        if (Options.option("username") == null) {
            s.note("no request of this run has a Credential (no --username)");
        }
        s.reach(new Reach(null, null, null, null, true, null));
        s.go("Query", new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_SERVER_INFORMATION)));
    }

    private static void nonceFromClient(Session s) throws Fail {
        byte[] material = Kit.bytes(24, 32);
        String id = Kit.registerSymmetric(s, CryptographicAlgorithm.AES, material, Kit.CIPHER_USAGE);
        byte[] plaintext = Kit.text("the nonce is the client's");
        byte[] iv = Kit.bytes(25, 12);
        EncryptResponse encrypted = s.go("Encrypt", new EncryptRequest().uniqueIdentifier(id).data(plaintext)
            .cryptographicParameters(Kit.mode(CryptographicAlgorithm.AES, BlockCipherMode.GCM, 0)).ivCounterNonce(iv));
        Local.Sealed sealed = Local.seal(Local.aesGcm(material), material, iv, new byte[0], plaintext);
        Session.ensure(Arrays.equals(encrypted.data(), sealed.ciphertext()),
            "the ciphertext is not AES-GCM under the IV the client gave");
        Session.ensure(Arrays.equals(encrypted.authenticatedEncryptionTag(), sealed.tag()),
            "the tag is not the one OpenSSL computes");
    }

    private static void additionalData(Session s) throws Fail {
        byte[] material = Kit.bytes(26, 32);
        String id = Kit.registerSymmetric(s, CryptographicAlgorithm.AES, material, Kit.CIPHER_USAGE);
        byte[] plaintext = Kit.text("bound to its header");
        byte[] aad = Kit.text("header");
        EncryptResponse encrypted = s.go("Encrypt", new EncryptRequest().uniqueIdentifier(id).data(plaintext)
            .cryptographicParameters(Operations.gcmRandomIv()).authenticatedEncryptionAdditionalData(aad));
        byte[] ciphertext = encrypted.data();
        byte[] iv = encrypted.ivCounterNonce();
        byte[] tag = encrypted.authenticatedEncryptionTag();
        Session.ensure(ciphertext != null, "no Data");
        Session.ensure(iv != null, "no IV/Counter/Nonce");
        Session.ensure(tag != null, "no Authenticated Encryption Tag");
        Kit.isSealed(iv, tag);
        byte[] opened;
        try {
            opened = Local.open(Local.aesGcm(material), material, iv, aad, ciphertext, tag);
        } catch (Fail f) {
            opened = null;
        }
        Session.ensure(opened != null && Arrays.equals(opened, plaintext),
            "OpenSSL cannot open the ciphertext with the same additional data");
        DecryptRequest request = new DecryptRequest().uniqueIdentifier(id).data(ciphertext)
            .cryptographicParameters(Kit.mode(CryptographicAlgorithm.AES, BlockCipherMode.GCM, 0))
            .ivCounterNonce(iv).authenticatedEncryptionTag(tag);
        byte[] same = s.go("Decrypt with the same additional data",
            request.authenticatedEncryptionAdditionalData(aad)).data();
        Session.ensure(Arrays.equals(same, plaintext), "Decrypt returned other data");
        try {
            s.go("Decrypt with other additional data",
                request.authenticatedEncryptionAdditionalData(Kit.text("another header")));
        } catch (Fail f) {
            if (!f.wasRefused()) {
                throw f;
            }
            s.note("Decrypt with other additional data: " + f.refusalReason());
            return;
        }
        throw Fail.wrong("Decrypt accepted other additional data");
    }

    private static void hashInParts(Session s) throws Fail {
        Item parameters = new Kit.Parameters().hash(HashingAlgorithm.SHA_256).item();
        HashResponse first = s.go("Hash (Init)",
            new HashRequest().cryptographicParameters(parameters).data(Kit.text("a")).initIndicator(true));
        byte[] correlation = first.correlationValue();
        Session.ensure(correlation != null, "no Correlation Value after Init Indicator");
        byte[] middle = s.go("Hash (middle)", new HashRequest().cryptographicParameters(parameters)
            .data(Kit.text("b")).correlationValue(correlation)).correlationValue();
        HashResponse last = s.go("Hash (Final)", new HashRequest().cryptographicParameters(parameters)
            .data(Kit.text("c")).correlationValue(middle != null ? middle : correlation).finalIndicator(true));
        byte[] expected = Local.hashed(HashingAlgorithm.SHA_256, Kit.text("abc"));
        Session.ensure(Arrays.equals(last.data(), expected), "the digest of the parts is not SHA-256 of the whole");
    }

    private static void macInParts(Session s) throws Fail {
        byte[] material = Kit.bytes(27, 32);
        String id = Kit.registerSymmetric(s, CryptographicAlgorithm.HMAC_SHA256, material, Kit.MAC_USAGE);
        Item parameters = Kit.padded(CryptographicAlgorithm.HMAC_SHA256, 0, 0);
        MacResponse first = s.go("MAC (Init)", new MacRequest().uniqueIdentifier(id).data(Kit.text("one "))
            .cryptographicParameters(parameters).initIndicator(true));
        byte[] correlation = first.correlationValue();
        Session.ensure(correlation != null, "no Correlation Value after Init Indicator");
        byte[] middle = s.go("MAC (middle)", new MacRequest().uniqueIdentifier(id).data(Kit.text("two "))
            .cryptographicParameters(parameters).correlationValue(correlation)).correlationValue();
        MacResponse last = s.go("MAC (Final)", new MacRequest().uniqueIdentifier(id).data(Kit.text("three"))
            .cryptographicParameters(parameters).correlationValue(middle != null ? middle : correlation)
            .finalIndicator(true));
        byte[] expected = Local.hmac(HashingAlgorithm.SHA_256, material, Kit.text("one two three"));
        Session.ensure(Arrays.equals(last.macData(), expected), "the MAC of the parts is not the MAC of the whole");
    }

    private static void cipherInParts(Session s) throws Fail {
        byte[] material = Kit.bytes(28, 32);
        String id = Kit.registerSymmetric(s, CryptographicAlgorithm.AES, material, Kit.CIPHER_USAGE);
        byte[] iv = Kit.bytes(29, 16);
        Item parameters = Kit.mode(CryptographicAlgorithm.AES, BlockCipherMode.CBC, PaddingMethod.PKCS5);
        byte[] head = Kit.bytes(30, 32);
        byte[] tail = Kit.bytes(31, 20);

        EncryptResponse first = s.go("Encrypt (Init)", new EncryptRequest().uniqueIdentifier(id).data(head)
            .cryptographicParameters(parameters).ivCounterNonce(iv).initIndicator(true));
        Session.ensure(first.correlationValue() != null, "no Correlation Value after Init Indicator");
        EncryptResponse last = s.go("Encrypt (Final)", new EncryptRequest().uniqueIdentifier(id).data(tail)
            .cryptographicParameters(parameters).correlationValue(first.correlationValue()).finalIndicator(true));
        byte[] ciphertext = joined(orEmpty(first.data()), orEmpty(last.data()));
        byte[] whole = joined(head, tail);
        byte[] expected = Local.crypt(Local.Ciphers.AES_256_CBC, Local.Mode.ENCRYPT, material, iv, whole, true);
        Session.ensure(Arrays.equals(ciphertext, expected),
            "the ciphertext of the parts is not the ciphertext of the whole");

        // The ciphertext is the expected one: 64 bytes, split after two blocks.
        byte[] encryptedHead = Arrays.copyOfRange(ciphertext, 0, 32);
        byte[] encryptedTail = Arrays.copyOfRange(ciphertext, 32, ciphertext.length);
        DecryptResponse firstPlain = s.go("Decrypt (Init)", new DecryptRequest().uniqueIdentifier(id)
            .data(encryptedHead).cryptographicParameters(parameters).ivCounterNonce(iv).initIndicator(true));
        Session.ensure(firstPlain.correlationValue() != null, "no Correlation Value after Init Indicator");
        DecryptResponse lastPlain = s.go("Decrypt (Final)", new DecryptRequest().uniqueIdentifier(id)
            .data(encryptedTail).cryptographicParameters(parameters).correlationValue(firstPlain.correlationValue())
            .finalIndicator(true));
        byte[] plaintext = joined(orEmpty(firstPlain.data()), orEmpty(lastPlain.data()));
        Session.ensure(Arrays.equals(plaintext, whole), "the plaintext of the parts is not the plaintext of the whole");
    }

    private static void baseObjects(Session s) {
        final Area area = Area.BASE_OBJECT;

        // [base-objects/attribute]
        // The server keeps an attribute of a vendor that it does not know, and gives it back with
        // its value.
        // It makes 2 checks: Attribute | Vendor Attribute.
        // KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Attribute Reference
        // (5.5).
        // It sends, in KMIP 2.1, for Attribute:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <Attribute>
        //         <VendorIdentification type="TextString" value="kmipkit"/>
        //         <AttributeName type="TextString" value="interop-note"/>
        //         <AttributeValue type="TextString" value="set by the client"/>
        //       </Attribute>
        //     </Attributes>
        //   </RequestPayload>
        s.check(area, "Attribute", "a vendor attribute, set with Create and read back",
            "Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String);"
                + " Get Attributes (Attribute Reference: vendor, name)",
            Objects::vendorAttribute);
        s.also(Area.ATTRIBUTE, "Vendor Attribute");

        // [base-objects/credential/username-and-password-in-the-request]
        // The server answers a request with a user name and a password: those of --username, if it
        // gives them.
        // KMIP: Credential (9.11 in 2.0 and 2.1, 9.9 in 3.0); Authentication (9.4).
        // It sends, in KMIP 2.1:
        //   <RequestMessage>
        //     <RequestHeader>
        //       <ProtocolVersion>
        //         <ProtocolVersionMajor type="Integer" value="2"/>
        //         <ProtocolVersionMinor type="Integer" value="1"/>
        //       </ProtocolVersion>
        //       <Authentication>
        //         <Credential>
        //           <CredentialType type="Enumeration" value="UsernameAndPassword"/>
        //           <CredentialValue>
        //             <Username type="TextString" value="kmipkit-interop-user"/>
        //             <Password type="TextString"
        //                 value="not checked by a server that trusts the certificate"/>
        //           </CredentialValue>
        //         </Credential>
        //       </Authentication>
        //       <BatchCount type="Integer" value="1"/>
        //     </RequestHeader>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Query"/>
        //       <RequestPayload>
        //         <QueryFunction type="Enumeration" value="QueryServerInformation"/>
        //       </RequestPayload>
        //     </BatchItem>
        //   </RequestMessage>
        s.check(area, "Credential", "Username and Password in the request header",
            "Query with a Credential (Username and Password)", Objects::credentialInHeader);
        // [base-objects/credential/device-in-the-request-header]
        // The server answers a request whose client says which device it is.
        // KMIP: Credential (9.11 in 2.0 and 2.1, 9.9 in 3.0); Authentication (9.4).
        // It sends, in KMIP 2.1:
        //   <RequestMessage>
        //     <RequestHeader>
        //       <ProtocolVersion>
        //         <ProtocolVersionMajor type="Integer" value="2"/>
        //         <ProtocolVersionMinor type="Integer" value="1"/>
        //       </ProtocolVersion>
        //       <Authentication>
        //         <Credential>
        //           <CredentialType type="Enumeration" value="Device"/>
        //           <CredentialValue>
        //             <DeviceSerialNumber type="TextString" value="kmipkit-interop-serial"/>
        //             <Password type="TextString"
        //                 value="not checked by a server that trusts the certificate"/>
        //             <DeviceIdentifier type="TextString" value="kmipkit-interop-device"/>
        //             <NetworkIdentifier type="TextString" value="kmipkit-interop-network"/>
        //             <MachineIdentifier type="TextString" value="kmipkit-interop-machine"/>
        //             <MediaIdentifier type="TextString" value="kmipkit-interop-media"/>
        //           </CredentialValue>
        //         </Credential>
        //       </Authentication>
        //       <BatchCount type="Integer" value="1"/>
        //     </RequestHeader>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Query"/>
        //       <RequestPayload>
        //         <QueryFunction type="Enumeration" value="QueryServerInformation"/>
        //       </RequestPayload>
        //     </BatchItem>
        //   </RequestMessage>
        s.check(area, "Credential", "Device in the request header",
            "Query with a Credential (Device: serial number, password, device, network, machine and media identifiers)",
            Objects::deviceInHeader);
        // [base-objects/credential/none-in-the-request-header]
        // The server answers a client that sends no Credential, and is known by its certificate
        // alone.
        // KMIP: Authentication (9.4).
        // It sends, in KMIP 2.1:
        //   <RequestMessage>
        //     <RequestHeader>
        //       <ProtocolVersion>
        //         <ProtocolVersionMajor type="Integer" value="2"/>
        //         <ProtocolVersionMinor type="Integer" value="1"/>
        //       </ProtocolVersion>
        //       <BatchCount type="Integer" value="1"/>
        //     </RequestHeader>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Query"/>
        //       <RequestPayload>
        //         <QueryFunction type="Enumeration" value="QueryServerInformation"/>
        //       </RequestPayload>
        //     </BatchItem>
        //   </RequestMessage>
        s.check(area, "Credential", "none in the request header",
            "Query (Server Information) without a Credential, even if --username gives one", Objects::noCredential);

        // [base-objects/nonce]
        // With the IV that the client gives, the server encrypts as OpenSSL does: the same bytes
        // and the same tag.
        // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Cryptographic Parameters (4.16 in
        // 2.0 and 2.1, 4.18 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(25 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="1938577695B4D3F211304F6E"/>
        //   </RequestPayload>
        s.check(area, "Nonce", "IV/Counter/Nonce given by the client",
            "Register (AES-256); Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes); compare with OpenSSL",
            Objects::nonceFromClient);

        // [base-objects/authenticated-encryption-additional-data]
        // The additional data protects the message: OpenSSL opens it with them, and Decrypt gives
        // the data with the same ones and refuses others.
        // KMIP: Authenticated Encryption Additional Data (7.1 in 2.0, 7.3 in 2.1 and 3.0); Encrypt
        // (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <RandomIV type="Boolean" value="true"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(19 bytes)"/>
        //     <AuthenticatedEncryptionAdditionalData type="ByteString" value="686561646572"/>
        //   </RequestPayload>
        s.check(area, "Authenticated Encryption Additional Data", "AES-GCM with additional data",
            "Register (AES-256); Encrypt (AES, GCM, Random IV, Additional Data); open with OpenSSL; Decrypt with the"
                + " same Additional Data, then with other (must fail)",
            Objects::additionalData);

        // [base-objects/correlation-value/hash-in-three-parts]
        // A hash made in three requests is that of the three parts together. The server gives a
        // Correlation Value with the first, and the others carry it.
        // It makes 3 checks: Correlation Value | Init Indicator | Final Indicator.
        // KMIP: Correlation Value (7.4 in 2.0, 7.8 in 2.1 and 3.0); Init Indicator (7.13 in 2.0,
        // 7.17 in 2.1, 7.18 in 3.0); Final Indicator (7.10 in 2.0, 7.14 in 2.1, 7.15 in 3.0); Hash
        // (6.1.23 in 2.0, 6.1.24 in 2.1, 6.1.30 in 3.0).
        // It sends, in KMIP 2.1, for Correlation Value:
        //   <Operation type="Enumeration" value="Hash"/>
        //   <RequestPayload>
        //     <CryptographicParameters>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="61"/>
        //     <InitIndicator type="Boolean" value="true"/>
        //   </RequestPayload>
        s.check(area, "Correlation Value", "Hash in three parts",
            "Hash (SHA-256, Init Indicator, \"a\"); Hash (Correlation Value, \"b\"); Hash (Correlation Value, Final"
                + " Indicator, \"c\"); compare with SHA-256 of \"abc\"",
            Objects::hashInParts);
        s.also(area, "Init Indicator");
        s.also(area, "Final Indicator");

        // [base-objects/correlation-value/mac-in-three-parts]
        // A MAC made in three requests is the one that OpenSSL computes of the three parts
        // together.
        // It makes 3 checks: Correlation Value | Init Indicator | Final Indicator.
        // KMIP: Correlation Value (7.4 in 2.0, 7.8 in 2.1 and 3.0); Init Indicator (7.13 in 2.0,
        // 7.17 in 2.1, 7.18 in 3.0); Final Indicator (7.10 in 2.0, 7.14 in 2.1, 7.15 in 3.0); MAC
        // (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0).
        // It sends, in KMIP 2.1, for Correlation Value:
        //   <Operation type="Enumeration" value="MAC"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="6F6E6520"/>
        //     <InitIndicator type="Boolean" value="true"/>
        //   </RequestPayload>
        s.check(area, "Correlation Value", "MAC in three parts",
            "Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final"
                + " Indicator); compare with OpenSSL",
            Objects::macInParts);
        s.also(area, "Init Indicator");
        s.also(area, "Final Indicator");

        // [base-objects/correlation-value/encrypt-and-decrypt-in-parts-aes-256]
        // Data encrypted in several requests are what OpenSSL gives for all of it, and are
        // decrypted in several requests too.
        // It makes 3 checks: Correlation Value | Init Indicator | Final Indicator.
        // KMIP: Correlation Value (7.4 in 2.0, 7.8 in 2.1 and 3.0); Init Indicator (7.13 in 2.0,
        // 7.17 in 2.1, 7.18 in 3.0); Final Indicator (7.10 in 2.0, 7.14 in 2.1, 7.15 in 3.0);
        // Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in
        // 3.0).
        // It sends, in KMIP 2.1, for Correlation Value:
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="CBC"/>
        //       <PaddingMethod type="Enumeration" value="PKCS5"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="1D3C5B7A99B8D7F61534537291B0CFEE"/>
        //     <InitIndicator type="Boolean" value="true"/>
        //   </RequestPayload>
        s.check(area, "Correlation Value", "Encrypt and Decrypt in parts (AES-256-CBC)",
            "Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final"
                + " Indicator); the same with Decrypt; compare with OpenSSL",
            Objects::cipherInParts);
        s.also(area, "Init Indicator");
        s.also(area, "Final Indicator");
    }

    // ---- Transparent key structures

    /** Registers a key that is a transparent structure: {@code material} is its Key Material. */
    private static String registerTransparent(Session s, int tag, int format, Item material, int algorithm, int bits,
            int usage) throws Fail {
        Item object = Kit.makeKey(tag, Kit.makeTransparentBlock(format, material, algorithm, bits));
        return Kit.register(s, object, Kit.keyAttributes(algorithm, bits, usage));
    }

    private static void transparentSymmetric(Session s) throws Fail {
        byte[] material = Kit.bytes(40, 32);
        Item structure = Item.structure(Tag.KEY_MATERIAL, Item.bytes(Tag.KEY, material));
        String id = registerTransparent(s, Tag.SYMMETRIC_KEY, KeyFormatType.TRANSPARENT_SYMMETRIC_KEY, structure,
            CryptographicAlgorithm.AES, 256, Kit.CIPHER_USAGE);
        Item block = Kit.getBlock(s, id, KeyFormatType.RAW);
        expectFormat(block, KeyFormatType.RAW);
        Session.ensure(Arrays.equals(Kit.blockBytes(block), material), "Get returned other key material");
        Item transparent = Kit.getBlock(s, id, KeyFormatType.TRANSPARENT_SYMMETRIC_KEY);
        expectFormat(transparent, KeyFormatType.TRANSPARENT_SYMMETRIC_KEY);
        Item got = Kit.keyMaterial(transparent);
        Session.ensure(got != null && got.type() == ItemType.STRUCTURE
            && Arrays.equals(Kit.childBytes(got, Tag.KEY), material), "the transparent structure holds other key material");
    }

    private static void transparentRsaPrivate(Session s) throws Fail {
        RSAPrivateCrtKey key = (RSAPrivateCrtKey) Local.rsa().getPrivate();
        Item material = Item.structure(Tag.KEY_MATERIAL, bigInteger(Tag.MODULUS, key.getModulus()),
            bigInteger(Tag.PRIVATE_EXPONENT, key.getPrivateExponent()),
            bigInteger(Tag.PUBLIC_EXPONENT, key.getPublicExponent()), bigInteger(Tag.P, key.getPrimeP()),
            bigInteger(Tag.Q, key.getPrimeQ()), bigInteger(Tag.PRIME_EXPONENT_P, key.getPrimeExponentP()),
            bigInteger(Tag.PRIME_EXPONENT_Q, key.getPrimeExponentQ()),
            bigInteger(Tag.CRT_COEFFICIENT, key.getCrtCoefficient()));
        String id = registerTransparent(s, Tag.PRIVATE_KEY, KeyFormatType.TRANSPARENT_RSA_PRIVATE_KEY, material,
            CryptographicAlgorithm.RSA, 2048, SIGN);
        getIsKey(s, id, KeyFormatType.PKCS_8, 0, true, key);
        getIsKey(s, id, KeyFormatType.TRANSPARENT_RSA_PRIVATE_KEY, KeyFormatType.TRANSPARENT_RSA_PRIVATE_KEY, true, key);
    }

    /** A pair the server generates, each key got in its transparent structure: both must be the same key. */
    private static Session.Body transparentGenerated(int algorithm, int bits, int curve, int privateFormat,
            int publicFormat) {
        return s -> {
            Kit.Pair pair = Kit.createKeyPair(s, algorithm, bits, curve, SIGN, VERIFY);
            Item privateBlock = Kit.getBlock(s, pair.privateId(), privateFormat);
            expectFormat(privateBlock, privateFormat);
            Item publicBlock = Kit.getBlock(s, pair.publicId(), publicFormat);
            expectFormat(publicBlock, publicFormat);
            PrivateKey privateKey = privateOf(s, privateBlock);
            sameKey(privateKey, publicOf(s, publicBlock));
        };
    }

    private static void transparentRsaPublic(Session s) throws Fail {
        RSAPublicKey key = (RSAPublicKey) Local.rsa().getPublic();
        Item material = Item.structure(Tag.KEY_MATERIAL, bigInteger(Tag.MODULUS, key.getModulus()),
            bigInteger(Tag.PUBLIC_EXPONENT, key.getPublicExponent()));
        String id = registerTransparent(s, Tag.PUBLIC_KEY, KeyFormatType.TRANSPARENT_RSA_PUBLIC_KEY, material,
            CryptographicAlgorithm.RSA, 2048, VERIFY);
        isPublicKey(s, id, key);
        getIsKey(s, id, KeyFormatType.TRANSPARENT_RSA_PUBLIC_KEY, KeyFormatType.TRANSPARENT_RSA_PUBLIC_KEY, false, key);
    }

    private static void transparentEcPrivate(Session s) throws Fail {
        Ec.Private key = (Ec.Private) Local.ec(CURVE).getPrivate();
        Item material = Item.structure(Tag.KEY_MATERIAL, Item.enumeration(Tag.RECOMMENDED_CURVE, RecommendedCurve.P_256),
            bigInteger(Tag.D, key.d));
        String id = registerTransparent(s, Tag.PRIVATE_KEY, KeyFormatType.TRANSPARENT_EC_PRIVATE_KEY, material,
            CryptographicAlgorithm.EC, 256, SIGN);
        getIsKey(s, id, KeyFormatType.PKCS_8, 0, true, key);
        getIsKey(s, id, KeyFormatType.TRANSPARENT_EC_PRIVATE_KEY, KeyFormatType.TRANSPARENT_EC_PRIVATE_KEY, true, key);
    }

    private static void transparentEcPublic(Session s) throws Fail {
        PublicKey key = Local.ec(CURVE).getPublic();
        Item material = Item.structure(Tag.KEY_MATERIAL, Item.enumeration(Tag.RECOMMENDED_CURVE, RecommendedCurve.P_256),
            Item.bytes(Tag.Q_STRING, Local.ecPoint(key)));
        String id = registerTransparent(s, Tag.PUBLIC_KEY, KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY, material,
            CryptographicAlgorithm.EC, 256, VERIFY);
        getIsKey(s, id, KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY, KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY, false, key);
    }

    /*
     * The 2048-bit MODP group with a 256-bit prime order subgroup of RFC 5114,
     * section 2.3: OpenSSL's "dh_2048_256", which the C verifier makes its DH
     * key in. The JDK has no key pair generator for a group with a Q.
     */
    private static final BigInteger DH_P = new BigInteger(
        "87A8E61DB4B6663CFFBBD19C651959998CEEF608660DD0F25D2CEED4435E3B00E00DF8F1D61957D4FAF7DF4561B2AA30"
            + "16C3D91134096FAA3BF4296D830E9A7C209E0C6497517ABD5A8A9D306BCF67ED91F9E6725B4758C022E0B1EF4275BF7B"
            + "6C5BFC11D45F9088B941F54EB1E59BB8BC39A0BF12307F5C4FDB70C581B23F76B63ACAE1CAA6B7902D52526735488A0E"
            + "F13C6D9A51BFA4AB3AD8347796524D8EF6A167B5A41825D967E144E5140564251CCACB83E6B486F6B3CA3F7971506026"
            + "C0B857F689962856DED4010ABD0BE621C3A3960A54E710C375F26375D7014103A4B54330C198AF126116D2276E11715F"
            + "693877FAD7EF09CADB094AE91E1A1597", 16);
    private static final BigInteger DH_Q = new BigInteger(
        "8CF83642A709A097B447997640129DA299B1A47D1EB3750BA308B0FE64F5FBD3", 16);
    private static final BigInteger DH_G = new BigInteger(
        "3FB32C9B73134D0B2E77506660EDBD484CA7B18F21EF205407F4793A1A0BA12510DBC15077BE463FFF4FED4AAC0BB555"
            + "BE3A6C1B0C6B47B1BC3773BF7E8C6F62901228F8C28CBB18A55AE31341000A650196F931C77A57F2DDF463E5E9EC144B"
            + "777DE62AAAB8A8628AC376D282D6ED3864E67982428EBC831D14348F6F2F9193B5045AF2767164E1DFC967C1FB3F2E55"
            + "A4BD1BFFE83B9C80D052B985D182EA0ADB2A3B7313D3FE14C8484B1E052588B9B7D2BBD2DF016199ECD06E1557CD0915"
            + "B3353BBB64E0EC377FD028370DF92B52C7891428CDC67EB6184B523D1DB246C32F63078490F00EF8D647D148D4795451"
            + "5E2327CFEF98C582664B4C0F6CC41659", 16);

    /**
     * A key of four numbers registered in its transparent structure (DSA and
     * DH): {@code numbers} are the tags and values sent. Get must answer in
     * the same format, with the same numbers; the Q of a DH key is optional,
     * and not compared.
     */
    private static void transparentNumbers(Session s, int tag, int format, int algorithm, int usage,
            int[] tags, BigInteger[] values) throws Fail {
        List<Item> numbers = new ArrayList<>();
        for (int i = 0; i < tags.length; i++) {
            numbers.add(bigInteger(tags[i], values[i]));
        }
        Item expected = Item.structure(Tag.KEY_MATERIAL, numbers);
        String id = registerTransparent(s, tag, format, expected, algorithm, 2048, usage);
        Item got = Kit.getBlock(s, id, 0);
        expectFormat(got, format);
        boolean dh = algorithm == CryptographicAlgorithm.DH;
        Item material = Kit.keyMaterial(got);
        boolean same = material != null && material.type() == ItemType.STRUCTURE;
        for (int i = 0; same && i < tags.length; i++) {
            if (dh && tags[i] == Tag.Q) {
                continue;
            }
            BigInteger found = numberOf(material, tags[i]);
            same = found != null && found.equals(values[i]);
        }
        Session.ensure(same, "Get returned another " + (dh ? "DH" : "DSA") + " key");
    }

    private static void dsaPrivate(Session s) throws Fail {
        DSAPrivateKey key = (DSAPrivateKey) Local.dsa().getPrivate();
        DSAParams p = key.getParams();
        transparentNumbers(s, Tag.PRIVATE_KEY, KeyFormatType.TRANSPARENT_DSA_PRIVATE_KEY, CryptographicAlgorithm.DSA,
            SIGN, new int[] {Tag.P, Tag.Q, Tag.G, Tag.X},
            new BigInteger[] {p.getP(), p.getQ(), p.getG(), key.getX()});
    }

    private static void dsaPublic(Session s) throws Fail {
        DSAPublicKey key = (DSAPublicKey) Local.dsa().getPublic();
        DSAParams p = key.getParams();
        transparentNumbers(s, Tag.PUBLIC_KEY, KeyFormatType.TRANSPARENT_DSA_PUBLIC_KEY, CryptographicAlgorithm.DSA,
            VERIFY, new int[] {Tag.P, Tag.Q, Tag.G, Tag.Y},
            new BigInteger[] {p.getP(), p.getQ(), p.getG(), key.getY()});
    }

    /** A new DH private number of the RFC 5114 group: in [1, q - 1]. */
    private static BigInteger dhPrivate() {
        BigInteger x = new BigInteger(DH_Q.bitLength() + 64, new SecureRandom());
        return x.mod(DH_Q.subtract(BigInteger.ONE)).add(BigInteger.ONE);
    }

    private static void dhPrivateKey(Session s) throws Fail {
        transparentNumbers(s, Tag.PRIVATE_KEY, KeyFormatType.TRANSPARENT_DH_PRIVATE_KEY, CryptographicAlgorithm.DH,
            CryptographicUsageMask.KEY_AGREEMENT, new int[] {Tag.P, Tag.Q, Tag.G, Tag.X},
            new BigInteger[] {DH_P, DH_Q, DH_G, dhPrivate()});
    }

    private static void dhPublicKey(Session s) throws Fail {
        BigInteger y = DH_G.modPow(dhPrivate(), DH_P);
        transparentNumbers(s, Tag.PUBLIC_KEY, KeyFormatType.TRANSPARENT_DH_PUBLIC_KEY, CryptographicAlgorithm.DH,
            CryptographicUsageMask.KEY_AGREEMENT, new int[] {Tag.P, Tag.Q, Tag.G, Tag.Y},
            new BigInteger[] {DH_P, DH_Q, DH_G, y});
    }

    private static void transparentKeys(Session s) {
        final Area area = Area.TRANSPARENT_KEY;

        // [transparent-keys/symmetric-key]
        // A key registered in this structure is given back in it and as its bytes.
        // It makes 2 checks: Symmetric Key | Symmetric Key: Transparent Symmetric Key.
        // KMIP: Transparent Symmetric Key (3.4 in 2.0 and 2.1, 3.5 in 3.0).
        // It sends, in KMIP 2.1, for Symmetric Key:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <SymmetricKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="TransparentSymmetricKey"/>
        //         <KeyValue>
        //           <KeyMaterial>
        //             <Key type="ByteString" value="(32 bytes)"/>
        //           </KeyMaterial>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         <CryptographicLength type="Integer" value="256"/>
        //       </KeyBlock>
        //     </SymmetricKey>
        //   </RequestPayload>
        s.check(area, "Symmetric Key", "Register in this structure, Get in it and in Raw",
            "Register (Symmetric Key, Transparent Symmetric Key); Get (Key Format Type Raw); Get (Key Format Type"
                + " Transparent Symmetric Key)",
            Objects::transparentSymmetric);
        s.also(Area.KEY_FORMAT, "Symmetric Key: Transparent Symmetric Key");

        // [transparent-keys/rsa-private-key/register-in-this-structure-and-get]
        // A key registered with all its numbers is the same key in PKCS#8 and in this structure.
        // It makes 2 checks: RSA Private Key | RSA Private Key: Transparent RSA Private Key.
        // KMIP: Transparent RSA Private Key (3.7 in 2.0 and 2.1, 3.8 in 3.0).
        // It sends, in KMIP 2.1, for RSA Private Key:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="PrivateKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <CryptographicLength type="Integer" value="2048"/>
        //       <CryptographicUsageMask type="Integer" value="Sign"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <PrivateKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="TransparentRSAPrivateKey"/>
        //         <KeyValue>
        //           <KeyMaterial>
        //             <Modulus type="BigInteger" value="(264 bytes)"/>
        //             <PrivateExponent type="BigInteger" value="(256 bytes)"/>
        //             <PublicExponent type="BigInteger" value="0000000000010001"/>
        //             <P type="BigInteger" value="(136 bytes)"/>
        //             <Q type="BigInteger" value="(136 bytes)"/>
        //             <PrimeExponentP type="BigInteger" value="(128 bytes)"/>
        //             <PrimeExponentQ type="BigInteger" value="(128 bytes)"/>
        //             <CRTCoefficient type="BigInteger" value="(136 bytes)"/>
        //           </KeyMaterial>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //         <CryptographicLength type="Integer" value="2048"/>
        //       </KeyBlock>
        //     </PrivateKey>
        //   </RequestPayload>
        s.check(area, "RSA Private Key", "Register in this structure and Get",
            "Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA"
                + " Private Key)",
            Objects::transparentRsaPrivate);
        s.also(Area.KEY_FORMAT, "RSA Private Key: Transparent RSA Private Key");
        // [transparent-keys/rsa-private-key/get-a-key-the-server-generated]
        // Both keys of a pair that the server made are given in their structures, with the same
        // modulus.
        // It makes 2 checks: RSA Private Key | RSA Public Key.
        // KMIP: Transparent RSA Private Key (3.7 in 2.0 and 2.1, 3.8 in 3.0); Transparent RSA
        // Public Key (3.8 in 2.0 and 2.1, 3.9 in 3.0).
        // It sends, in KMIP 2.1, for RSA Private Key:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyFormatType type="Enumeration" value="TransparentRSAPrivateKey"/>
        //   </RequestPayload>
        s.check(area, "RSA Private Key", "Get a key the server generated",
            "Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public"
                + " Key); compare the moduli",
            transparentGenerated(CryptographicAlgorithm.RSA, 2048, 0, KeyFormatType.TRANSPARENT_RSA_PRIVATE_KEY,
                KeyFormatType.TRANSPARENT_RSA_PUBLIC_KEY));
        s.also(area, "RSA Public Key");

        // [transparent-keys/rsa-public-key]
        // A key registered with its two numbers is the same key in X.509 and in this structure.
        // It makes 2 checks: RSA Public Key | RSA Public Key: Transparent RSA Public Key.
        // KMIP: Transparent RSA Public Key (3.8 in 2.0 and 2.1, 3.9 in 3.0).
        // It sends, in KMIP 2.1, for RSA Public Key:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="PublicKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <CryptographicLength type="Integer" value="2048"/>
        //       <CryptographicUsageMask type="Integer" value="Verify"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <PublicKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="TransparentRSAPublicKey"/>
        //         <KeyValue>
        //           <KeyMaterial>
        //             <Modulus type="BigInteger" value="(264 bytes)"/>
        //             <PublicExponent type="BigInteger" value="0000000000010001"/>
        //           </KeyMaterial>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //         <CryptographicLength type="Integer" value="2048"/>
        //       </KeyBlock>
        //     </PublicKey>
        //   </RequestPayload>
        s.check(area, "RSA Public Key", "Register in this structure and Get",
            "Register (Public Key, Transparent RSA Public Key); Get (X.509); Get (Transparent RSA Public Key)",
            Objects::transparentRsaPublic);
        s.also(Area.KEY_FORMAT, "RSA Public Key: Transparent RSA Public Key");

        // [transparent-keys/ec-private-key/register-in-this-structure-and-get]
        // A key registered with its curve and its number is the same key in PKCS#8 and in this
        // structure.
        // It makes 2 checks: EC Private Key | EC Private Key: Transparent EC Private Key.
        // KMIP: Transparent EC Private Key (3.11 in 2.0 and 2.1, 3.12 in 3.0).
        // It sends, in KMIP 2.1, for EC Private Key:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="PrivateKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="EC"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Sign"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <PrivateKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="TransparentECPrivateKey"/>
        //         <KeyValue>
        //           <KeyMaterial>
        //             <RecommendedCurve type="Enumeration" value="P_256"/>
        //             <D type="BigInteger" value="(32 bytes)"/>
        //           </KeyMaterial>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="EC"/>
        //         <CryptographicLength type="Integer" value="256"/>
        //       </KeyBlock>
        //     </PrivateKey>
        //   </RequestPayload>
        s.check(area, "EC Private Key", "Register in this structure and Get",
            "Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key)",
            Objects::transparentEcPrivate);
        s.also(Area.KEY_FORMAT, "EC Private Key: Transparent EC Private Key");
        // [transparent-keys/ec-private-key/get-a-key-the-server-generated]
        // Both keys of a pair that the server made are given in their structures: the point of the
        // public key is that of the private one.
        // It makes 2 checks: EC Private Key | EC Public Key.
        // KMIP: Transparent EC Private Key (3.11 in 2.0 and 2.1, 3.12 in 3.0); Transparent EC
        // Public Key (3.12 in 2.0 and 2.1, 3.13 in 3.0).
        // It sends, in KMIP 2.1, for EC Private Key:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyFormatType type="Enumeration" value="TransparentECPrivateKey"/>
        //   </RequestPayload>
        s.check(area, "EC Private Key", "Get a key the server generated",
            "Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public"
                + " Key); compare",
            transparentGenerated(CryptographicAlgorithm.EC, 256, RecommendedCurve.P_256,
                KeyFormatType.TRANSPARENT_EC_PRIVATE_KEY, KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY));
        s.also(area, "EC Public Key");

        // [transparent-keys/ec-public-key]
        // A key registered with its curve and its point is given back with the same ones.
        // It makes 2 checks: EC Public Key | EC Public Key: Transparent EC Public Key.
        // KMIP: Transparent EC Public Key (3.12 in 2.0 and 2.1, 3.13 in 3.0).
        // It sends, in KMIP 2.1, for EC Public Key:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="PublicKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="EC"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Verify"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <PublicKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="TransparentECPublicKey"/>
        //         <KeyValue>
        //           <KeyMaterial>
        //             <RecommendedCurve type="Enumeration" value="P_256"/>
        //             <QString type="ByteString" value="(65 bytes)"/>
        //           </KeyMaterial>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="EC"/>
        //         <CryptographicLength type="Integer" value="256"/>
        //       </KeyBlock>
        //     </PublicKey>
        //   </RequestPayload>
        s.check(area, "EC Public Key", "Register in this structure and Get",
            "Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get"
                + " (Transparent EC Public Key)",
            Objects::transparentEcPublic);
        s.also(Area.KEY_FORMAT, "EC Public Key: Transparent EC Public Key");

        // [transparent-keys/dsa-private-key]
        // A key registered with its numbers is given back with the same ones.
        // It makes 2 checks: DSA Private Key | DSA Private Key: Transparent DSA Private Key.
        // KMIP: Transparent DSA Private Key (3.5 in 2.0 and 2.1, 3.6 in 3.0).
        // It sends, in KMIP 2.1, for DSA Private Key:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="PrivateKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="DSA"/>
        //       <CryptographicLength type="Integer" value="2048"/>
        //       <CryptographicUsageMask type="Integer" value="Sign"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <PrivateKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="TransparentDSAPrivateKey"/>
        //         <KeyValue>
        //           <KeyMaterial>
        //             <P type="BigInteger" value="(264 bytes)"/>
        //             <Q type="BigInteger" value="(40 bytes)"/>
        //             <G type="BigInteger" value="(256 bytes)"/>
        //             <X type="BigInteger" value="(32 bytes)"/>
        //           </KeyMaterial>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="DSA"/>
        //         <CryptographicLength type="Integer" value="2048"/>
        //       </KeyBlock>
        //     </PrivateKey>
        //   </RequestPayload>
        s.check(area, "DSA Private Key", "Register in this structure and Get",
            "Register (Private Key, Transparent DSA Private Key, 2048 bits); Get", Objects::dsaPrivate);
        s.also(Area.KEY_FORMAT, "DSA Private Key: Transparent DSA Private Key");
        // [transparent-keys/dsa-public-key]
        // A key registered with its numbers is given back with the same ones.
        // It makes 2 checks: DSA Public Key | DSA Public Key: Transparent DSA Public Key.
        // KMIP: Transparent DSA Public Key (3.6 in 2.0 and 2.1, 3.7 in 3.0).
        // It sends, in KMIP 2.1, for DSA Public Key:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="PublicKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="DSA"/>
        //       <CryptographicLength type="Integer" value="2048"/>
        //       <CryptographicUsageMask type="Integer" value="Verify"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <PublicKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="TransparentDSAPublicKey"/>
        //         <KeyValue>
        //           <KeyMaterial>
        //             <P type="BigInteger" value="(264 bytes)"/>
        //             <Q type="BigInteger" value="(40 bytes)"/>
        //             <G type="BigInteger" value="(256 bytes)"/>
        //             <Y type="BigInteger" value="(256 bytes)"/>
        //           </KeyMaterial>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="DSA"/>
        //         <CryptographicLength type="Integer" value="2048"/>
        //       </KeyBlock>
        //     </PublicKey>
        //   </RequestPayload>
        s.check(area, "DSA Public Key", "Register in this structure and Get",
            "Register (Public Key, Transparent DSA Public Key, 2048 bits); Get", Objects::dsaPublic);
        s.also(Area.KEY_FORMAT, "DSA Public Key: Transparent DSA Public Key");

        // J, which is optional, is not sent.
        // [transparent-keys/dh-private-key]
        // A key registered with its numbers is given back with the same ones.
        // KMIP: Transparent DH Private Key (3.9 in 2.0 and 2.1, 3.10 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="PrivateKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="DH"/>
        //       <CryptographicLength type="Integer" value="2048"/>
        //       <CryptographicUsageMask type="Integer" value="KeyAgreement"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <PrivateKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="TransparentDHPrivateKey"/>
        //         <KeyValue>
        //           <KeyMaterial>
        //             <P type="BigInteger" value="(264 bytes)"/>
        //             <Q type="BigInteger" value="(40 bytes)"/>
        //             <G type="BigInteger" value="(256 bytes)"/>
        //             <X type="BigInteger" value="(32 bytes)"/>
        //           </KeyMaterial>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="DH"/>
        //         <CryptographicLength type="Integer" value="2048"/>
        //       </KeyBlock>
        //     </PrivateKey>
        //   </RequestPayload>
        s.check(area, "DH Private Key", "Register in this structure and Get",
            "Register (Private Key, Transparent DH Private Key, RFC 5114 2048-bit group); Get", Objects::dhPrivateKey);
        // [transparent-keys/dh-public-key]
        // A key registered with its numbers is given back with the same ones.
        // KMIP: Transparent DH Public Key (3.10 in 2.0 and 2.1, 3.11 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="PublicKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="DH"/>
        //       <CryptographicLength type="Integer" value="2048"/>
        //       <CryptographicUsageMask type="Integer" value="KeyAgreement"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <PublicKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="TransparentDHPublicKey"/>
        //         <KeyValue>
        //           <KeyMaterial>
        //             <P type="BigInteger" value="(264 bytes)"/>
        //             <Q type="BigInteger" value="(40 bytes)"/>
        //             <G type="BigInteger" value="(256 bytes)"/>
        //             <Y type="BigInteger" value="(bytes)"/>
        //           </KeyMaterial>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="DH"/>
        //         <CryptographicLength type="Integer" value="2048"/>
        //       </KeyBlock>
        //     </PublicKey>
        //   </RequestPayload>
        s.check(area, "DH Public Key", "Register in this structure and Get",
            "Register (Public Key, Transparent DH Public Key, RFC 5114 2048-bit group); Get", Objects::dhPublicKey);
    }

    // ---- Key format types: symmetric keys and secrets

    private static void rawByDefault(Session s) throws Fail {
        String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        expectFormat(Kit.getBlock(s, id, 0), KeyFormatType.RAW);
    }

    private static void rawAskedFor(Session s) throws Fail {
        byte[] material = Kit.bytes(41, 32);
        String id = Kit.registerSymmetric(s, CryptographicAlgorithm.AES, material, Kit.CIPHER_USAGE);
        Item block = Kit.getBlock(s, id, KeyFormatType.RAW);
        expectFormat(block, KeyFormatType.RAW);
        Session.ensure(Arrays.equals(Kit.blockBytes(block), material), "Get returned other key material");
        Kit.Exported out = Kit.export(s, new ExportRequest().uniqueIdentifier(id).keyFormatType(KeyFormatType.RAW));
        byte[] bytes = Kit.keyBytes(s, out.object());
        Session.ensure(bytes != null && Arrays.equals(bytes, material), () -> "Export returned "
            + Kit.describe(out.object()));
    }

    private static void transparentSymmetricGenerated(Session s) throws Fail {
        String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        byte[] raw = Kit.getBytes(s, id);
        Item block = Kit.getBlock(s, id, KeyFormatType.TRANSPARENT_SYMMETRIC_KEY);
        expectFormat(block, KeyFormatType.TRANSPARENT_SYMMETRIC_KEY);
        Session.ensure(Arrays.equals(Kit.blockBytes(block), raw), "the transparent structure holds other key material");
    }

    private static void opaqueAskedFor(Session s) throws Fail {
        String id = Kit.createAes(s, 256, Kit.CIPHER_USAGE);
        expectFormat(Kit.getBlock(s, id, KeyFormatType.OPAQUE), KeyFormatType.OPAQUE);
    }

    private static void secretRawByDefault(Session s) throws Fail {
        String id = Operations.registerPassword(s, Kit.text("a password"));
        Item got = Kit.get(s, id);
        expectObject(got, Tag.SECRET_DATA);
        expectFormat(got.child(Tag.KEY_BLOCK), KeyFormatType.RAW);
    }

    private static void secretOpaque(Session s) throws Fail {
        byte[] secret = Kit.bytes(42, 24);
        String id = Kit.register(s, passwordObject(KeyFormatType.OPAQUE, secret), null);
        Item got = Kit.get(s, id);
        expectObject(got, Tag.SECRET_DATA);
        Item block = got.child(Tag.KEY_BLOCK);
        s.note("returned as " + formatName(formatOf(block)));
        Session.ensure(Arrays.equals(Kit.blockBytes(block), secret), "Get returned another secret");
    }

    private static void symmetricFormats(Session s) {
        final Area area = Area.KEY_FORMAT;

        // [key-formats/symmetric-key-raw/the-default-format-of-get]
        // Get without a format gives a symmetric key as its bytes: Raw.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1,
        // 4.29 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(area, "Symmetric Key: Raw", "the default format of Get", "Create (AES-256); Get without Key Format Type",
            Objects::rawByDefault);
        // [key-formats/symmetric-key-raw/get-and-export-asking-for-the-format]
        // Get and Export give the bytes that were registered when they are asked for Raw.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Export (6.1.18 in 2.0 and 2.1, 6.1.24
        // in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyFormatType type="Enumeration" value="Raw"/>
        //   </RequestPayload>
        s.check(area, "Symmetric Key: Raw", "Get and Export asking for the format",
            "Register (AES-256, Raw); Get (Key Format Type Raw); Export (Key Format Type Raw)", Objects::rawAskedFor);
        // [key-formats/symmetric-key-transparent-symmetric-key]
        // A key that the server made is the same in this structure and as its bytes.
        // It makes 2 checks: Symmetric Key: Transparent Symmetric Key | Symmetric Key.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Transparent Symmetric Key (3.4 in 2.0
        // and 2.1, 3.5 in 3.0).
        // It sends, in KMIP 2.1, for Symmetric Key: Transparent Symmetric Key:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyFormatType type="Enumeration" value="TransparentSymmetricKey"/>
        //   </RequestPayload>
        s.check(area, "Symmetric Key: Transparent Symmetric Key", "Get a key the server generated",
            "Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key)",
            Objects::transparentSymmetricGenerated);
        s.also(Area.TRANSPARENT_KEY, "Symmetric Key");
        // [key-formats/symmetric-key-opaque]
        // The server gives a symmetric key as Opaque when it is asked for so.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1,
        // 4.29 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyFormatType type="Enumeration" value="Opaque"/>
        //   </RequestPayload>
        s.check(area, "Symmetric Key: Opaque", "Get asking for the format", "Create (AES-256); Get (Key Format Type Opaque)",
            Objects::opaqueAskedFor);

        // [key-formats/secret-data-raw]
        // Get without a format gives a secret as its bytes: Raw.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Secret Data (2.7 in 2.0 and 2.1, 2.2.7
        // in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(area, "Secret Data: Raw", "the default format of Get",
            "Register (Secret Data, Raw); Get without Key Format Type", Objects::secretRawByDefault);
        // [key-formats/secret-data-opaque]
        // A secret registered as Opaque is given back with the same bytes.
        // KMIP: Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in 3.0); Key Format Type (4.26 in 2.0 and
        // 2.1, 4.29 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SecretData"/>
        //     <Attributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <SecretData>
        //       <SecretDataType type="Enumeration" value="Password"/>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="Opaque"/>
        //         <KeyValue>
        //           <KeyMaterial type="ByteString" value="(24 bytes)"/>
        //         </KeyValue>
        //       </KeyBlock>
        //     </SecretData>
        //   </RequestPayload>
        s.check(area, "Secret Data: Opaque", "Register in the format and Get",
            "Register (Secret Data, Opaque key block); Get", Objects::secretOpaque);
    }

    // ---- Key format types: RSA and EC keys

    /**
     * One check of the formats of the RSA or the EC key pair of the run:
     * {@code ec} the EC pair, else the RSA one; {@code isPrivate} the private
     * key, else the public one; {@code format} the Key Format Type the check
     * is about.
     */
    private record FormatCase(String row, boolean ec, boolean isPrivate, int format) {
        KeyPair pair() {
            return ec ? Local.ec(CURVE) : Local.rsa();
        }

        Key key() {
            return isPrivate ? pair().getPrivate() : pair().getPublic();
        }

        /** Registers the key pair of the case and gives the key it is about. */
        String register(Session s) throws Fail {
            Kit.Pair pair = ec ? registerEc(s, CURVE) : registerRsa(s);
            return isPrivate ? pair.privateId() : pair.publicId();
        }
    }

    /** Get without Key Format Type: the format is the one of the case. */
    private static Session.Body defaultFormat(FormatCase c) {
        return s -> {
            String id = c.register(s);
            getIsKey(s, id, 0, c.format(), c.isPrivate(), c.key());
        };
    }

    /** Get and Export a key in the format of the case, checking it is the local key. */
    private static Session.Body fetchInFormat(FormatCase c) {
        return s -> {
            String id = c.register(s);
            getIsKey(s, id, c.format(), c.format(), c.isPrivate(), c.key());
            Kit.Exported out = Kit.export(s, new ExportRequest().uniqueIdentifier(id).keyFormatType(c.format()));
            Item block = Kit.keyBlock(out.object());
            if (block == null) {
                throw Fail.wrong("Export returned no key block");
            }
            expectFormat(block, c.format());
            sameKey(keyOf(s, block, c.isPrivate()), c.key());
        };
    }

    /** The encodings a key is registered in. */
    private enum DerKind {
        /** PKCS#1 RSAPrivateKey or SEC 1 ECPrivateKey. */
        TRADITIONAL,
        /** PrivateKeyInfo. */
        PKCS8,
        /** PKCS#1 RSAPublicKey. */
        PKCS1_PUBLIC,
        /** SubjectPublicKeyInfo. */
        SPKI
    }

    /**
     * The check of a case. KMIP says of PKCS#8 that it is an encoded private
     * key: a server that refuses to have a public key so does nothing wrong.
     * The first time, the standard way, it may be refused for something else.
     */
    private static Session.Body checked(FormatCase c, Session.Body body) {
        if (c.isPrivate() || c.format() != KeyFormatType.PKCS_8) {
            return body;
        }
        return s -> {
            try {
                body.run(s);
            } catch (Fail f) {
                if (f.wasRefused() && s.way() == Way.FLEXIBLE) {
                    throw new Fail(
                        Outcome.notInVersion("KMIP has PKCS#8 for private keys only (" + f.outcome() + ")"));
                }
                throw f;
            }
        };
    }

    /** Register a key in the format of the case and Get it: a private key in PKCS#8, a public one in X.509. */
    private static Session.Body registerInFormat(FormatCase c, DerKind kind) {
        return s -> {
            KeyPair pair = c.pair();
            byte[] der = switch (kind) {
                case TRADITIONAL -> Local.privateKeyToDer(pair.getPrivate());
                case PKCS8 -> Local.privateKeyToPkcs8(pair.getPrivate());
                case PKCS1_PUBLIC -> Local.rsaPublicToPkcs1(pair.getPublic());
                case SPKI -> Local.publicKeyToDer(pair.getPublic());
            };
            int algorithm = c.ec() ? CryptographicAlgorithm.EC : CryptographicAlgorithm.RSA;
            int bits = c.ec() ? 256 : 2048;
            Item object = Kit.makeKey(c.isPrivate() ? Tag.PRIVATE_KEY : Tag.PUBLIC_KEY,
                Kit.makeKeyBlock(c.format(), der, algorithm, bits));
            String id = Kit.register(s, object, Kit.keyAttributes(algorithm, bits, c.isPrivate() ? SIGN : VERIFY));
            if (c.isPrivate()) {
                getIsKey(s, id, KeyFormatType.PKCS_8, KeyFormatType.PKCS_8, true, c.key());
            } else {
                isPublicKey(s, id, c.key());
            }
        };
    }

    /**
     * Runs the checks "Get and Export asking for the format" of a table: what
     * is sent names the format of each row. {@code registered} is what the
     * check registers first.
     */
    private static void fetchChecks(Session s, List<FormatCase> cases, String registered) {
        for (FormatCase c : cases) {
            String format = Kit.enumName(Tag.KEY_FORMAT_TYPE, c.format());
            // [key-formats/get-and-export-in-the-format]
            // Get and Export give the key in the format they are asked for, and OpenSSL reads in it
            // the key that was registered.
            // It makes 13 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Private
            // Key: Transparent RSA Private Key | RSA Public Key: PKCS#1 | and more.
            // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Export (6.1.18 in 2.0 and 2.1,
            // 6.1.24 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in 3.0).
            // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change
            // KeyFormatType):
            //   <Operation type="Enumeration" value="Get"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <KeyFormatType type="Enumeration" value="PKCS_1"/>
            //   </RequestPayload>
            s.check(Area.KEY_FORMAT, c.row(), "Get and Export asking for the format",
                "Register (" + registered + "); Get (Key Format Type " + format + "); Export (the same)",
                checked(c, fetchInFormat(c)));
        }
    }

    private static void registerCheck(Session s, FormatCase c, String sent, DerKind kind) {
        // [key-formats/register-and-get-in-the-format]
        // The server takes a key in that format, and gives the same key in PKCS#8 if it is private
        // and in X.509 if it is public.
        // It makes 9 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Public Key:
        // PKCS#1 | RSA Public Key: PKCS#8 | and more.
        // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Format Type (4.26 in
        // 2.0 and 2.1, 4.29 in 3.0).
        // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change
        // CryptographicAlgorithm, CryptographicLength, CryptographicUsageMask, KeyFormatType,
        // KeyMaterial and more):
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="PrivateKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <CryptographicLength type="Integer" value="2048"/>
        //       <CryptographicUsageMask type="Integer" value="Sign"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //     <PrivateKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="PKCS_1"/>
        //         <KeyValue>
        //           <KeyMaterial type="ByteString" value="(1191 bytes)"/>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //         <CryptographicLength type="Integer" value="2048"/>
        //       </KeyBlock>
        //     </PrivateKey>
        //   </RequestPayload>
        s.check(Area.KEY_FORMAT, c.row(), "Register in the format and Get", sent, checked(c, registerInFormat(c, kind)));
    }

    private static void rsaFormats(Session s) {
        final Area area = Area.KEY_FORMAT;

        FormatCase privateDefault = new FormatCase("RSA Private Key: PKCS#1", false, true, KeyFormatType.PKCS_1);
        // [key-formats/default-format-of-a-generated-pair]
        // Get without a format gives a key of a pair in the one that KMIP says is the default of
        // its type.
        // It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
        // Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1,
        // 4.29 in 3.0).
        // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(area, privateDefault.row(), "the default format of Get",
            "Register (RSA private key, PKCS#8); Get without Key Format Type", defaultFormat(privateDefault));
        FormatCase publicDefault = new FormatCase("RSA Public Key: PKCS#1", false, false, KeyFormatType.PKCS_1);
        // [key-formats/default-format-of-a-generated-pair]
        // Get without a format gives a key of a pair in the one that KMIP says is the default of
        // its type.
        // It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
        // Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1,
        // 4.29 in 3.0).
        // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(area, publicDefault.row(), "the default format of Get",
            "Register (RSA public key, SubjectPublicKeyInfo); Get without Key Format Type",
            defaultFormat(publicDefault));

        fetchChecks(s, List.of(new FormatCase("RSA Private Key: PKCS#1", false, true, KeyFormatType.PKCS_1),
            new FormatCase("RSA Private Key: PKCS#8", false, true, KeyFormatType.PKCS_8),
            new FormatCase("RSA Private Key: Transparent RSA Private Key", false, true,
                KeyFormatType.TRANSPARENT_RSA_PRIVATE_KEY)),
            "RSA private key, PKCS#8");
        fetchChecks(s, List.of(new FormatCase("RSA Public Key: PKCS#1", false, false, KeyFormatType.PKCS_1),
            new FormatCase("RSA Public Key: PKCS#8", false, false, KeyFormatType.PKCS_8),
            new FormatCase("RSA Public Key: Transparent RSA Public Key", false, false,
                KeyFormatType.TRANSPARENT_RSA_PUBLIC_KEY),
            new FormatCase("RSA Public Key: X.509", false, false, KeyFormatType.X_509)),
            "RSA public key, SubjectPublicKeyInfo");

        registerCheck(s, new FormatCase("RSA Private Key: PKCS#1", false, true, KeyFormatType.PKCS_1),
            "Register (RSA private key, PKCS#1 RSAPrivateKey); Get (PKCS#8)", DerKind.TRADITIONAL);
        registerCheck(s, new FormatCase("RSA Private Key: PKCS#8", false, true, KeyFormatType.PKCS_8),
            "Register (RSA private key, PKCS#8 PrivateKeyInfo); Get (PKCS#8)", DerKind.PKCS8);
        registerCheck(s, new FormatCase("RSA Public Key: PKCS#1", false, false, KeyFormatType.PKCS_1),
            "Register (RSA public key, PKCS#1 RSAPublicKey); Get (X.509)", DerKind.PKCS1_PUBLIC);
        registerCheck(s, new FormatCase("RSA Public Key: PKCS#8", false, false, KeyFormatType.PKCS_8),
            "Register (RSA public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509)", DerKind.SPKI);
        registerCheck(s, new FormatCase("RSA Public Key: X.509", false, false, KeyFormatType.X_509),
            "Register (RSA public key, SubjectPublicKeyInfo as X.509); Get (the same)", DerKind.SPKI);
    }

    /**
     * Get of the EC public key as a Transparent EC Public Key with a Key
     * Compression Type: the point must be of the kind asked for. An
     * uncompressed point starts with 4; a compressed one with 2 or 3, which
     * says the sign of the coordinate left out.
     */
    private static Session.Body compressedPoint(int compression, int length, int firstA, int firstB, String wrong) {
        return s -> {
            Kit.Pair pair = registerEc(s, CURVE);
            GetResponse got = s.go("Get", new GetRequest().uniqueIdentifier(pair.publicId())
                .keyFormatType(KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY).keyCompressionType(compression));
            Item block = Kit.keyBlock(got.object());
            if (block == null) {
                throw Fail.wrong("no key block");
            }
            Item material = Kit.keyMaterial(block);
            byte[] point = null;
            if (material != null && material.type() == ItemType.STRUCTURE
                    && formatOf(block) == KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY) {
                point = Kit.childBytes(material, Tag.Q_STRING);
            }
            Session.ensure(point != null && point.length == length && (point[0] == firstA || point[0] == firstB),
                wrong);
            sameKey(publicOf(s, block), Local.ec(CURVE).getPublic());
        };
    }

    private static void ecFormats(Session s) {
        final Area area = Area.KEY_FORMAT;

        FormatCase privateDefault = new FormatCase("EC Private Key: Transparent EC Private Key", true, true,
            KeyFormatType.TRANSPARENT_EC_PRIVATE_KEY);
        // [key-formats/default-format-of-a-generated-pair]
        // Get without a format gives a key of a pair in the one that KMIP says is the default of
        // its type.
        // It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
        // Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1,
        // 4.29 in 3.0).
        // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(area, privateDefault.row(), "the default format of Get",
            "Register (EC P-256 private key, PKCS#8); Get without Key Format Type", defaultFormat(privateDefault));
        FormatCase publicDefault = new FormatCase("EC Public Key: Transparent EC Public Key", true, false,
            KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY);
        // [key-formats/default-format-of-a-generated-pair]
        // Get without a format gives a key of a pair in the one that KMIP says is the default of
        // its type.
        // It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
        // Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1,
        // 4.29 in 3.0).
        // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(area, publicDefault.row(), "the default format of Get",
            "Register (EC P-256 public key, SubjectPublicKeyInfo); Get without Key Format Type",
            defaultFormat(publicDefault));

        fetchChecks(s, List.of(new FormatCase("EC Private Key: Transparent EC Private Key", true, true,
            KeyFormatType.TRANSPARENT_EC_PRIVATE_KEY),
            new FormatCase("EC Private Key: PKCS#8", true, true, KeyFormatType.PKCS_8),
            new FormatCase("EC Private Key: ECPrivateKey", true, true, KeyFormatType.ECPRIVATEKEY)),
            "EC P-256 private key, PKCS#8");
        fetchChecks(s, List.of(new FormatCase("EC Public Key: Transparent EC Public Key", true, false,
            KeyFormatType.TRANSPARENT_EC_PUBLIC_KEY),
            new FormatCase("EC Public Key: PKCS#8", true, false, KeyFormatType.PKCS_8),
            new FormatCase("EC Public Key: X.509", true, false, KeyFormatType.X_509)),
            "EC P-256 public key, SubjectPublicKeyInfo");

        registerCheck(s, new FormatCase("EC Private Key: PKCS#8", true, true, KeyFormatType.PKCS_8),
            "Register (EC P-256 private key, PKCS#8); Get (PKCS#8)", DerKind.PKCS8);
        registerCheck(s, new FormatCase("EC Private Key: ECPrivateKey", true, true, KeyFormatType.ECPRIVATEKEY),
            "Register (EC P-256 private key, SEC 1 ECPrivateKey); Get (PKCS#8)", DerKind.TRADITIONAL);
        registerCheck(s, new FormatCase("EC Public Key: PKCS#8", true, false, KeyFormatType.PKCS_8),
            "Register (EC P-256 public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509)", DerKind.SPKI);
        registerCheck(s, new FormatCase("EC Public Key: X.509", true, false, KeyFormatType.X_509),
            "Register (EC P-256 public key, SubjectPublicKeyInfo as X.509); Get (the same)", DerKind.SPKI);

        // [key-formats/key-compression-type-ec-public-key-type]
        // The server gives the point of a public key with its two coordinates when it is asked for
        // so.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Transparent EC Public Key (3.12 in 2.0
        // and 2.1, 3.13 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyFormatType type="Enumeration" value="TransparentECPublicKey"/>
        //     <KeyCompressionType type="Enumeration" value="ECPublicKeyTypeUncompressed"/>
        //   </RequestPayload>
        s.check(area, "Key Compression Type: EC Public Key Type Uncompressed", "Get asking for it",
            "Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type"
                + " Uncompressed)",
            compressedPoint(KeyCompressionType.EC_PUBLIC_KEY_TYPE_UNCOMPRESSED, 65, 4, 4,
                "the point is not an uncompressed P-256 point"));
        // [key-formats/key-compression-type-ec-public-key-type-2]
        // The server gives the point of a public key compressed, with one coordinate, when it is
        // asked for so.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Transparent EC Public Key (3.12 in 2.0
        // and 2.1, 3.13 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyFormatType type="Enumeration" value="TransparentECPublicKey"/>
        //     <KeyCompressionType type="Enumeration" value="ECPublicKeyTypeX9_62CompressedPrime"/>
        //   </RequestPayload>
        s.check(area, "Key Compression Type: EC Public Key Type X9.62 Compressed Prime", "Get asking for it",
            "Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type"
                + " X9.62 Compressed Prime)",
            compressedPoint(KeyCompressionType.EC_PUBLIC_KEY_TYPE_X9_62_COMPRESSED_PRIME, 33, 2, 3,
                "the point is not a compressed P-256 point"));
    }

    // ---- Key format types: PKCS#12 and certificates

    private static final String PKCS12_PASSWORD = "kmipkit-interop-password";

    /** What {@link #importPkcs12} asked for and what the server answered. */
    private record Imported(String asked, String imported) {}

    /**
     * Import: a PKCS#12 archive with the EC key of the run, as a Private Key
     * with the PKCS#12 Password Link {@code link}.
     */
    private static Imported importPkcs12(Session s, byte[] archive, Item link) throws Fail {
        Item object = Kit.makeKey(Tag.PRIVATE_KEY,
            Kit.makeKeyBlock(KeyFormatType.PKCS_12, archive, CryptographicAlgorithm.EC, 256));
        Attributes attributes = new Attributes().addItem(link);
        String asked = s.name();
        ImportResponse answer = s.go("Import", new ImportRequest().uniqueIdentifier(asked)
            .objectType(ObjectType.PRIVATE_KEY).attributes(attributes).object(object));
        String imported = Kit.text(answer.uniqueIdentifier());
        s.track(imported);
        return new Imported(asked, imported);
    }

    /** The object a Link attribute points to; null if the item is not a Link. */
    private static String linkedObject(Item link) {
        if (link.tag() != Tag.LINK) {
            return null;
        }
        return Kit.childText(link, Tag.LINKED_OBJECT_IDENTIFIER);
    }

    private static void pkcs12Import(Session s) throws Fail {
        byte[] archive = Local.pkcs12(Local.ec(CURVE), PKCS12_PASSWORD);
        String secret = Operations.registerPassword(s, Kit.text(PKCS12_PASSWORD));
        Imported ids = importPkcs12(s, archive,
            Kit.makeLinkAttribute(s, LinkType.PKCS_12_PASSWORD_LINK, secret));
        // Cosmian KMS also makes a public key, which no Link of the private
        // key names: "<identifier>_pk".
        if (s.serverIs("cosmian")) {
            trackLinked(s, ids.asked() + "_pk", archive);
        }
        getIsKey(s, ids.imported(), KeyFormatType.PKCS_8, 0, true, Local.ec(CURVE).getPrivate());
        int special = Kit.linkTag(s, LinkType.PKCS_12_CERTIFICATE_LINK);
        int plain = Kit.linkTag(s, LinkType.CERTIFICATE_LINK);
        // In 2.x both are in Link.
        List<Item> links = special == plain ? Kit.attributes(s, ids.imported(), plain)
            : Kit.attributes(s, ids.imported(), special, plain);
        s.note("links of the private key: " + Kit.itemsLine(links));
        String certificate = null;
        for (Item item : links) {
            Item.Link link = item.asLink().orElse(null);
            if (link == null || link.linkedObject().equals(secret)) {
                continue;
            }
            trackLinked(s, link.linkedObject(), archive);
            if (link.linkType() == LinkType.PKCS_12_CERTIFICATE_LINK || link.linkType() == LinkType.CERTIFICATE_LINK) {
                certificate = link.linkedObject();
            }
        }
        Session.ensure(certificate != null,
            () -> "the private key has no link to its certificate: " + Kit.itemsLine(links));
        Session.ensure(Arrays.equals(Operations.getCertificate(s, certificate).der(),
            Local.pkcs12Certificate(archive, PKCS12_PASSWORD)),
            "the certificate it links to is not the one of the archive");
    }

    /**
     * Tracks an object that a Link of the imported key names, or that the server
     * may have made by another name, if it is of the archive, its certificate or its public key: the server made it. Another is
     * told, and never destroyed.
     */
    private static void trackLinked(Session s, String id, byte[] archive) {
        boolean its = false;
        try {
            Item found = Kit.get(s, id);
            if (found.tag() == Tag.CERTIFICATE) {
                its = Arrays.equals(Kit.childBytes(found, Tag.CERTIFICATE_VALUE),
                    Local.pkcs12Certificate(archive, PKCS12_PASSWORD));
            } else if (found.tag() == Tag.PUBLIC_KEY) {
                sameKey(publicOf(s, Kit.keyBlock(found)), Local.ec(CURVE).getPrivate());
                its = true;
            }
        } catch (Fail f) {
            if (Kit.isGone(f)) {
                return;
            }
            // It cannot be known, so it is not of the archive.
        }
        if (its) {
            s.track(id);
        } else {
            s.note("the server has " + id + ", which is not of the archive: it is left as it was");
        }
    }

    private static void pkcs12ImportCosmian(Session s) throws Fail {
        byte[] archive = Local.pkcs12(Local.ec(CURVE), PKCS12_PASSWORD);
        Imported ids = importPkcs12(s, archive,
            Kit.makeLink(s, LinkType.PKCS_12_PASSWORD_LINK, PKCS12_PASSWORD));
        trackLinked(s, ids.asked() + "_pk", archive);
        for (Item link : Kit.attributes(s, ids.imported(), Tag.LINK)) {
            String linked = linkedObject(link);
            if (linked != null) {
                trackLinked(s, linked, archive);
            }
        }
        getIsKey(s, ids.imported(), KeyFormatType.PKCS_8, 0, true, Local.ec(CURVE).getPrivate());
    }

    private static void verifyWithCertificate(Session s) throws Fail {
        KeyPair key = Local.rsa();
        byte[] der = Local.certificate(key, "kmipkit-interop-verify");
        String id = Kit.register(s, certificateObject(der),
            new Attributes().addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.VERIFY));
        // A server may or may not have certificates activated: either is fine.
        try {
            Kit.activate(s, id);
        } catch (Fail f) {
            // Forgiven.
        }
        byte[] data = Kit.text("verified with a certificate");
        byte[] signature = Local.sign(key.getPrivate(), HashingAlgorithm.SHA_256, Local.RsaScheme.PKCS1, data);
        SignatureVerifyRequest request = new SignatureVerifyRequest().uniqueIdentifier(id).signatureData(signature)
            .cryptographicParameters(Kit.padded(CryptographicAlgorithm.RSA, PaddingMethod.PKCS1_V1_5,
                HashingAlgorithm.SHA_256));
        int validity = s.go("Signature Verify", request.data(data)).validityIndicator();
        Session.ensure(validity == ValidityIndicator.VALID,
            () -> "a valid signature gives " + Operations.maybeEnum(Tag.VALIDITY_INDICATOR, validity));
        String what = "Signature Verify of altered data";
        Operations.expectInvalid(s, what, () -> s.go(what, request.data(Kit.text("something else"))).validityIndicator());
    }

    private static void otherFormats(Session s) {
        final Area area = Area.KEY_FORMAT;

        // [key-formats/private-key-pkcs-12]
        // From an archive whose password is in a secret of the server, it takes the key and its
        // certificate: the key has a Link to the certificate, which is that of the archive.
        // KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Link (4.31 in 2.0 and 2.1).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Import"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$NAME_0"/>
        //     <ObjectType type="Enumeration" value="PrivateKey"/>
        //     <Attributes>
        //       <Link>
        //         <LinkType type="Enumeration" value="PKCS_12PasswordLink"/>
        //         <LinkedObjectIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //       </Link>
        //     </Attributes>
        //     <PrivateKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="PKCS_12"/>
        //         <KeyValue>
        //           <KeyMaterial type="ByteString" value="(bytes)"/>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="EC"/>
        //         <CryptographicLength type="Integer" value="256"/>
        //       </KeyBlock>
        //     </PrivateKey>
        //   </RequestPayload>
        s.check(area, "Private Key: PKCS#12", "Import an archive with a key and its certificate",
            "Register (Secret Data: the password); Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link"
                + " to the secret); Get; Get Attributes (Link); Get of the certificate it links to, which must be the"
                + " one of the archive",
            Objects::pkcs12Import);
        // [vendor-cosmian/import-a-pkcs-12-with-its-password]
        // Cosmian KMS takes the password of an archive in the Link itself: the key can be read, and
        // has a Link to its certificate.
        // KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Link (4.31 in 2.0 and 2.1).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Import"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$NAME_0"/>
        //     <ObjectType type="Enumeration" value="PrivateKey"/>
        //     <Attributes>
        //       <Link>
        //         <LinkType type="Enumeration" value="PKCS_12PasswordLink"/>
        //         <LinkedObjectIdentifier type="TextString" value="kmipkit-interop-password"/>
        //       </Link>
        //     </Attributes>
        //     <PrivateKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="PKCS_12"/>
        //         <KeyValue>
        //           <KeyMaterial type="ByteString" value="(bytes)"/>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="EC"/>
        //         <CryptographicLength type="Integer" value="256"/>
        //       </KeyBlock>
        //     </PrivateKey>
        //   </RequestPayload>
        s.check(Area.VENDOR_COSMIAN, "Import: a PKCS#12 with its password in the link", "an EC P-256 key",
            "Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link whose Linked Object Identifier is"
                + " the password itself); Get",
            Objects::pkcs12ImportCosmian);

        // Verifying with the registered certificate shows the server reads
        // the key inside an X.509 certificate.
        // [key-formats/certificate-x-509]
        // A signature is verified with a certificate that was registered: Valid for its data, and
        // not for other data.
        // KMIP: Signature Verify (6.1.50 in 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Certificate (2.1 in
        // 2.0 and 2.1, 2.2.1 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="SignatureVerify"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(27 bytes)"/>
        //     <SignatureData type="ByteString" value="(256 bytes)"/>
        //   </RequestPayload>
        s.check(area, "Certificate: X.509", "Signature Verify with a registered certificate",
            "Register (Certificate, X.509, RSA, Cryptographic Usage Mask Verify); Activate; Signature Verify (PKCS#1 "
                + "v1.5, SHA-256) with the"
                + " certificate's identifier (valid, then altered data)",
            Objects::verifyWithCertificate);
    }
}
