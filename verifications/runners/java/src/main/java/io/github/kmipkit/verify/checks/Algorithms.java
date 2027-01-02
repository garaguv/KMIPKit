package io.github.kmipkit.verify.checks;

import io.github.kmipkit.Byok;
import io.github.kmipkit.Cloud;
import io.github.kmipkit.DecryptRequest;
import io.github.kmipkit.DecryptResponse;
import io.github.kmipkit.DeriveKeyRequest;
import io.github.kmipkit.Encoding;
import io.github.kmipkit.EncryptRequest;
import io.github.kmipkit.EncryptResponse;
import io.github.kmipkit.ExportRequest;
import io.github.kmipkit.GetRequest;
import io.github.kmipkit.HashRequest;
import io.github.kmipkit.Id;
import io.github.kmipkit.ImportRequest;
import io.github.kmipkit.Item;
import io.github.kmipkit.JwsKey;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.MacRequest;
import io.github.kmipkit.MacVerifyRequest;
import io.github.kmipkit.SignRequest;
import io.github.kmipkit.SignatureVerifyRequest;
import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.DerivationMethod;
import io.github.kmipkit.spec.DigitalSignatureAlgorithm;
import io.github.kmipkit.spec.EncodingOption;
import io.github.kmipkit.spec.HashingAlgorithm;
import io.github.kmipkit.spec.ItemType;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.KeyWrapType;
import io.github.kmipkit.spec.LinkType;
import io.github.kmipkit.spec.MaskGenerator;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.PaddingMethod;
import io.github.kmipkit.spec.RecommendedCurve;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.spec.ValidityIndicator;
import io.github.kmipkit.spec.WrappingMethod;
import io.github.kmipkit.vendors.Cosmian;
import io.github.kmipkit.verify.Area;
import io.github.kmipkit.verify.Catalogue;
import io.github.kmipkit.verify.Der;
import io.github.kmipkit.verify.Ec;
import io.github.kmipkit.verify.Fail;
import io.github.kmipkit.verify.Kit;
import io.github.kmipkit.verify.Local;
import io.github.kmipkit.verify.Outcome;
import io.github.kmipkit.verify.Session;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

/**
 * The checks of verifications/runners/rust/src/checks/algorithms.rs (and
 * verifications/runners/c/checks_algorithms.c): key generation, key pairs,
 * encryption, signatures, MACs, hashes, key derivation and key wrapping.
 *
 * <p>Wherever the local cryptography ({@link Local}) has the algorithm, the
 * server's result is compared with what it computes, in both directions. The
 * texts of the report are the ones of the Rust and C verifiers, which name
 * that side "OpenSSL"; the outcomes must read the same whichever verifier
 * made them.
 */
public final class Algorithms {
    private Algorithms() {}

    private static final int SIGN = CryptographicUsageMask.SIGN;
    private static final int VERIFY = CryptographicUsageMask.VERIFY;
    private static final byte[] NO_BYTES = new byte[0];

    public static void run(Session s) {
        keyGeneration(s);
        keyPairs(s);
        symmetricEncryption(s);
        asymmetricEncryption(s);
        signatures(s);
        macs(s);
        hashes(s);
        derivations(s);
        wrapping(s);
    }

    // ---- Small helpers

    /** Whether both hold the same bytes; null is no bytes at all, and equal only to null. */
    private static boolean same(byte[] a, byte[] b) {
        return Arrays.equals(a, b);
    }

    private static byte[] slice(byte[] bytes, int from, int length) {
        return Arrays.copyOfRange(bytes, from, from + length);
    }

    /** A Validity Indicator of a response as the Rust verifier prints it. */
    private static String validityText(int indicator) {
        return switch (indicator) {
            case 0 -> "None";
            case ValidityIndicator.VALID -> "Some(Valid)";
            case ValidityIndicator.INVALID -> "Some(Invalid)";
            case ValidityIndicator.UNKNOWN -> "Some(Unknown)";
            default -> String.format("Some(Unknown(0x%08x))", indicator);
        };
    }

    /** A request that answers a Validity Indicator. */
    @FunctionalInterface
    private interface Verification {
        int indicator() throws Fail;
    }

    /**
     * What a check does when the server may either answer Invalid or refuse:
     * a refusal is noted, with {@code what} naming what was verified, and the
     * check goes on.
     */
    private static void invalidOrRefused(Session s, Verification request, String what) throws Fail {
        int indicator;
        try {
            indicator = request.indicator();
        } catch (Fail f) {
            if (!f.wasRefused()) {
                throw f;
            }
            s.note(what + " is refused with " + f.refusalReason() + " instead of answered Invalid");
            return;
        }
        Session.ensure(indicator == ValidityIndicator.INVALID, () -> what + " gives " + validityText(indicator));
    }

    // ---- Create

    private record GeneratedKey(String row, int algorithm, int bits, int usage) {}

    private static final GeneratedKey[] GENERATED_KEYS = {
        new GeneratedKey("AES-128", CryptographicAlgorithm.AES, 128, Kit.CIPHER_USAGE),
        new GeneratedKey("AES-192", CryptographicAlgorithm.AES, 192, Kit.CIPHER_USAGE),
        new GeneratedKey("AES-256", CryptographicAlgorithm.AES, 256, Kit.CIPHER_USAGE),
        new GeneratedKey("AES-512 (for XTS)", CryptographicAlgorithm.AES, 512, Kit.CIPHER_USAGE),
        new GeneratedKey("ChaCha20-256", CryptographicAlgorithm.CHACHA20, 256, Kit.CIPHER_USAGE),
        new GeneratedKey("ChaCha20-Poly1305-256", CryptographicAlgorithm.CHACHA20POLY1305, 256, Kit.CIPHER_USAGE),
        new GeneratedKey("HMAC-SHA1", CryptographicAlgorithm.HMAC_SHA1, 160, Kit.MAC_USAGE),
        new GeneratedKey("HMAC-SHA224", CryptographicAlgorithm.HMAC_SHA224, 224, Kit.MAC_USAGE),
        new GeneratedKey("HMAC-SHA256", CryptographicAlgorithm.HMAC_SHA256, 256, Kit.MAC_USAGE),
        new GeneratedKey("HMAC-SHA384", CryptographicAlgorithm.HMAC_SHA384, 384, Kit.MAC_USAGE),
        new GeneratedKey("HMAC-SHA512", CryptographicAlgorithm.HMAC_SHA512, 512, Kit.MAC_USAGE),
        new GeneratedKey("HMAC-SHA3-256", CryptographicAlgorithm.HMAC_SHA3_256, 256, Kit.MAC_USAGE),
        new GeneratedKey("HMAC-SHA3-512", CryptographicAlgorithm.HMAC_SHA3_512, 512, Kit.MAC_USAGE),
        // The length the test cases of the standard give a three-key 3DES
        // key (SKFF-M-4-21 and the others of the kind).
        new GeneratedKey("3DES-168", CryptographicAlgorithm._3DES, 168, Kit.CIPHER_USAGE),
        new GeneratedKey("Camellia-256", CryptographicAlgorithm.CAMELLIA, 256, Kit.CIPHER_USAGE),
        new GeneratedKey("ARIA-256", CryptographicAlgorithm.ARIA, 256, Kit.CIPHER_USAGE),
        new GeneratedKey("SM4-128", CryptographicAlgorithm.SM4, 128, Kit.CIPHER_USAGE),
        new GeneratedKey("Twofish-256", CryptographicAlgorithm.TWOFISH, 256, Kit.CIPHER_USAGE),
    };

    private static void createAndGet(Session s, GeneratedKey wanted) throws Fail {
        io.github.kmipkit.Attributes attributes = new io.github.kmipkit.Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, wanted.algorithm())
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, wanted.bits())
            .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, wanted.usage()).addName(s.name());
        String id = Kit.text(s.go("Create", new io.github.kmipkit.CreateRequest()
            .objectType(ObjectType.SYMMETRIC_KEY).attributes(attributes)).uniqueIdentifier());
        s.track(id);

        byte[] key = Kit.getBytes(s, id);
        Session.ensure(Kit.keyBits(wanted.algorithm(), key.length) == wanted.bits(),
            () -> "the key has " + key.length * 8 + " bits");
        List<Item> found = Kit.attributes(s, id, Tag.CRYPTOGRAPHIC_ALGORITHM, Tag.CRYPTOGRAPHIC_LENGTH);
        Item algorithm = Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, wanted.algorithm());
        Item length = Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, wanted.bits());
        Session.ensure(Kit.itemsContain(found, algorithm) && Kit.itemsContain(found, length),
            () -> "the attributes are " + Kit.itemsLine(found));
    }

    private static void keyGeneration(Session s) {
        for (GeneratedKey key : GENERATED_KEYS) {
            String sent = "Create (Symmetric Key, " + Kit.enumName(Tag.CRYPTOGRAPHIC_ALGORITHM, key.algorithm()) + ", "
                + key.bits() + "); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length)";
            // [key-generation/create]
            // The server makes a key of that algorithm: Get gives as many bytes as its length says,
            // and its attributes are those that were asked for.
            // It makes 18 checks: AES-128 | AES-192 | AES-256 | AES-512 (for XTS) | and more.
            // KMIP: Create (6.1.8); Cryptographic Algorithm (4.13 in 2.0 and 2.1, 4.15 in 3.0);
            // Cryptographic Length (4.15 in 2.0 and 2.1, 4.17 in 3.0).
            // It sends, in KMIP 2.1, for AES-128 (in the others change CryptographicAlgorithm,
            // CryptographicLength, CryptographicUsageMask):
            //   <Operation type="Enumeration" value="Create"/>
            //   <RequestPayload>
            //     <ObjectType type="Enumeration" value="SymmetricKey"/>
            //     <Attributes>
            //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
            //       <CryptographicLength type="Integer" value="128"/>
            //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
            //       <Name>
            //         <NameValue type="TextString" value="$NAME_0"/>
            //         <NameType type="Enumeration" value="UninterpretedTextString"/>
            //       </Name>
            //     </Attributes>
            //   </RequestPayload>
            s.check(Area.KEY_GENERATION, key.row(), "Create and Get", sent, x -> createAndGet(x, key));
        }
    }

    // ---- Create Key Pair

    /** What the public key of a generated pair must be. */
    private enum PairKind {
        /** {@code expected} is the number of bits. */
        RSA,
        /** {@code expected} is the OpenSSL NID of the curve. */
        EC,
        /** {@code expected} is the OpenSSL identifier of the key type. */
        OTHER,
        /** {@code expected} is the number of bits. */
        DSA,
        /** {@code expected} is the number of bits. */
        DH,
        /** An algorithm the JDK may not have: {@code expected} is the bytes of the key, after {@link #spkiStart}. */
        SPKI
    }

    /**
     * The SubjectPublicKeyInfo of a public key that came as its bytes: one of RFC 8410 by the algorithm its key
     * block says, since one of SLH-DSA has as many, and a post-quantum one by how many there are.
     */
    public static byte[] publicKeyInfo(int said, byte[] raw) throws Fail {
        String edwards = said == CryptographicAlgorithm.ED25519 && raw.length == 32 ? "302A300506032B6570032100"
            : said == CryptographicAlgorithm.ED448 && raw.length == 57 ? "3043300506032B6571033A00"
            : said == CryptographicAlgorithm.ECDH && raw.length == 32 ? "302A300506032B656E032100"
            : said == CryptographicAlgorithm.ECDH && raw.length == 56 ? "3042300506032B656F033900" : null;
        if (edwards != null) {
            return HexFormat.of().parseHex(edwards + HexFormat.of().formatHex(raw));
        }
        int algorithm = switch (raw.length) {
            case 800 -> CryptographicAlgorithm.ML_KEM_512;
            case 1184 -> CryptographicAlgorithm.ML_KEM_768;
            case 1568 -> CryptographicAlgorithm.ML_KEM_1024;
            case 1312 -> CryptographicAlgorithm.ML_DSA_44;
            case 1952 -> CryptographicAlgorithm.ML_DSA_65;
            case 2592 -> CryptographicAlgorithm.ML_DSA_87;
            case 32 -> CryptographicAlgorithm.SLH_DSA_SHA2_128S;
            default -> throw Fail.wrong("the public key came as " + raw.length + " bytes, of no known algorithm");
        };
        byte[] start = spkiStart(algorithm);
        byte[] whole = Arrays.copyOf(start, start.length + raw.length);
        System.arraycopy(raw, 0, whole, start.length, raw.length);
        return whole;
    }

    /**
     * How the SubjectPublicKeyInfo of an algorithm of FIPS 203, 204 or 205
     * starts, up to the key, with the object identifier NIST gives it.
     */
    static byte[] spkiStart(int algorithm) {
        return HexFormat.of().parseHex(switch (algorithm) {
            case CryptographicAlgorithm.ML_KEM_512 -> "30820332300B06096086480165030404010382032100";
            case CryptographicAlgorithm.ML_KEM_768 -> "308204B2300B0609608648016503040402038204A100";
            case CryptographicAlgorithm.ML_KEM_1024 -> "30820632300B06096086480165030404030382062100";
            case CryptographicAlgorithm.ML_DSA_44 -> "30820532300B06096086480165030403110382052100";
            case CryptographicAlgorithm.ML_DSA_65 -> "308207B2300B0609608648016503040312038207A100";
            case CryptographicAlgorithm.ML_DSA_87 -> "30820A32300B060960864801650304031303820A2100";
            case CryptographicAlgorithm.SLH_DSA_SHA2_128S -> "3030300B0609608648016503040314032100";
            default -> throw new IllegalArgumentException("no SubjectPublicKeyInfo of algorithm " + algorithm);
        });
    }

    /*
     * The OpenSSL identifiers the Rust and C verifiers print in their texts:
     * key types (EVP_PKEY_*) and curves (NID_*). The key is read here from its
     * DER, and these numbers keep the texts the same.
     */
    private static final int EVP_PKEY_RSA = 6;
    private static final int EVP_PKEY_DH = 28;
    private static final int EVP_PKEY_DSA = 116;
    private static final int EVP_PKEY_DHX = 920;
    private static final int EVP_PKEY_EC = 408;
    private static final int EVP_PKEY_X25519 = 1034;
    private static final int EVP_PKEY_X448 = 1035;
    private static final int EVP_PKEY_ED25519 = 1087;
    private static final int EVP_PKEY_ED448 = 1088;
    private static final int NID_PRIME192V1 = 409;
    private static final int NID_SECP224R1 = 713;
    private static final int NID_PRIME256V1 = 415;
    private static final int NID_SECP384R1 = 715;
    private static final int NID_SECP521R1 = 716;
    private static final int NID_SECP256K1 = 714;
    private static final int NID_BRAINPOOLP256R1 = 927;

    /** The key type of an algorithm OID of a SubjectPublicKeyInfo; 0 if OpenSSL has none for it. */
    private static int keyType(String oid) {
        return switch (oid) {
            case "1.2.840.113549.1.1.1" -> EVP_PKEY_RSA;
            case "1.2.840.113549.1.1.10" -> 912;
            case "1.2.840.10040.4.1" -> EVP_PKEY_DSA;
            case "1.2.840.113549.1.3.1" -> EVP_PKEY_DH;
            case "1.2.840.10046.2.1" -> EVP_PKEY_DHX;
            case Ec.EC_PUBLIC_KEY -> EVP_PKEY_EC;
            case "1.3.101.110" -> EVP_PKEY_X25519;
            case "1.3.101.111" -> EVP_PKEY_X448;
            case "1.3.101.112" -> EVP_PKEY_ED25519;
            case "1.3.101.113" -> EVP_PKEY_ED448;
            default -> 0;
        };
    }

    /** The NID of a named curve OID; 0 if unknown. */
    private static int curveNid(String oid) {
        return switch (oid) {
            case "1.2.840.10045.3.1.1" -> NID_PRIME192V1;
            case "1.3.132.0.33" -> NID_SECP224R1;
            case "1.2.840.10045.3.1.7" -> NID_PRIME256V1;
            case "1.3.132.0.34" -> NID_SECP384R1;
            case "1.3.132.0.35" -> NID_SECP521R1;
            case "1.3.132.0.10" -> NID_SECP256K1;
            case "1.3.36.3.3.2.8.1.1.7" -> NID_BRAINPOOLP256R1;
            default -> 0;
        };
    }

    /** What a SubjectPublicKeyInfo says about its key: type, length in bits, and curve (0: none). */
    private record Spki(int type, int bits, int curve) {}

    /**
     * Reads a SubjectPublicKeyInfo, the key inside included, as far as the
     * checks look into it.
     *
     * @throws IllegalArgumentException if it is not one OpenSSL reads
     */
    private static Spki readSpki(byte[] der) {
        Der.Node spki = Der.parse(der);
        List<Der.Node> parts = spki.children();
        if (spki.tag() != Der.SEQUENCE || parts.size() != 2 || parts.get(0).tag() != Der.SEQUENCE
                || parts.get(1).tag() != Der.BIT_STRING) {
            throw new IllegalArgumentException("not a SubjectPublicKeyInfo");
        }
        List<Der.Node> algorithm = parts.get(0).children();
        String oid = algorithm.get(0).oid();
        int type = keyType(oid);
        switch (type) {
            case EVP_PKEY_RSA -> {
                List<Der.Node> numbers = parts.get(1).inner().children();
                if (numbers.size() != 2) {
                    throw new IllegalArgumentException("not an RSA public key");
                }
                positive(numbers.get(1));
                return new Spki(type, positive(numbers.get(0)).bitLength(), 0);
            }
            case EVP_PKEY_DSA, EVP_PKEY_DH, EVP_PKEY_DHX -> {
                // The parameters start with p, whatever comes after.
                BigInteger p = positive(algorithm.get(1).children().get(0));
                BigInteger y = positive(parts.get(1).inner());
                if (y.compareTo(p) >= 0) {
                    throw new IllegalArgumentException("the public number is not below p");
                }
                return new Spki(type, p.bitLength(), 0);
            }
            case EVP_PKEY_EC -> {
                String curve = algorithm.get(1).oid();
                Ec.Curve known = Ec.Curve.ofOid(curve);
                if (known == null) {
                    throw new IllegalArgumentException("a key on the curve " + curve);
                }
                Ec.publicKey(known, parts.get(1).bits());
                return new Spki(type, known.n.bitLength(), curveNid(curve));
            }
            case EVP_PKEY_X25519, EVP_PKEY_X448, EVP_PKEY_ED25519, EVP_PKEY_ED448 -> {
                int length = type == EVP_PKEY_X448 ? 56 : type == EVP_PKEY_ED448 ? 57 : 32;
                if (parts.get(1).bits().length != length) {
                    throw new IllegalArgumentException("a key of " + parts.get(1).bits().length + " bytes");
                }
                return new Spki(type, 0, 0);
            }
            default -> throw new IllegalArgumentException("a public key of the algorithm " + oid);
        }
    }

    private static BigInteger positive(Der.Node number) {
        BigInteger value = number.integer();
        if (value.signum() <= 0) {
            throw new IllegalArgumentException("a number that is not positive");
        }
        return value;
    }

    /** An OpenSSL key type as the Rust verifier prints it. */
    private static String keyTypeText(int type) {
        return "Id(" + type + ")";
    }

    /** The curve of a key as the Rust verifier prints it. */
    private static String curveText(int nid) {
        return nid == 0 ? "None" : "Some(Nid(" + nid + "))";
    }

    private record KeyPairCase(String row, String variant, int algorithm, boolean byValue, int bits, int curve,
            PairKind kind, int expected) {}

    private static final String BY_VALUE = "by the KMIP 3.0 value, in this version's message";

    private static final KeyPairCase[] KEY_PAIRS = {
        new KeyPairCase("RSA-1024", "RSA", CryptographicAlgorithm.RSA, false, 1024, 0, PairKind.RSA, 1024),
        new KeyPairCase("RSA-2048", "RSA", CryptographicAlgorithm.RSA, false, 2048, 0, PairKind.RSA, 2048),
        new KeyPairCase("RSA-3072", "RSA", CryptographicAlgorithm.RSA, false, 3072, 0, PairKind.RSA, 3072),
        new KeyPairCase("RSA-4096", "RSA", CryptographicAlgorithm.RSA, false, 4096, 0, PairKind.RSA, 4096),
        new KeyPairCase("EC P-192", "EC", CryptographicAlgorithm.EC, false, 192, RecommendedCurve.P_192, PairKind.EC,
            NID_PRIME192V1),
        new KeyPairCase("EC P-224", "EC", CryptographicAlgorithm.EC, false, 224, RecommendedCurve.P_224, PairKind.EC,
            NID_SECP224R1),
        new KeyPairCase("EC P-256", "EC", CryptographicAlgorithm.EC, false, 256, RecommendedCurve.P_256, PairKind.EC,
            NID_PRIME256V1),
        new KeyPairCase("EC P-256", "ECDSA", CryptographicAlgorithm.ECDSA, false, 256, RecommendedCurve.P_256,
            PairKind.EC, NID_PRIME256V1),
        new KeyPairCase("EC P-256", "ECDH", CryptographicAlgorithm.ECDH, false, 256, RecommendedCurve.P_256,
            PairKind.EC, NID_PRIME256V1),
        new KeyPairCase("EC P-256", "EC, the curve implied by the length", CryptographicAlgorithm.EC, false, 256, 0,
            PairKind.EC, NID_PRIME256V1),
        new KeyPairCase("EC P-384", "EC", CryptographicAlgorithm.EC, false, 384, RecommendedCurve.P_384, PairKind.EC,
            NID_SECP384R1),
        new KeyPairCase("EC P-521", "EC", CryptographicAlgorithm.EC, false, 521, RecommendedCurve.P_521, PairKind.EC,
            NID_SECP521R1),
        new KeyPairCase("EC secp256k1", "EC", CryptographicAlgorithm.EC, false, 256, RecommendedCurve.SECP256K1,
            PairKind.EC, NID_SECP256K1),
        new KeyPairCase("EC brainpoolP256r1", "EC", CryptographicAlgorithm.EC, false, 256,
            RecommendedCurve.BRAINPOOLP256R1, PairKind.EC, NID_BRAINPOOLP256R1),
        new KeyPairCase("X25519", "ECDH with CURVE25519", CryptographicAlgorithm.ECDH, false, 256,
            RecommendedCurve.CURVE25519, PairKind.OTHER, EVP_PKEY_X25519),
        new KeyPairCase("X25519", "EC with CURVE25519", CryptographicAlgorithm.EC, false, 256,
            RecommendedCurve.CURVE25519, PairKind.OTHER, EVP_PKEY_X25519),
        new KeyPairCase("X448", "ECDH with CURVE448", CryptographicAlgorithm.ECDH, false, 448,
            RecommendedCurve.CURVE448, PairKind.OTHER, EVP_PKEY_X448),
        new KeyPairCase("Ed25519", "Cryptographic Algorithm Ed25519", CryptographicAlgorithm.ED25519, false, 256, 0,
            PairKind.OTHER, EVP_PKEY_ED25519),
        new KeyPairCase("Ed25519", "Cryptographic Algorithm Ed25519 with CURVE25519", CryptographicAlgorithm.ED25519,
            false, 256, RecommendedCurve.CURVE25519, PairKind.OTHER, EVP_PKEY_ED25519),
        new KeyPairCase("Ed448", "Cryptographic Algorithm Ed448", CryptographicAlgorithm.ED448, false, 456, 0,
            PairKind.OTHER, EVP_PKEY_ED448),
        new KeyPairCase("DSA-2048", "DSA", CryptographicAlgorithm.DSA, false, 2048, 0, PairKind.DSA, 2048),
        new KeyPairCase("DH-2048", "DH", CryptographicAlgorithm.DH, false, 2048, 0, PairKind.DH, 2048),
        new KeyPairCase("ML-KEM-512", "by name", CryptographicAlgorithm.ML_KEM_512, false, 0, 0, PairKind.SPKI, 800),
        new KeyPairCase("ML-KEM-512", BY_VALUE, CryptographicAlgorithm.ML_KEM_512, true, 0, 0, PairKind.SPKI, 800),
        new KeyPairCase("ML-KEM-768", "by name", CryptographicAlgorithm.ML_KEM_768, false, 0, 0, PairKind.SPKI, 1184),
        new KeyPairCase("ML-KEM-768", BY_VALUE, CryptographicAlgorithm.ML_KEM_768, true, 0, 0, PairKind.SPKI, 1184),
        new KeyPairCase("ML-KEM-1024", "by name", CryptographicAlgorithm.ML_KEM_1024, false, 0, 0, PairKind.SPKI, 1568),
        new KeyPairCase("ML-KEM-1024", BY_VALUE, CryptographicAlgorithm.ML_KEM_1024, true, 0, 0, PairKind.SPKI, 1568),
        new KeyPairCase("ML-DSA-44", "by name", CryptographicAlgorithm.ML_DSA_44, false, 0, 0, PairKind.SPKI, 1312),
        new KeyPairCase("ML-DSA-44", BY_VALUE, CryptographicAlgorithm.ML_DSA_44, true, 0, 0, PairKind.SPKI, 1312),
        new KeyPairCase("ML-DSA-65", "by name", CryptographicAlgorithm.ML_DSA_65, false, 0, 0, PairKind.SPKI, 1952),
        new KeyPairCase("ML-DSA-65", BY_VALUE, CryptographicAlgorithm.ML_DSA_65, true, 0, 0, PairKind.SPKI, 1952),
        new KeyPairCase("ML-DSA-87", "by name", CryptographicAlgorithm.ML_DSA_87, false, 0, 0, PairKind.SPKI, 2592),
        new KeyPairCase("ML-DSA-87", BY_VALUE, CryptographicAlgorithm.ML_DSA_87, true, 0, 0, PairKind.SPKI, 2592),
        new KeyPairCase("SLH-DSA-SHA2-128s", "by name", CryptographicAlgorithm.SLH_DSA_SHA2_128S, false, 0, 0,
            PairKind.SPKI, 32),
        new KeyPairCase("SLH-DSA-SHA2-128s", BY_VALUE, CryptographicAlgorithm.SLH_DSA_SHA2_128S, true, 0, 0,
            PairKind.SPKI, 32),
    };

    private static void createKeyPair(Session s, KeyPairCase pair) throws Fail {
        boolean agreement = pair.kind() == PairKind.OTHER
            && (pair.expected() == EVP_PKEY_X25519 || pair.expected() == EVP_PKEY_X448);
        int privateUsage = agreement ? CryptographicUsageMask.DECRYPT : SIGN;
        int publicUsage = agreement ? CryptographicUsageMask.ENCRYPT : VERIFY;
        if (pair.kind() == PairKind.DH) {
            privateUsage = CryptographicUsageMask.KEY_AGREEMENT;
            publicUsage = CryptographicUsageMask.KEY_AGREEMENT;
        } else if (pair.row().startsWith("ML-KEM-")) {
            privateUsage = Versions.KEM_PRIVATE_USAGE;
            publicUsage = Versions.KEM_PUBLIC_USAGE;
        }
        Kit.Pair created = pair.byValue()
            ? Kit.createKeyPairByValue(s, pair.algorithm(), pair.bits(), pair.curve(), privateUsage, publicUsage)
            : Kit.createKeyPair(s, pair.algorithm(), pair.bits(), pair.curve(), privateUsage, publicUsage);
        Operations.expectLink(s, created.privateId(), LinkType.PUBLIC_KEY_LINK, created.publicId());
        Operations.expectLink(s, created.publicId(), LinkType.PRIVATE_KEY_LINK, created.privateId());
        byte[] der = Kit.publicKeyInfo(s, created.publicId());
        if (pair.kind() == PairKind.SPKI) {
            byte[] start = spkiStart(pair.algorithm());
            Session.ensure(der.length == start.length + pair.expected()
                    && same(slice(der, 0, start.length), start),
                () -> "the public key is not a SubjectPublicKeyInfo of " + pair.row() + ": " + Kit.hex(der));
            return;
        }
        Spki key;
        try {
            key = readSpki(der);
        } catch (IllegalArgumentException | IndexOutOfBoundsException e) {
            throw Fail.wrong("OpenSSL cannot read the public key: " + e.getMessage());
        }
        switch (pair.kind()) {
            case RSA -> Session.ensure(key.type() == EVP_PKEY_RSA && key.bits() == pair.expected(),
                () -> "the public key is " + keyTypeText(key.type()) + " of " + key.bits() + " bits");
            case EC -> Session.ensure(key.curve() == pair.expected(),
                () -> "the public key is " + keyTypeText(key.type()) + " on " + curveText(key.curve()));
            case OTHER -> Session.ensure(key.type() == pair.expected(),
                () -> "the public key is " + keyTypeText(key.type()) + ", expected " + keyTypeText(pair.expected()));
            case DSA -> Session.ensure(key.type() == EVP_PKEY_DSA && key.bits() == pair.expected(),
                () -> "the public key is " + keyTypeText(key.type()) + " of " + key.bits() + " bits");
            case DH -> Session.ensure((key.type() == EVP_PKEY_DH || key.type() == EVP_PKEY_DHX)
                    && key.bits() == pair.expected(),
                () -> "the public key is " + keyTypeText(key.type()) + " of " + key.bits() + " bits");
            case SPKI -> throw new IllegalStateException("compared above");
        }
    }

    /** An enumeration value by name, or its number as the Rust library prints one it has no name for. */
    private static String value(int tag, int value) {
        return Kit.enumName(tag, value);
    }

    private static void keyPairs(Session s) {
        for (KeyPairCase pair : KEY_PAIRS) {
            String algorithm = pair.byValue() ? String.format("0x%08X", pair.algorithm())
                : value(Tag.CRYPTOGRAPHIC_ALGORITHM, pair.algorithm());
            StringBuilder sent = new StringBuilder("Create Key Pair (Cryptographic Algorithm " + algorithm);
            if (pair.bits() != 0) {
                sent.append(", Cryptographic Length ").append(pair.bits());
            }
            if (pair.curve() != 0) {
                sent.append(", Recommended Curve ").append(value(Tag.RECOMMENDED_CURVE, pair.curve()));
            }
            sent.append("); Get the public key (PKCS#8); Get Attributes (Link)");
            // [key-pairs/create]
            // The server makes a pair of that algorithm: each key has a Link to the other, and
            // OpenSSL reads the public one as a key of that algorithm, length or curve.
            // It makes 36 checks: RSA-1024: RSA | RSA-2048: RSA | RSA-3072: RSA | RSA-4096: RSA |
            // and more.
            // KMIP: Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in 3.0); Cryptographic Domain
            // Parameters (4.14 in 2.0 and 2.1, 4.16 in 3.0).
            // It sends, in KMIP 2.1, for RSA-1024: RSA (in the others change
            // CryptographicAlgorithm, CryptographicDomainParameters, CryptographicLength,
            // CryptographicUsageMask, Name and more):
            //   <Operation type="Enumeration" value="CreateKeyPair"/>
            //   <RequestPayload>
            //     <CommonAttributes>
            //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
            //       <CryptographicLength type="Integer" value="1024"/>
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
            s.check(Area.KEY_PAIR, pair.row(), pair.variant(), sent.toString(), x -> createKeyPair(x, pair));
        }
    }

    // ---- Encrypt and Decrypt

    /** A symmetric cipher to check against the local one ({@code local} null: none). */
    private record Symmetric(String row, String variant, int keyAlgorithm, int keyBytes, int algorithm, int mode,
            int padding, int ivBytes, int plaintextBytes, Local.Ciphers local, boolean pads, boolean aead) {
        Item parameters() {
            return Kit.mode(algorithm, mode, padding);
        }
    }

    private static final int AES = CryptographicAlgorithm.AES;

    /*
     * INTEROP (2026-12-08, Cosmian KMS 5.30.0)
     * Change: a Block Cipher Mode value outside the standard, a row of the suite
     *   vendor (--vendor cosmian).
     *   It is Cosmian.BlockCipherMode.GCM_SIV in the table below.
     * Reason: KMIP has no Block Cipher Mode for AES-GCM-SIV; this is the value
     *   Cosmian KMS adds for it.
     * Standard: KMIP 2.1 section 11.3 (Block Cipher Mode Enumeration); values
     *   from 0x80000000 are extensions.
     */
    private static final Symmetric[] SYMMETRIC = {
        new Symmetric("AES-GCM", "AES-128", AES, 16, AES, BlockCipherMode.GCM, 0, 12, 45, Local.Ciphers.AES_128_GCM,
            false, true),
        new Symmetric("AES-GCM", "AES-192", AES, 24, AES, BlockCipherMode.GCM, 0, 12, 45, Local.Ciphers.AES_192_GCM,
            false, true),
        new Symmetric("AES-GCM", "AES-256", AES, 32, AES, BlockCipherMode.GCM, 0, 12, 45, Local.Ciphers.AES_256_GCM,
            false, true),
        new Symmetric("AES-CBC (PKCS#5 padding)", "AES-256", AES, 32, AES, BlockCipherMode.CBC, PaddingMethod.PKCS5,
            16, 45, Local.Ciphers.AES_256_CBC, true, false),
        new Symmetric("AES-CBC (PKCS#5 padding)", "AES-128", AES, 16, AES, BlockCipherMode.CBC, PaddingMethod.PKCS5,
            16, 45, Local.Ciphers.AES_128_CBC, true, false),
        new Symmetric("AES-CBC (no padding)", "AES-256, Padding Method None", AES, 32, AES, BlockCipherMode.CBC,
            PaddingMethod.NONE, 16, 48, Local.Ciphers.AES_256_CBC, false, false),
        new Symmetric("AES-CBC (PKCS#5 padding)",
            "AES-256, no Padding Method: the server pads (the standard gives no default)", AES, 32, AES,
            BlockCipherMode.CBC, 0, 16, 48, Local.Ciphers.AES_256_CBC, true, false),
        new Symmetric("AES-ECB", "AES-256, Padding Method None", AES, 32, AES, BlockCipherMode.ECB, PaddingMethod.NONE,
            0, 48, Local.Ciphers.AES_256_ECB, false, false),
        new Symmetric("AES-ECB", "AES-256, PKCS5", AES, 32, AES, BlockCipherMode.ECB, PaddingMethod.PKCS5, 0, 45,
            Local.Ciphers.AES_256_ECB, true, false),
        new Symmetric("AES-CTR", "AES-256", AES, 32, AES, BlockCipherMode.CTR, 0, 16, 45, Local.Ciphers.AES_256_CTR,
            false, false),
        new Symmetric("AES-CFB", "AES-256", AES, 32, AES, BlockCipherMode.CFB, 0, 16, 45, Local.Ciphers.AES_256_CFB128,
            false, false),
        new Symmetric("AES-OFB", "AES-256", AES, 32, AES, BlockCipherMode.OFB, 0, 16, 45, Local.Ciphers.AES_256_OFB,
            false, false),
        new Symmetric("AES-CCM", "AES-256", AES, 32, AES, BlockCipherMode.CCM, 0, 12, 45, Local.Ciphers.AES_256_CCM,
            false, true),
        new Symmetric("AES-XTS", "a 512-bit key", AES, 64, AES, BlockCipherMode.XTS, 0, 16, 48,
            Local.Ciphers.AES_256_XTS, false, false),
        new Symmetric("AES-XTS", "a 256-bit key", AES, 32, AES, BlockCipherMode.XTS, 0, 16, 48,
            Local.Ciphers.AES_128_XTS, false, false),
        new Symmetric("AES-GCM-SIV", "AES-256, Cosmian's Block Cipher Mode 0x80000002", AES, 32, AES,
            Cosmian.BlockCipherMode.GCM_SIV, 0, 12, 45, null, false, true),
        new Symmetric("AES Key Wrap (RFC 3394) as a mode of Encrypt", "AES-256", AES, 32, AES,
            BlockCipherMode.NISTKEYWRAP, 0, 0, 32, null, false, false),
        new Symmetric("AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt", "AES-256", AES, 32, AES,
            BlockCipherMode.AESKEYWRAPPADDING, 0, 0, 20, null, false, false),
        new Symmetric("ChaCha20-Poly1305", "a ChaCha20-Poly1305 key", CryptographicAlgorithm.CHACHA20POLY1305, 32,
            CryptographicAlgorithm.CHACHA20POLY1305, 0, 0, 12, 45, Local.Ciphers.CHACHA20_POLY1305, false, true),
        new Symmetric("ChaCha20-Poly1305", "a ChaCha20 key, Cryptographic Algorithm ChaCha20Poly1305",
            CryptographicAlgorithm.CHACHA20, 32, CryptographicAlgorithm.CHACHA20POLY1305, 0, 0, 12, 45,
            Local.Ciphers.CHACHA20_POLY1305, false, true),
        new Symmetric("ChaCha20", "a 12-byte nonce (RFC 8439)", CryptographicAlgorithm.CHACHA20, 32,
            CryptographicAlgorithm.CHACHA20, 0, 0, 12, 45, Local.Ciphers.CHACHA20, false, false),
        new Symmetric("ChaCha20", "an 8-byte nonce (the original ChaCha20)", CryptographicAlgorithm.CHACHA20, 32,
            CryptographicAlgorithm.CHACHA20, 0, 0, 8, 45, Local.Ciphers.CHACHA20, false, false),
        new Symmetric("3DES-CBC", "a 192-bit key, PKCS5", CryptographicAlgorithm._3DES, 24,
            CryptographicAlgorithm._3DES, BlockCipherMode.CBC, PaddingMethod.PKCS5, 8, 45, Local.Ciphers.DES_EDE3_CBC,
            true, false),
    };

    /**
     * What AES-256-GCM-SIV (RFC 8452) gives for the key, the nonce and the
     * data of {@link #symmetricCipher}, computed with OpenSSL 3.5: the JDK does
     * not have it.
     */
    private static final Local.Sealed GCM_SIV = new Local.Sealed(
        HexFormat.of().parseHex("8ae923e8ee2f1245621155701770e4a8ea181d1c9284ff681b79cc159b6e1028f6c692e998898c38"
            + "950770254e"),
        HexFormat.of().parseHex("75db0fd5e1619d831e48ed14c7245d44"));

    private static void symmetricCipher(Session s, Symmetric cipher) throws Fail {
        byte[] material = Kit.bytes(50, cipher.keyBytes());
        String id = Kit.registerSymmetric(s, cipher.keyAlgorithm(), material, Kit.CIPHER_USAGE);
        byte[] plaintext = Kit.bytes(51, cipher.plaintextBytes());
        byte[] iv = Kit.bytes(52, cipher.ivBytes());
        Item parameters = cipher.parameters();

        EncryptRequest encrypt = new EncryptRequest().uniqueIdentifier(id).cryptographicParameters(parameters)
            .data(plaintext);
        if (iv.length > 0) {
            encrypt.ivCounterNonce(iv);
        }
        EncryptResponse encrypted = s.go("Encrypt", encrypt);
        if (encrypted.data() == null) {
            throw Fail.wrong("no Data");
        }
        byte[] ciphertext = encrypted.data();
        byte[] tag = encrypted.authenticatedEncryptionTag();
        if (cipher.aead()) {
            Session.ensure(tag != null, "no Authenticated Encryption Tag in the response");
        }
        if (encrypted.ivCounterNonce() != null) {
            Session.ensure(same(encrypted.ivCounterNonce(), iv),
                "the response has another IV/Counter/Nonce than the request");
        }

        // The server's ciphertext is the one computed here.
        byte[] expected;
        byte[] expectedTag = null;
        if (cipher.local() != null && cipher.aead()) {
            Local.Sealed sealed = Local.seal(cipher.local(), material, iv, NO_BYTES, plaintext);
            expected = sealed.ciphertext();
            expectedTag = sealed.tag();
        } else if (cipher.local() != null) {
            // OpenSSL's ChaCha20 takes the block counter, zero, in front of
            // the nonce; Local takes the IV the same way.
            int counter = cipher.row().equals("ChaCha20") ? 16 - iv.length : 0;
            byte[] localIv = null;
            if (counter + iv.length > 0) {
                localIv = new byte[counter + iv.length];
                System.arraycopy(iv, 0, localIv, counter, iv.length);
            }
            expected = Local.crypt(cipher.local(), Local.Mode.ENCRYPT, material, localIv, plaintext, cipher.pads());
        } else if (cipher.mode() == BlockCipherMode.NISTKEYWRAP) {
            expected = Local.aesWrap(material, plaintext, false);
        } else if (cipher.mode() == BlockCipherMode.AESKEYWRAPPADDING) {
            expected = Local.aesWrap(material, plaintext, true);
        } else {
            expected = GCM_SIV.ciphertext();
            expectedTag = GCM_SIV.tag();
        }
        byte[] computed = expected;
        Session.ensure(same(ciphertext, computed), () -> "the ciphertext (" + Kit.hex(ciphertext)
            + ") is not the one OpenSSL computes (" + Kit.hex(computed) + ")");
        if (expectedTag != null) {
            Session.ensure(tag != null && same(tag, expectedTag), "the tag is not the one OpenSSL computes");
            tag = expectedTag;
        }

        // And the server decrypts it.
        DecryptRequest decrypt = new DecryptRequest().uniqueIdentifier(id).cryptographicParameters(parameters)
            .data(expected);
        if (iv.length > 0) {
            decrypt.ivCounterNonce(iv);
        }
        if (tag != null) {
            decrypt.authenticatedEncryptionTag(tag);
        }
        DecryptResponse decrypted = s.go("Decrypt", decrypt);
        Session.ensure(decrypted.data() != null && same(decrypted.data(), plaintext), "Decrypt returned other data");
    }

    private static void symmetricEncryption(Session s) {
        for (Symmetric cipher : SYMMETRIC) {
            StringBuilder sent = new StringBuilder();
            sent.append("Register (").append(value(Tag.CRYPTOGRAPHIC_ALGORITHM, cipher.keyAlgorithm()))
                .append(" key of ").append(Kit.keyBits(cipher.keyAlgorithm(), cipher.keyBytes()))
                .append(" bits); Activate; Encrypt (");
            sent.append("Cryptographic Algorithm ").append(value(Tag.CRYPTOGRAPHIC_ALGORITHM, cipher.algorithm()));
            if (cipher.mode() != 0) {
                sent.append(", Block Cipher Mode ").append(value(Tag.BLOCK_CIPHER_MODE, cipher.mode()));
            }
            if (cipher.padding() != 0) {
                sent.append(", Padding Method ").append(value(Tag.PADDING_METHOD, cipher.padding()));
            }
            sent.append(", IV/Counter/Nonce of ").append(cipher.ivBytes()).append(" bytes, ")
                .append(cipher.plaintextBytes())
                .append(" bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext");
            // [encryption/symmetric]
            // With a key that was registered, the server encrypts what OpenSSL gives with the same
            // key, IV and data, and decrypts it again.
            // It makes 23 checks: AES-GCM: AES-128 | AES-GCM: AES-192 | AES-GCM: AES-256 | AES-CBC
            // (PKCS#5 padding): AES-256 | and more.
            // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
            // 6.1.16 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
            // It sends, in KMIP 2.1, for AES-GCM: AES-128 (in the others change BlockCipherMode,
            // CryptographicAlgorithm, Data, IVCounterNonce, PaddingMethod and more):
            //   <Operation type="Enumeration" value="Encrypt"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <CryptographicParameters>
            //       <BlockCipherMode type="Enumeration" value="GCM"/>
            //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
            //       <TagLength type="Integer" value="16"/>
            //     </CryptographicParameters>
            //     <Data type="ByteString" value="(45 bytes)"/>
            //     <IVCounterNonce type="ByteString" value="34537291B0CFEE0D2C4B6A89"/>
            //   </RequestPayload>
            s.check(Catalogue.areaOf(cipher.row(), Area.ENCRYPTION), cipher.row(), cipher.variant(), sent.toString(),
                x -> symmetricCipher(x, cipher));
        }
        // What a server does then says something of it, and is no failure.
        // [encryption/aes-gcm]
        // With the Tag Length, the server gives the ciphertext and the tag that OpenSSL computes.
        // Without it, which KMIP says has to be given with GCM, it refuses, or gives the same
        // ciphertext and that tag, whole or its start.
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
        //     <Data type="ByteString" value="(45 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="34537291B0CFEE0D2C4B6A89"/>
        //   </RequestPayload>
        s.check(Area.ENCRYPTION, "AES-GCM", "AES-256, without Tag Length",
            "Register (AES key of 256 bits); Activate; Encrypt (AES, GCM, IV/Counter/Nonce, Tag Length 16), which "
                + "must work; Encrypt (another IV/Counter/Nonce, no Tag Length): it is refused, or the ciphertext and the tag are "
                + "those OpenSSL computes",
            Algorithms::gcmWithoutTagLength);
    }

    private static void gcmWithoutTagLength(Session s) throws Fail {
        byte[] material = Kit.bytes(50, 32);
        String id = Kit.registerSymmetric(s, AES, material, Kit.CIPHER_USAGE);
        byte[] plaintext = Kit.bytes(51, 45);
        byte[] iv = Kit.bytes(52, 12);
        Local.Sealed sealed = Local.seal(Local.Ciphers.AES_256_GCM, material, iv, NO_BYTES, plaintext);
        EncryptRequest request = new EncryptRequest().uniqueIdentifier(id).data(plaintext).ivCounterNonce(iv);
        // Without this, a server that has no AES-GCM would pass.
        EncryptResponse whole = s.go("Encrypt",
            request.cryptographicParameters(Kit.mode(AES, BlockCipherMode.GCM, 0)));
        Session.ensure(java.util.Arrays.equals(whole.data(), sealed.ciphertext())
            && java.util.Arrays.equals(whole.authenticatedEncryptionTag(), sealed.tag()),
            "with a Tag Length, it is not what OpenSSL computes");
        // A key takes an IV only once (NIST SP 800-38D, 8), so this has another.
        iv = Kit.bytes(53, 12);
        sealed = Local.seal(Local.Ciphers.AES_256_GCM, material, iv, NO_BYTES, plaintext);
        EncryptResponse encrypted;
        try {
            encrypted = s.go("Encrypt", request.ivCounterNonce(iv).cryptographicParameters(
                new Kit.Parameters().mode(BlockCipherMode.GCM).algorithm(AES).item()));
        } catch (Fail f) {
            if (!f.wasRefused()) {
                throw f;
            }
            s.note("refused with " + f.refusalReason() + ": KMIP 2.1 (4.16) says that it SHALL be provided");
            return;
        }
        byte[] expected = sealed.tag();
        byte[] tag = encrypted.authenticatedEncryptionTag() == null ? NO_BYTES : encrypted.authenticatedEncryptionTag();
        s.note("the server takes it, with a tag of " + tag.length + " bytes");
        Session.ensure(java.util.Arrays.equals(encrypted.data(), sealed.ciphertext()),
            "the ciphertext is not the one OpenSSL computes");
        Session.ensure(tag.length >= 4 && tag.length <= expected.length && same(slice(expected, 0, tag.length), tag),
            "the tag is not the one OpenSSL computes");
    }

    /** Encrypts with one key and decrypts with the other, on the server. {@code parameters} may be null. */
    private static void roundTrip(Session s, String encryptionKey, String decryptionKey, Item parameters)
            throws Fail {
        byte[] plaintext = Kit.bytes(53, 32);
        EncryptRequest encrypt = new EncryptRequest().uniqueIdentifier(encryptionKey).data(plaintext);
        if (parameters != null) {
            encrypt.cryptographicParameters(parameters);
        }
        EncryptResponse encrypted = s.go("Encrypt", encrypt);
        if (encrypted.data() == null) {
            throw Fail.wrong("no Data");
        }
        byte[] ciphertext = encrypted.data();
        Session.ensure(!same(ciphertext, plaintext), "the data came back as it was sent");
        byte[] iv = encrypted.ivCounterNonce();
        byte[] tag = encrypted.authenticatedEncryptionTag();
        s.note(ciphertext.length + " bytes of ciphertext for 32 of plaintext; IV/Counter/Nonce "
            + (iv == null ? "absent" : iv.length + " bytes") + ", tag "
            + (tag == null ? "absent" : tag.length + " bytes"));

        DecryptRequest decrypt = new DecryptRequest().uniqueIdentifier(decryptionKey).data(ciphertext);
        if (parameters != null) {
            decrypt.cryptographicParameters(parameters);
        }
        if (iv != null) {
            decrypt.ivCounterNonce(iv);
        }
        if (tag != null) {
            decrypt.authenticatedEncryptionTag(tag);
        }
        DecryptResponse decrypted = s.go("Decrypt", decrypt);
        Session.ensure(decrypted.data() != null && same(decrypted.data(), plaintext), "Decrypt returned other data");
    }

    /** RSA parameters: OAEP with {@code hash}. */
    private static Item oaep(int hash) {
        return rsaPadded(PaddingMethod.OAEP, hash);
    }

    /** RSA parameters with a padding and SHA-256, and nothing of the mask. */
    private static Item maskless(int padding) {
        Kit.Parameters parameters = new Kit.Parameters().padding(padding).hash(HashingAlgorithm.SHA_256)
            .algorithm(CryptographicAlgorithm.RSA);
        return (padding == PaddingMethod.PSS ? parameters.saltLength(32) : parameters).item();
    }

    /** What a check does with the hash of the mask that the server may have taken. */
    @FunctionalInterface
    private interface WithMask {
        void run(Session s, int mask) throws Fail;
    }

    /**
     * A check whose request leaves out the Mask Generator Hashing Algorithm,
     * with SHA-256 for the message. The standard says two things of it: SHA-1
     * (KMIP 2.1, 4.16), and SHA-256 in the test case CS-AC-M-2. Either is
     * right, and a note says which it is.
     */
    private static Session.Body withEitherMask(WithMask body) {
        return s -> {
            int hash = HashingAlgorithm.SHA_1;
            try {
                body.run(s, hash);
            } catch (Fail f) {
                if (f.outcome().kind() != Outcome.Kind.WRONG) {
                    throw f;
                }
                hash = HashingAlgorithm.SHA_256;
                body.run(s, hash);
            }
            s.note("without a Mask Generator Hashing Algorithm this server takes "
                + Kit.enumName(Tag.HASHING_ALGORITHM, hash));
        };
    }

    /** RSA parameters with a padding and a hash (0: none). */
    private static Item rsaPadded(int padding, int hash) {
        return Kit.padded(CryptographicAlgorithm.RSA, padding, hash);
    }

    private static final String WITHOUT_MASK =
        "The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or SHA-256";

    /** A way of encrypting with RSA; {@code hash} is what OAEP uses locally, or 0 for PKCS#1 v1.5. */
    private record RsaEncryption(String row, String variant, Item parameters, int hash) {}

    private static final RsaEncryption[] RSA_ENCRYPTION = {
        new RsaEncryption("RSA-OAEP", "Hashing Algorithm SHA-1", oaep(HashingAlgorithm.SHA_1),
            HashingAlgorithm.SHA_1),
        new RsaEncryption("RSA-OAEP", "Hashing Algorithm SHA-256", oaep(HashingAlgorithm.SHA_256),
            HashingAlgorithm.SHA_256),
        new RsaEncryption("RSA-OAEP", "Hashing Algorithm SHA-384", oaep(HashingAlgorithm.SHA_384),
            HashingAlgorithm.SHA_384),
        new RsaEncryption("RSA-OAEP", "Hashing Algorithm SHA-512", oaep(HashingAlgorithm.SHA_512),
            HashingAlgorithm.SHA_512),
        new RsaEncryption("RSA PKCS#1 v1.5", "Padding Method PKCS1 v1.5", rsaPadded(PaddingMethod.PKCS1_V1_5, 0), 0),
    };

    /** RSA between the server and the local side, in the two directions; {@code mask}: the hash of the mask of OAEP. */
    private static void rsaEncryptBothWays(Session s, Item parameters, int hash, int mask) throws Fail {
        Kit.Pair pair = Objects.registerRsa(s);
        byte[] plaintext = Kit.bytes(54, 32);
        EncryptResponse encrypted = s.go("Encrypt", new EncryptRequest().uniqueIdentifier(pair.publicId())
            .cryptographicParameters(parameters).data(plaintext));
        if (encrypted.data() == null) {
            throw Fail.wrong("no Data");
        }
        byte[] opened;
        try {
            opened = Local.rsaDecrypt(Local.rsa().getPrivate(), hash, mask, encrypted.data());
        } catch (Fail f) {
            opened = null;
        }
        Session.ensure(opened != null && same(opened, plaintext),
            "OpenSSL cannot decrypt what the server encrypted with these parameters");
        byte[] ciphertext = Local.rsaEncrypt(Local.rsa().getPublic(), hash, mask, plaintext);
        DecryptResponse decrypted = s.go("Decrypt", new DecryptRequest().uniqueIdentifier(pair.privateId())
            .cryptographicParameters(parameters).data(ciphertext));
        Session.ensure(decrypted.data() != null && same(decrypted.data(), plaintext), "Decrypt returned other data");
    }

    private static void rsaHybrid(Session s) throws Fail {
        Kit.Pair pair = Objects.registerRsa(s);
        roundTrip(s, pair.publicId(), pair.privateId(), Kit.padded(CryptographicAlgorithm.AES, 0, 0));
    }

    /** A key pair the server generates to encrypt with. */
    private record EncryptionPair(String variant, int algorithm, int curve, int bits) {}

    private static final EncryptionPair[] ECIES_PAIRS = {
        new EncryptionPair("P-256", CryptographicAlgorithm.EC, RecommendedCurve.P_256, 256),
        new EncryptionPair("P-384", CryptographicAlgorithm.EC, RecommendedCurve.P_384, 384),
        new EncryptionPair("P-521", CryptographicAlgorithm.EC, RecommendedCurve.P_521, 521),
    };

    private static final EncryptionPair X25519_PAIR = new EncryptionPair("an X25519 pair",
        CryptographicAlgorithm.ECDH, RecommendedCurve.CURVE25519, 256);

    private static void pairRoundTrip(Session s, EncryptionPair pair) throws Fail {
        Kit.Pair keys = Kit.keyPair(s, pair.algorithm(), pair.bits(), pair.curve(), CryptographicUsageMask.DECRYPT,
            CryptographicUsageMask.ENCRYPT);
        roundTrip(s, keys.publicId(), keys.privateId(), null);
    }

    private static void asymmetricEncryption(Session s) {
        for (RsaEncryption scheme : RSA_ENCRYPTION) {
            // [encryption/rsa]
            // OpenSSL decrypts what the server encrypts with the public key, and the server
            // decrypts with the private one what OpenSSL encrypts.
            // It makes 5 checks: RSA-OAEP: Hashing Algorithm SHA-1 | RSA-OAEP: Hashing Algorithm
            // SHA-256 | RSA-OAEP: Hashing Algorithm SHA-384 | RSA-OAEP: Hashing Algorithm SHA-512 |
            // and more.
            // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
            // 6.1.16 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
            // It sends, in KMIP 2.1, for RSA-OAEP: Hashing Algorithm SHA-1 (in the others change
            // HashingAlgorithm, MaskGenerator, MaskGeneratorHashingAlgorithm, PaddingMethod):
            //   <Operation type="Enumeration" value="Encrypt"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <CryptographicParameters>
            //       <PaddingMethod type="Enumeration" value="OAEP"/>
            //       <HashingAlgorithm type="Enumeration" value="SHA_1"/>
            //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
            //       <MaskGenerator type="Enumeration" value="MGF1"/>
            //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_1"/>
            //     </CryptographicParameters>
            //     <Data type="ByteString" value="(32 bytes)"/>
            //   </RequestPayload>
            s.check(Area.ENCRYPTION, scheme.row(), scheme.variant(),
                "Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; "
                    + "encrypt with OpenSSL and Decrypt with the private key",
                x -> rsaEncryptBothWays(x, scheme.parameters(), scheme.hash(), scheme.hash()));
        }
        // [encryption/rsa-oaep]
        // The same without the hash of the mask, which KMIP says is SHA-1 then: the report says
        // whether the server took that one or the hash of OAEP.
        // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Cryptographic Parameters (4.16 in
        // 2.0 and 2.1, 4.18 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <PaddingMethod type="Enumeration" value="OAEP"/>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //   </RequestPayload>
        s.check(Area.ENCRYPTION, "RSA-OAEP", "SHA-256, without Mask Generator Hashing Algorithm", WITHOUT_MASK,
            withEitherMask((x, mask) ->
                rsaEncryptBothWays(x, maskless(PaddingMethod.OAEP), HashingAlgorithm.SHA_256, mask)));

        // KMIP does not say how data is encrypted with these keys: each product
        // has its own way.
        // [vendor-cosmian/rsa-oaep-with-aes-128-gcm-hybrid]
        // Cosmian KMS encrypts data longer than an RSA key with a new AES key, which it encrypts
        // with the RSA one: Decrypt gives the data back.
        // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
        // 6.1.16 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //   </RequestPayload>
        s.check(Area.VENDOR_COSMIAN, "RSA-OAEP with AES-128-GCM (hybrid)", "an RSA key, Cryptographic Algorithm AES",
            "Register an RSA-2048 pair; Activate; Encrypt with the public key (Cryptographic Algorithm AES); "
                + "Decrypt with the private key",
            Algorithms::rsaHybrid);
        for (EncryptionPair pair : ECIES_PAIRS) {
            // [vendor-cosmian/ecies]
            // Cosmian KMS encrypts with a public key of a curve, with a scheme that KMIP does not
            // have: Decrypt gives the data back.
            // It makes 3 checks: P-256 | P-384 | P-521.
            // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
            // 6.1.16 in 3.0).
            // It sends, in KMIP 2.1, for P-256:
            //   <Operation type="Enumeration" value="Encrypt"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <Data type="ByteString" value="(32 bytes)"/>
            //   </RequestPayload>
            s.check(Area.VENDOR_COSMIAN, "ECIES (NIST curves)", pair.variant(),
                "Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no "
                    + "Cryptographic Parameters; Decrypt with the private key",
                x -> pairRoundTrip(x, pair));
        }
        // [vendor-cosmian/salsa-sealed-box-x25519]
        // Cosmian KMS encrypts with an X25519 public key, with a scheme that KMIP does not have:
        // Decrypt gives the data back.
        // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
        // 6.1.16 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="CreateKeyPair"/>
        //   <RequestPayload>
        //     <CommonAttributes>
        //       <CryptographicAlgorithm type="Enumeration" value="ECDH"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicDomainParameters>
        //         <RecommendedCurve type="Enumeration" value="CURVE25519"/>
        //       </CryptographicDomainParameters>
        //     </CommonAttributes>
        //     <PrivateKeyAttributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0-private"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //       <CryptographicUsageMask type="Integer" value="Decrypt"/>
        //     </PrivateKeyAttributes>
        //     <PublicKeyAttributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0-public"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //       <CryptographicUsageMask type="Integer" value="Encrypt"/>
        //     </PublicKeyAttributes>
        //   </RequestPayload>
        s.check(Area.VENDOR_COSMIAN, "Salsa sealed box (X25519)", X25519_PAIR.variant(),
            "Create Key Pair (ECDH, CURVE25519; Encrypt / Decrypt); Activate; Encrypt with the public key, no "
                + "Cryptographic Parameters; Decrypt with the private key",
            x -> pairRoundTrip(x, X25519_PAIR));
    }

    // ---- Sign and Signature Verify

    /** Whether the local side accepts the signature; a signature it cannot even work with is not accepted. */
    private static boolean verifies(PublicKey key, int hash, Local.RsaScheme scheme, byte[] data, byte[] signature) {
        try {
            return Local.verify(key, hash, scheme, data, signature);
        } catch (Fail f) {
            return false;
        }
    }

    /**
     * Verifies locally. An ECDSA signature may come as the two numbers one
     * after the other instead of as the usual DER structure.
     */
    private static boolean verifyHere(Session s, PublicKey key, int hash, Local.RsaScheme scheme, byte[] data,
            byte[] signature) {
        if (verifies(key, hash, scheme, data, signature)) {
            return true;
        }
        if (key instanceof Ec.Public ec && signature.length == 2 * ((ec.curve.n.bitLength() + 7) / 8)) {
            int half = signature.length / 2;
            byte[] structure = Der.sequence(Der.integer(slice(signature, 0, half)),
                Der.integer(slice(signature, half, half)));
            if (verifies(key, hash, scheme, data, structure)) {
                s.note("the ECDSA signature is r || s, not the DER structure");
                return true;
            }
        }
        return false;
    }

    private static final int[] USUAL_HASHES = {HashingAlgorithm.SHA_1, HashingAlgorithm.SHA_256,
        HashingAlgorithm.SHA_384, HashingAlgorithm.SHA_512};

    /** Says which signature scheme a signature the check did not expect is valid under, if any of the usual ones. */
    private static String whatItIs(PublicKey key, byte[] data, byte[] signature) {
        boolean rsa = key instanceof RSAPublicKey;
        Local.RsaScheme[] schemes = rsa ? new Local.RsaScheme[] {Local.RsaScheme.PKCS1, Local.RsaScheme.PSS}
            : new Local.RsaScheme[] {null};
        for (Local.RsaScheme scheme : schemes) {
            for (int hash : USUAL_HASHES) {
                if (verifies(key, hash, scheme, data, signature)) {
                    String name = scheme == Local.RsaScheme.PKCS1 ? "RSA PKCS#1 v1.5 with "
                        : scheme == Local.RsaScheme.PSS ? "RSASSA-PSS with " : "ECDSA with ";
                    return "it is a valid " + name + Kit.enumName(Tag.HASHING_ALGORITHM, hash) + " signature";
                }
            }
        }
        return "it is not valid under PKCS#1 v1.5, PSS or ECDSA with SHA-1, SHA-256, SHA-384 or SHA-512 either";
    }

    /** Signature Verify: the Validity Indicator. {@code parameters} may be null. */
    private static int signatureVerify(Session s, String step, String publicId, Item parameters, byte[] data,
            byte[] signature) throws Fail {
        SignatureVerifyRequest request = new SignatureVerifyRequest().uniqueIdentifier(publicId).data(data)
            .signatureData(signature);
        if (parameters != null) {
            request.cryptographicParameters(parameters);
        }
        return s.go(step, request).validityIndicator();
    }

    /** Sign: the signature, which the response must have. {@code parameters} may be null. */
    private static byte[] sign(Session s, String privateId, Item parameters, SignRequest request) throws Fail {
        request.uniqueIdentifier(privateId);
        if (parameters != null) {
            request.cryptographicParameters(parameters);
        }
        byte[] signature = s.go("Sign", request).signatureData();
        if (signature == null) {
            throw Fail.wrong("no Signature Data");
        }
        return signature;
    }

    /**
     * Signs on the server and verifies here, signs here and verifies on the
     * server, and checks that the server rejects a signature of other data.
     */
    private static void signBothWays(Session s, Kit.Pair pair, KeyPair key, Item parameters, int hash,
            Local.RsaScheme scheme) throws Fail {
        byte[] data = Kit.text("the message both ends sign");
        byte[] signed = sign(s, pair.privateId(), parameters, new SignRequest().data(data));
        if (!verifyHere(s, key.getPublic(), hash, scheme, data, signed)) {
            throw Fail.wrong("OpenSSL does not accept the server's signature for these parameters; "
                + whatItIs(key.getPublic(), data, signed));
        }

        byte[] signature = Local.sign(key.getPrivate(), hash, scheme, data);
        int indicator = signatureVerify(s, "Signature Verify", pair.publicId(), parameters, data, signature);
        Session.ensure(indicator == ValidityIndicator.VALID,
            () -> "a signature made by OpenSSL gives " + validityText(indicator));
        invalidOrRefused(s, () -> signatureVerify(s, "Signature Verify of other data", pair.publicId(), parameters,
            Kit.text("another message"), signature), "a signature of other data");
    }

    /**
     * Signs and verifies on the server with a key it generated; with
     * {@code here}, the local side verifies the signature too, with the public
     * key the server returns. {@code parameters} may be null.
     */
    static void serverSignature(Session s, Kit.Pair pair, Item parameters, boolean here) throws Fail {
        byte[] data = Kit.text("the message the server signs");
        byte[] signature = sign(s, pair.privateId(), parameters, new SignRequest().data(data));
        s.note("a signature of " + signature.length + " bytes");
        if (here) {
            byte[] spki = Kit.publicKeyInfo(s, pair.publicId());
            PublicKey key = Local.publicKeyFromDer(spki);
            Session.ensure(Local.verify(key, 0, null, data, signature),
                "OpenSSL does not accept the server's signature");
        }
        int indicator = signatureVerify(s, "Signature Verify", pair.publicId(), parameters, data, signature);
        Session.ensure(indicator == ValidityIndicator.VALID,
            () -> "the server's own signature gives " + validityText(indicator));
        invalidOrRefused(s, () -> signatureVerify(s, "Signature Verify of other data", pair.publicId(), parameters,
            Kit.text("another message"), signature), "a signature of other data");
    }

    /** Signs and verifies the digest of a message instead of the message. */
    private static void digested(Session s, Kit.Pair pair, KeyPair key, Item parameters, Local.RsaScheme scheme)
            throws Fail {
        byte[] data = Kit.text("the message whose digest is signed");
        byte[] digest = Local.hashed(HashingAlgorithm.SHA_256, data);
        if (digest == null) {
            throw Fail.wrong("the local computation failed: no SHA-256");
        }
        byte[] signed = sign(s, pair.privateId(), parameters, new SignRequest().digestedData(digest));
        Session.ensure(verifyHere(s, key.getPublic(), HashingAlgorithm.SHA_256, scheme, data, signed),
            "OpenSSL does not accept the signature as one of the message with that digest");
        byte[] signature = Local.sign(key.getPrivate(), HashingAlgorithm.SHA_256, scheme, data);
        SignatureVerifyRequest verify = new SignatureVerifyRequest().uniqueIdentifier(pair.publicId())
            .cryptographicParameters(parameters).digestedData(digest).signatureData(signature);
        int indicator = s.go("Signature Verify", verify).validityIndicator();
        Session.ensure(indicator == ValidityIndicator.VALID,
            () -> "a valid signature gives " + validityText(indicator));
    }

    private static Item bySignatureAlgorithm(int algorithm) {
        return new Kit.Parameters().signature(algorithm).item();
    }

    private static Item ecdsa(int hash) {
        return new Kit.Parameters().hash(hash).algorithm(CryptographicAlgorithm.ECDSA).item();
    }

    /** A signature scheme with a key made here: {@code curve} null for RSA. */
    private record SignatureCase(String row, String variant, Ec.Curve curve, Item parameters, int hash,
            Local.RsaScheme scheme) {}

    private static final String PSS_AND_HASH = "Padding Method PSS and Hashing Algorithm";
    private static final String PKCS1_AND_HASH = "Padding Method PKCS1 v1.5 and Hashing Algorithm";

    private static final SignatureCase[] RSA_SIGNATURES = {
        new SignatureCase("RSASSA-PSS, SHA-256", PSS_AND_HASH, null,
            rsaPadded(PaddingMethod.PSS, HashingAlgorithm.SHA_256), HashingAlgorithm.SHA_256, Local.RsaScheme.PSS),
        new SignatureCase("RSASSA-PSS, SHA-256", "Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm", null,
            new Kit.Parameters().hash(HashingAlgorithm.SHA_256).signature(DigitalSignatureAlgorithm.RSASSA_PSS)
                .saltLength(32).maskGenerator(MaskGenerator.MGF1).maskGeneratorHash(HashingAlgorithm.SHA_256).item(),
            HashingAlgorithm.SHA_256, Local.RsaScheme.PSS),
        new SignatureCase("RSASSA-PSS, SHA-384", PSS_AND_HASH, null,
            rsaPadded(PaddingMethod.PSS, HashingAlgorithm.SHA_384), HashingAlgorithm.SHA_384, Local.RsaScheme.PSS),
        new SignatureCase("RSASSA-PSS, SHA-512", PSS_AND_HASH, null,
            rsaPadded(PaddingMethod.PSS, HashingAlgorithm.SHA_512), HashingAlgorithm.SHA_512, Local.RsaScheme.PSS),
        new SignatureCase("RSA PKCS#1 v1.5, SHA-1", PKCS1_AND_HASH, null,
            rsaPadded(PaddingMethod.PKCS1_V1_5, HashingAlgorithm.SHA_1), HashingAlgorithm.SHA_1,
            Local.RsaScheme.PKCS1),
        new SignatureCase("RSA PKCS#1 v1.5, SHA-256", PKCS1_AND_HASH, null,
            rsaPadded(PaddingMethod.PKCS1_V1_5, HashingAlgorithm.SHA_256), HashingAlgorithm.SHA_256,
            Local.RsaScheme.PKCS1),
        new SignatureCase("RSA PKCS#1 v1.5, SHA-256", "Digital Signature Algorithm SHA-256 with RSA Encryption", null,
            bySignatureAlgorithm(DigitalSignatureAlgorithm.SHA_256_WITH_RSA_ENCRYPTION), HashingAlgorithm.SHA_256,
            Local.RsaScheme.PKCS1),
        new SignatureCase("RSA PKCS#1 v1.5, SHA-384", PKCS1_AND_HASH, null,
            rsaPadded(PaddingMethod.PKCS1_V1_5, HashingAlgorithm.SHA_384), HashingAlgorithm.SHA_384,
            Local.RsaScheme.PKCS1),
        new SignatureCase("RSA PKCS#1 v1.5, SHA-384", "Digital Signature Algorithm SHA-384 with RSA Encryption", null,
            bySignatureAlgorithm(DigitalSignatureAlgorithm.SHA_384_WITH_RSA_ENCRYPTION), HashingAlgorithm.SHA_384,
            Local.RsaScheme.PKCS1),
        new SignatureCase("RSA PKCS#1 v1.5, SHA-512", PKCS1_AND_HASH, null,
            rsaPadded(PaddingMethod.PKCS1_V1_5, HashingAlgorithm.SHA_512), HashingAlgorithm.SHA_512,
            Local.RsaScheme.PKCS1),
        new SignatureCase("RSA PKCS#1 v1.5, SHA-512", "Digital Signature Algorithm SHA-512 with RSA Encryption", null,
            bySignatureAlgorithm(DigitalSignatureAlgorithm.SHA_512_WITH_RSA_ENCRYPTION), HashingAlgorithm.SHA_512,
            Local.RsaScheme.PKCS1),
    };

    private static final String ALGORITHM_AND_HASH = "Cryptographic Algorithm ECDSA and Hashing Algorithm";

    private static final SignatureCase[] EC_SIGNATURES = {
        new SignatureCase("ECDSA P-256, SHA-256", ALGORITHM_AND_HASH, Ec.Curve.P256, ecdsa(HashingAlgorithm.SHA_256),
            HashingAlgorithm.SHA_256, null),
        new SignatureCase("ECDSA P-256, SHA-256", "Digital Signature Algorithm ECDSA with SHA256", Ec.Curve.P256,
            bySignatureAlgorithm(DigitalSignatureAlgorithm.ECDSA_WITH_SHA256), HashingAlgorithm.SHA_256, null),
        // The Cryptographic Parameters of this one are a structure with
        // nothing inside, as in the Rust verifier.
        new SignatureCase("ECDSA P-256, SHA-256", "no Cryptographic Parameters", Ec.Curve.P256,
            new Kit.Parameters().item(), HashingAlgorithm.SHA_256, null),
        new SignatureCase("ECDSA P-384, SHA-384", ALGORITHM_AND_HASH, Ec.Curve.P384, ecdsa(HashingAlgorithm.SHA_384),
            HashingAlgorithm.SHA_384, null),
        new SignatureCase("ECDSA P-384, SHA-384", "Digital Signature Algorithm ECDSA with SHA384", Ec.Curve.P384,
            bySignatureAlgorithm(DigitalSignatureAlgorithm.ECDSA_WITH_SHA384), HashingAlgorithm.SHA_384, null),
        new SignatureCase("ECDSA P-521, SHA-512", ALGORITHM_AND_HASH, Ec.Curve.P521, ecdsa(HashingAlgorithm.SHA_512),
            HashingAlgorithm.SHA_512, null),
        new SignatureCase("ECDSA P-521, SHA-512", "Digital Signature Algorithm ECDSA with SHA512", Ec.Curve.P521,
            bySignatureAlgorithm(DigitalSignatureAlgorithm.ECDSA_WITH_SHA512), HashingAlgorithm.SHA_512, null),
        new SignatureCase("ECDSA secp256k1, SHA-256", ALGORITHM_AND_HASH, Ec.Curve.SECP256K1,
            ecdsa(HashingAlgorithm.SHA_256), HashingAlgorithm.SHA_256, null),
    };

    private static void signWithLocalKey(Session s, SignatureCase wanted) throws Fail {
        Kit.Pair pair;
        KeyPair key;
        if (wanted.curve() == null) {
            pair = Objects.registerRsa(s);
            key = Local.rsa();
        } else {
            pair = Objects.registerEc(s, wanted.curve());
            key = Local.ec(wanted.curve());
        }
        signBothWays(s, pair, key, wanted.parameters(), wanted.hash(), wanted.scheme());
    }

    /** A signature algorithm the server makes the keys of. */
    private record ServerSigner(String row, String variant, int algorithm, int bits, boolean here,
            boolean byValue) {}

    private static void signWithServerKey(Session s, ServerSigner signer) throws Fail {
        Kit.Pair pair = signer.byValue() ? Kit.keyPairByValue(s, signer.algorithm(), signer.bits(), 0, SIGN, VERIFY)
            : Kit.keyPair(s, signer.algorithm(), signer.bits(), 0, SIGN, VERIFY);
        serverSignature(s, pair, null, signer.here());
    }

    private record JwsSigner(String row, String name, int algorithm, int bits, int curve) {}

    /** The signature of a token through the library, which verifies it before it gives it. */
    private static void signToken(Session s, JwsSigner signer) throws Fail {
        Kit.Pair pair = Kit.keyPair(s, signer.algorithm(), signer.bits(), signer.curve(), SIGN, VERIFY);
        JwsKey key = Envelopes.step(s, "Read the public key", c -> JwsKey.read(c, pair.publicId(), signer.name()));
        Envelopes.step(s, "Sign",
            c -> key.sign(c, pair.privateId(), Kit.text("eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhbmEifQ")));
    }

    private static void digestedRsa(Session s) throws Fail {
        Kit.Pair pair = Objects.registerRsa(s);
        digested(s, pair, Local.rsa(), rsaPadded(PaddingMethod.PSS, HashingAlgorithm.SHA_256), Local.RsaScheme.PSS);
    }

    private static void digestedRsaPkcs1(Session s) throws Fail {
        Kit.Pair pair = Objects.registerRsa(s);
        Item parameters = new Kit.Parameters().padding(PaddingMethod.PKCS1_V1_5).hash(HashingAlgorithm.SHA_256)
            .signature(DigitalSignatureAlgorithm.SHA_256_WITH_RSA_ENCRYPTION).algorithm(CryptographicAlgorithm.RSA)
            .item();
        digested(s, pair, Local.rsa(), parameters, Local.RsaScheme.PKCS1);
    }

    private static void digestedEc(Session s) throws Fail {
        Kit.Pair pair = Objects.registerEc(s, Ec.Curve.P256);
        digested(s, pair, Local.ec(Ec.Curve.P256),
            Kit.padded(CryptographicAlgorithm.ECDSA, 0, HashingAlgorithm.SHA_256), null);
    }

    private static void signatures(Session s) {
        for (SignatureCase wanted : RSA_SIGNATURES) {
            // [signatures/rsa]
            // OpenSSL verifies what the server signs with an RSA key that was registered, and the
            // server what OpenSSL signs. A signature of other data is not Valid.
            // It makes 11 checks: RSASSA-PSS, SHA-256: Padding Method PSS and Hashing Algorithm |
            // RSASSA-PSS, SHA-256: Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm |
            // RSASSA-PSS, SHA-384: Padding Method PSS and Hashing Algorithm | RSASSA-PSS, SHA-512:
            // Padding Method PSS and Hashing Algorithm | and more.
            // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
            // 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1,
            // 4.18 in 3.0).
            // It sends, in KMIP 2.1, for RSASSA-PSS, SHA-256: Padding Method PSS and Hashing
            // Algorithm (in the others change CryptographicAlgorithm, DigitalSignatureAlgorithm,
            // HashingAlgorithm, MaskGenerator, MaskGeneratorHashingAlgorithm and more):
            //   <Operation type="Enumeration" value="Sign"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <CryptographicParameters>
            //       <PaddingMethod type="Enumeration" value="PSS"/>
            //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
            //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
            //       <SaltLength type="Integer" value="32"/>
            //       <MaskGenerator type="Enumeration" value="MGF1"/>
            //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
            //     </CryptographicParameters>
            //     <Data type="ByteString" value="(26 bytes)"/>
            //   </RequestPayload>
            s.check(Area.SIGNATURE, wanted.row(), wanted.variant(),
                "Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and "
                    + "Signature Verify; Signature Verify of other data",
                x -> signWithLocalKey(x, wanted));
        }
        // [signatures/rsassa-pss-without-the-hash-of-the-mask]
        // The same without the hash of the mask, which KMIP says is SHA-1 then: the report says
        // whether the server took that one or the hash of the signature.
        // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
        // 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18
        // in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <PaddingMethod type="Enumeration" value="PSS"/>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <SaltLength type="Integer" value="32"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(26 bytes)"/>
        //   </RequestPayload>
        s.check(Area.SIGNATURE, "RSASSA-PSS, SHA-256", "without Mask Generator Hashing Algorithm", WITHOUT_MASK,
            withEitherMask((x, mask) -> signBothWays(x, Objects.registerRsa(x), Local.rsa(), maskless(PaddingMethod.PSS),
                HashingAlgorithm.SHA_256, mask == HashingAlgorithm.SHA_1 ? Local.RsaScheme.PSS_MASK_SHA1
                    : Local.RsaScheme.PSS_MASK_SHA256)));
        for (SignatureCase wanted : EC_SIGNATURES) {
            // [signatures/ec]
            // OpenSSL verifies what the server signs with an EC key that was registered, and the
            // server what OpenSSL signs. A signature of other data is not Valid.
            // It makes 8 checks: ECDSA P-256, SHA-256: Cryptographic Algorithm ECDSA and Hashing
            // Algorithm | ECDSA P-256, SHA-256: Digital Signature Algorithm ECDSA with SHA256 |
            // ECDSA P-256, SHA-256: no Cryptographic Parameters | ECDSA P-384, SHA-384:
            // Cryptographic Algorithm ECDSA and Hashing Algorithm | and more.
            // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
            // 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1,
            // 4.18 in 3.0).
            // It sends, in KMIP 2.1, for ECDSA P-256, SHA-256: Cryptographic Algorithm ECDSA and
            // Hashing Algorithm (in the others change CryptographicAlgorithm,
            // DigitalSignatureAlgorithm, HashingAlgorithm):
            //   <Operation type="Enumeration" value="Sign"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <CryptographicParameters>
            //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
            //       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
            //     </CryptographicParameters>
            //     <Data type="ByteString" value="(26 bytes)"/>
            //   </RequestPayload>
            s.check(Area.SIGNATURE, wanted.row(), wanted.variant(),
                "Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and "
                    + "Signature Verify; Signature Verify of other data",
                x -> signWithLocalKey(x, wanted));
        }

        ServerSigner[] edwards = {
            new ServerSigner("Ed25519", "a pair the server generates", CryptographicAlgorithm.ED25519, 256, true,
                false),
            new ServerSigner("Ed448", "a pair the server generates", CryptographicAlgorithm.ED448, 456, true, false),
        };
        for (ServerSigner signer : edwards) {
            // [signatures/edwards-curves]
            // OpenSSL verifies the signature with the public key of a pair that the server made.
            // The key says how to sign: the request has no parameters.
            // It makes 2 checks: Ed25519 | Ed448.
            // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
            // 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0).
            // It sends, in KMIP 2.1, for Ed25519:
            //   <Operation type="Enumeration" value="Sign"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <Data type="ByteString" value="(28 bytes)"/>
            //   </RequestPayload>
            s.check(Area.SIGNATURE, signer.row(), signer.variant(),
                "Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key "
                    + "and verify with OpenSSL; Signature Verify (valid, then other data)",
                x -> signWithServerKey(x, signer));
        }

        // [signatures/digested-data/rsassa-pss]
        // The server signs a digest that is computed here, and does not hash it again: OpenSSL
        // verifies the signature over the message.
        // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
        // 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <PaddingMethod type="Enumeration" value="PSS"/>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <SaltLength type="Integer" value="32"/>
        //       <MaskGenerator type="Enumeration" value="MGF1"/>
        //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
        //     </CryptographicParameters>
        //     <DigestedData type="ByteString" value="(32 bytes)"/>
        //   </RequestPayload>
        s.check(Area.SIGNATURE, "Digested Data (RSASSA-PSS, SHA-256)", "the digest computed here",
            "Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PSS, SHA-256); verify "
                + "with OpenSSL over the message; Signature Verify (Digested Data)",
            Algorithms::digestedRsa);
        // [signatures/digested-data/rsa-pkcs-1-v1-5]
        // The server signs a digest that is computed here, and does not hash it again: OpenSSL
        // verifies the signature over the message.
        // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
        // 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //     </CryptographicParameters>
        //     <DigestedData type="ByteString" value="(32 bytes)"/>
        //   </RequestPayload>
        s.check(Area.SIGNATURE, "Digested Data (RSA PKCS#1 v1.5, SHA-256)", "the digest computed here",
            "Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; "
                + "PKCS#1 v1.5, SHA-256, also by the Digital Signature Algorithm); verify with OpenSSL "
                + "over the message; Signature Verify (Digested Data)",
            Algorithms::digestedRsaPkcs1);
        // [signatures/digested-data/ecdsa]
        // The server signs a digest that is computed here, and does not hash it again: OpenSSL
        // verifies the signature over the message.
        // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
        // 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
        //     </CryptographicParameters>
        //     <DigestedData type="ByteString" value="(32 bytes)"/>
        //   </RequestPayload>
        s.check(Area.SIGNATURE, "Digested Data (ECDSA P-256, SHA-256)", "the digest computed here",
            "Register an EC P-256 pair; Activate; Sign (Digested Data: SHA-256 of the message; ECDSA, SHA-256); "
                + "verify with OpenSSL over the message; Signature Verify (Digested Data)",
            Algorithms::digestedEc);

        ServerSigner[] postQuantum = {
            new ServerSigner("ML-DSA-65", "by name", CryptographicAlgorithm.ML_DSA_65, 0, false, false),
            new ServerSigner("ML-DSA-65", BY_VALUE, CryptographicAlgorithm.ML_DSA_65, 0, false, true),
            new ServerSigner("SLH-DSA-SHA2-128s", "by name", CryptographicAlgorithm.SLH_DSA_SHA2_128S, 0, false, false),
            new ServerSigner("SLH-DSA-SHA2-128s", BY_VALUE, CryptographicAlgorithm.SLH_DSA_SHA2_128S, 0, false, true),
        };
        for (ServerSigner signer : postQuantum) {
            // [signatures/post-quantum]
            // A signature of a pair that the server made is Valid for its data, and is not for
            // other data. In KMIP 2.x the algorithm has no name: a check sends the number it has in
            // 3.0.
            // It makes 4 checks: ML-DSA-65: by name | ML-DSA-65: by the KMIP 3.0 value, in this
            // version's message | SLH-DSA-SHA2-128s: by name | SLH-DSA-SHA2-128s: by the KMIP 3.0
            // value, in this version's message.
            // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
            // 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in
            // 3.0).
            // It sends, in KMIP 2.1, for ML-DSA-65: by the KMIP 3.0 value, in this version's
            // message (in the others change CryptographicAlgorithm, Name, NameType, NameValue):
            //   <Operation type="Enumeration" value="CreateKeyPair"/>
            //   <RequestPayload>
            //     <CommonAttributes>
            //       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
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
            s.check(Area.SIGNATURE, signer.row(), signer.variant(),
                "Create Key Pair (" + signer.row() + "); Activate; Sign with no Cryptographic Parameters; "
                    + "Signature Verify (valid, then other data)",
                x -> signWithServerKey(x, signer));
        }

        JwsSigner[] jws = {
            new JwsSigner("JWS: RS256", "RS256", CryptographicAlgorithm.RSA, 2048, 0),
            new JwsSigner("JWS: PS256", "PS256", CryptographicAlgorithm.RSA, 2048, 0),
            new JwsSigner("JWS: ES256", "ES256", CryptographicAlgorithm.EC, 256, RecommendedCurve.P_256),
            new JwsSigner("JWS: EdDSA (Ed25519)", "EdDSA", CryptographicAlgorithm.ED25519, 256, 0),
        };
        for (JwsSigner signer : jws) {
            // [signing-tokens/generated-pair]
            // With a key of the KMS and the parameters of docs/jwt.md, the signature is the one of
            // a JSON Web Token of that algorithm: OpenSSL verifies it with the public key.
            // It makes 4 checks: JWS: RS256 | JWS: PS256 | JWS: ES256 | JWS: EdDSA (Ed25519).
            // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Cryptographic Parameters
            // (4.16 in 2.0 and 2.1, 4.18 in 3.0).
            // It sends, in KMIP 2.1, for JWS: RS256 (in the others change CryptographicAlgorithm,
            // CryptographicParameters, DigitalSignatureAlgorithm, HashingAlgorithm, MaskGenerator
            // and more):
            //   <Operation type="Enumeration" value="Sign"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <CryptographicParameters>
            //       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
            //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
            //       <DigitalSignatureAlgorithm type="Enumeration"
            //           value="SHA_256WithRSAEncryption"/>
            //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
            //     </CryptographicParameters>
            //     <Data type="ByteString" value="(39 bytes)"/>
            //   </RequestPayload>
            s.check(Area.TOKENS, signer.row(), "a pair the server generates",
                "Create Key Pair; Activate; Get the public key; Sign (the parameters docs/jwt.md gives); "
                    + "verify with OpenSSL the signature as JWS writes it",
                x -> signToken(x, signer));
        }
    }

    // ---- MAC and MAC Verify

    /** MAC Verify: the Validity Indicator. {@code parameters} may be null. */
    private static int macVerifyOnce(Session s, String step, String id, byte[] data, byte[] mac, Item parameters)
            throws Fail {
        MacVerifyRequest request = new MacVerifyRequest().uniqueIdentifier(id).data(data).macData(mac);
        if (parameters != null) {
            request.cryptographicParameters(parameters);
        }
        return s.go(step, request).validityIndicator();
    }

    /** MAC Verify of the right data, and then of other data. {@code parameters} may be null. */
    private static void macVerify(Session s, String id, byte[] data, byte[] mac, Item parameters) throws Fail {
        int indicator = macVerifyOnce(s, "MAC Verify", id, data, mac, parameters);
        Session.ensure(indicator == ValidityIndicator.VALID, () -> "a valid MAC gives " + validityText(indicator));
        invalidOrRefused(s,
            () -> macVerifyOnce(s, "MAC Verify of other data", id, Kit.text("other data"), mac, parameters),
            "the MAC of other data");
    }

    /** MAC: the code, which the response must have. {@code parameters} may be null. */
    private static byte[] macOf(Session s, String id, byte[] data, Item parameters) throws Fail {
        MacRequest request = new MacRequest().uniqueIdentifier(id).data(data);
        if (parameters != null) {
            request.cryptographicParameters(parameters);
        }
        byte[] mac = s.go("MAC", request).macData();
        if (mac == null) {
            throw Fail.wrong("no MAC Data");
        }
        return mac;
    }

    private record Hmac(String row, int algorithm, int hash) {}

    private static final Hmac[] HMACS = {
        new Hmac("HMAC-MD5", CryptographicAlgorithm.HMAC_MD5, HashingAlgorithm.MD5),
        new Hmac("HMAC-SHA1", CryptographicAlgorithm.HMAC_SHA1, HashingAlgorithm.SHA_1),
        new Hmac("HMAC-SHA224", CryptographicAlgorithm.HMAC_SHA224, HashingAlgorithm.SHA_224),
        new Hmac("HMAC-SHA256", CryptographicAlgorithm.HMAC_SHA256, HashingAlgorithm.SHA_256),
        new Hmac("HMAC-SHA384", CryptographicAlgorithm.HMAC_SHA384, HashingAlgorithm.SHA_384),
        new Hmac("HMAC-SHA512", CryptographicAlgorithm.HMAC_SHA512, HashingAlgorithm.SHA_512),
        new Hmac("HMAC-SHA3-224", CryptographicAlgorithm.HMAC_SHA3_224, HashingAlgorithm.SHA3_224),
        new Hmac("HMAC-SHA3-256", CryptographicAlgorithm.HMAC_SHA3_256, HashingAlgorithm.SHA3_256),
        new Hmac("HMAC-SHA3-384", CryptographicAlgorithm.HMAC_SHA3_384, HashingAlgorithm.SHA3_384),
        new Hmac("HMAC-SHA3-512", CryptographicAlgorithm.HMAC_SHA3_512, HashingAlgorithm.SHA3_512),
    };

    /** How the request says which HMAC it wants. */
    private enum HmacNaming {
        /** Cryptographic Algorithm in the parameters. */
        BY_ALGORITHM("Cryptographic Algorithm in the parameters"),
        /** No Cryptographic Parameters. */
        BY_KEY("no Cryptographic Parameters: the key's algorithm"),
        /** Hashing Algorithm in the parameters. */
        BY_HASH("Hashing Algorithm in the parameters");

        final String variant;

        HmacNaming(String variant) {
            this.variant = variant;
        }
    }

    private static void hmacBothWays(Session s, Hmac hmac, HmacNaming naming) throws Fail {
        Item parameters = switch (naming) {
            case BY_ALGORITHM -> Kit.padded(hmac.algorithm(), 0, 0);
            case BY_HASH -> Kit.padded(0, 0, hmac.hash());
            case BY_KEY -> null;
        };
        byte[] material = Kit.bytes(60, 32);
        String id = Kit.registerSymmetric(s, hmac.algorithm(), material, Kit.MAC_USAGE);
        byte[] data = Kit.text("the data both ends authenticate");
        byte[] mac = macOf(s, id, data, parameters);
        byte[] expected = Local.hmac(hmac.hash(), material, data);
        if (expected == null) {
            throw Fail.wrong("this OpenSSL does not have the hash");
        }
        Session.ensure(same(mac, expected),
            () -> "MAC Data is " + Kit.hex(mac) + ", OpenSSL computes " + Kit.hex(expected));
        macVerify(s, id, data, expected, parameters);
    }

    private static void cmacBothWays(Session s, int bytes) throws Fail {
        byte[] material = Kit.bytes(61, bytes);
        String id = Kit.registerSymmetric(s, CryptographicAlgorithm.AES, material, Kit.MAC_USAGE);
        byte[] data = Kit.text("the data both ends authenticate");
        Item parameters = Kit.mode(CryptographicAlgorithm.AES, BlockCipherMode.CMAC, 0);
        byte[] mac = macOf(s, id, data, parameters);
        byte[] expected = Local.cmac(material, data);
        Session.ensure(same(mac, expected),
            () -> "MAC Data is " + Kit.hex(mac) + ", OpenSSL computes " + Kit.hex(expected));
        macVerify(s, id, data, expected, parameters);
    }

    private static void gmac(Session s) throws Fail {
        byte[] material = Kit.bytes(62, 32);
        String id = Kit.registerSymmetric(s, CryptographicAlgorithm.AES, material, Kit.MAC_USAGE);
        byte[] data = Kit.text("the data both ends authenticate");
        Item parameters = Kit.mode(CryptographicAlgorithm.AES, BlockCipherMode.GCM, 0);
        byte[] mac = macOf(s, id, data, parameters);
        Session.ensure(mac.length == 28, () -> "MAC Data has " + mac.length + " bytes, expected IV (12) and tag (16)");
        byte[] iv = slice(mac, 0, 12);
        byte[] tag = slice(mac, 12, 16);
        // GMAC is GCM over no plaintext, with the data as additional data.
        Local.Sealed expected = Local.seal(Local.Ciphers.AES_256_GCM, material, iv, data, NO_BYTES);
        Session.ensure(same(tag, expected.tag()), "the tag is not the GMAC OpenSSL computes");
        macVerify(s, id, data, mac, parameters);
    }

    private static void macs(Session s) {
        for (Hmac hmac : HMACS) {
            for (HmacNaming naming : HmacNaming.values()) {
                // [macs/hmac]
                // The MAC is the one that OpenSSL computes with the same key, and MAC Verify says
                // Valid for it and not for other data. The algorithm is said in one of three ways.
                // It makes 30 checks: HMAC-MD5: Cryptographic Algorithm in the parameters |
                // HMAC-MD5: no Cryptographic Parameters: the key's algorithm | HMAC-MD5: Hashing
                // Algorithm in the parameters | HMAC-SHA1: Cryptographic Algorithm in the
                // parameters | and more.
                // KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0); MAC Verify (6.1.32 in
                // 2.0, 6.1.33 in 2.1, 6.1.39 in 3.0); Cryptographic Parameters (4.16 in 2.0 and
                // 2.1, 4.18 in 3.0).
                // It sends, in KMIP 2.1, for HMAC-MD5: Cryptographic Algorithm in the parameters
                // (in the others change CryptographicAlgorithm, CryptographicParameters,
                // HashingAlgorithm):
                //   <Operation type="Enumeration" value="MAC"/>
                //   <RequestPayload>
                //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
                //     <CryptographicParameters>
                //       <CryptographicAlgorithm type="Enumeration" value="HMAC_MD5"/>
                //     </CryptographicParameters>
                //     <Data type="ByteString" value="(31 bytes)"/>
                //   </RequestPayload>
                s.check(Area.MAC, hmac.row(), naming.variant,
                    "Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify "
                        + "(valid, then other data)",
                    x -> hmacBothWays(x, hmac, naming));
            }
        }

        for (int bytes : new int[] {16, 24, 32}) {
            // [macs/aes-cmac]
            // The MAC is the one that OpenSSL computes with the same key, and MAC Verify says Valid
            // for it and not for other data.
            // It makes 3 checks: AES-128 | AES-192 | AES-256.
            // KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0); MAC Verify (6.1.32 in 2.0,
            // 6.1.33 in 2.1, 6.1.39 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in
            // 3.0).
            // It sends, in KMIP 2.1, for AES-128:
            //   <Operation type="Enumeration" value="MAC"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <CryptographicParameters>
            //       <BlockCipherMode type="Enumeration" value="CMAC"/>
            //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
            //     </CryptographicParameters>
            //     <Data type="ByteString" value="(31 bytes)"/>
            //   </RequestPayload>
            s.check(Area.MAC, "AES-CMAC", "AES-" + bytes * 8,
                "Register (AES key, MAC Generate | MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared "
                    + "with OpenSSL; MAC Verify (valid, then other data)",
                x -> cmacBothWays(x, bytes));
        }

        // The answer of MAC has no place for an IV: where it goes is its own.
        // [vendor-cosmian/aes-gmac-the-iv-before-the-tag]
        // Cosmian KMS puts the IV before the tag in the MAC, since the answer of KMIP has no place
        // for it: OpenSSL computes the same tag with that IV.
        // KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0); MAC Verify (6.1.32 in 2.0,
        // 6.1.33 in 2.1, 6.1.39 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="MAC"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(31 bytes)"/>
        //   </RequestPayload>
        s.check(Area.VENDOR_COSMIAN, "AES-GMAC, the IV before the tag", "AES-256",
            "Register (AES-256 key, MAC Generate | MAC Verify); Activate; MAC (AES, Block Cipher Mode GCM); check IV "
                + "|| tag with OpenSSL; MAC Verify (valid, then other data)",
            Algorithms::gmac);
    }

    // ---- Hash

    private record HashRow(String row, int algorithm) {}

    private static final HashRow[] HASHES = {
        new HashRow("MD5", HashingAlgorithm.MD5),
        new HashRow("SHA-1", HashingAlgorithm.SHA_1),
        new HashRow("SHA-224", HashingAlgorithm.SHA_224),
        new HashRow("SHA-256", HashingAlgorithm.SHA_256),
        new HashRow("SHA-384", HashingAlgorithm.SHA_384),
        new HashRow("SHA-512", HashingAlgorithm.SHA_512),
        new HashRow("SHA-512/224", HashingAlgorithm.SHA_512_224),
        new HashRow("SHA-512/256", HashingAlgorithm.SHA_512_256),
        new HashRow("SHA3-224", HashingAlgorithm.SHA3_224),
        new HashRow("SHA3-256", HashingAlgorithm.SHA3_256),
        new HashRow("SHA3-384", HashingAlgorithm.SHA3_384),
        new HashRow("SHA3-512", HashingAlgorithm.SHA3_512),
        new HashRow("RIPEMD-160", HashingAlgorithm.RIPEMD_160),
    };

    /** RIPEMD-160 of the data of {@link #hashOneRequest}, which its authors publish: the JDK does not have it. */
    private static final byte[] RIPEMD_160 = HexFormat.of().parseHex("37f332f68db77bd9d7edd4969571ad671cf9dd3b");

    private static void hashOneRequest(Session s, HashRow wanted) throws Fail {
        byte[] data = Kit.text("The quick brown fox jumps over the lazy dog");
        byte[] hashed = s.go("Hash", new HashRequest().cryptographicParameters(Kit.padded(0, 0, wanted.algorithm()))
            .data(data)).data();
        if (hashed == null) {
            throw Fail.wrong("no Data");
        }
        byte[] expected = wanted.algorithm() == HashingAlgorithm.RIPEMD_160 ? RIPEMD_160
            : Local.hashed(wanted.algorithm(), data);
        if (expected == null) {
            throw Fail.wrong("this OpenSSL does not have the hash");
        }
        Session.ensure(same(hashed, expected),
            () -> "the digest is " + Kit.hex(hashed) + ", OpenSSL computes " + Kit.hex(expected));
    }

    private static void hashes(Session s) {
        for (HashRow wanted : HASHES) {
            // [hashes/one-request]
            // The hash is the one that OpenSSL computes of the same data.
            // It makes 13 checks: MD5 | SHA-1 | SHA-224 | SHA-256 | and more.
            // KMIP: Hash (6.1.23 in 2.0, 6.1.24 in 2.1, 6.1.30 in 3.0); Hashing Algorithm
            // Enumeration (11.21 in 2.0 and 2.1, 11.23 in 3.0).
            // It sends, in KMIP 2.1, for MD5 (in the others change HashingAlgorithm):
            //   <Operation type="Enumeration" value="Hash"/>
            //   <RequestPayload>
            //     <CryptographicParameters>
            //       <HashingAlgorithm type="Enumeration" value="MD5"/>
            //     </CryptographicParameters>
            //     <Data type="ByteString" value="(43 bytes)"/>
            //   </RequestPayload>
            s.check(Area.HASH, wanted.row(), "one request",
                "Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL", x -> hashOneRequest(x, wanted));
        }
    }

    // ---- Derive Key

    /** A Derivation Parameters structure: what is null is left out. */
    private static Item derivationParameters(Item cryptographic, byte[] initializationVector, byte[] derivationData,
            byte[] salt, Integer iterationCount) {
        List<Item> fields = new ArrayList<>();
        if (cryptographic != null) {
            fields.add(cryptographic);
        }
        if (initializationVector != null) {
            fields.add(Item.bytes(Tag.INITIALIZATION_VECTOR, initializationVector));
        }
        if (derivationData != null) {
            fields.add(Item.bytes(Tag.DERIVATION_DATA, derivationData));
        }
        if (salt != null) {
            fields.add(Item.bytes(Tag.SALT, salt));
        }
        if (iterationCount != null) {
            fields.add(Item.integer(Tag.ITERATION_COUNT, iterationCount));
        }
        return Item.structure(Tag.DERIVATION_PARAMETERS, fields);
    }

    private static Item hashing(int hash) {
        return new Kit.Parameters().hash(hash).item();
    }

    /** Derive Key: an AES key of {@code bits} bits from {@code base}, and its bytes. */
    private static byte[] derive(Session s, String base, int method, Item parameters, int bits) throws Fail {
        DeriveKeyRequest request = new DeriveKeyRequest().objectType(ObjectType.SYMMETRIC_KEY)
            .uniqueIdentifiers(List.of(Id.of(base))).derivationMethod(method).derivationParameters(parameters)
            .attributes(Kit.keyAttributes(CryptographicAlgorithm.AES, bits, Kit.CIPHER_USAGE));
        String derived = Kit.text(s.go("Derive Key", request).uniqueIdentifier());
        s.track(derived);
        return Kit.getBytes(s, derived);
    }

    /** A 256-bit AES key the check knows, allowed to derive keys. */
    private static String derivationBase(Session s, byte[] material) throws Fail {
        return Kit.registerSymmetric(s, CryptographicAlgorithm.AES, material,
            CryptographicUsageMask.DERIVE_KEY | Kit.CIPHER_USAGE);
    }

    /** A row of the table whose derivation takes a hash. */
    private record HashedDerivation(String row, int hash) {}

    private static void derivePbkdf2(Session s, HashedDerivation wanted) throws Fail {
        byte[] password = Kit.text("correct horse battery staple");
        String base = Operations.registerPassword(s, password);
        byte[] salt = Kit.bytes(70, 16);
        Item parameters = derivationParameters(hashing(wanted.hash()), null, null, salt, 1000);
        byte[] key = derive(s, base, DerivationMethod.PBKDF2, parameters, 256);
        byte[] expected = Local.pbkdf2(wanted.hash(), password, salt, 1000, 32);
        Session.ensure(expected != null && same(key, expected), "the derived key is not what OpenSSL derives");
    }

    private static void deriveHkdf(Session s, HashedDerivation wanted) throws Fail {
        byte[] material = Kit.bytes(71, 32);
        String base = derivationBase(s, material);
        byte[] salt = Kit.bytes(72, 16);
        byte[] info = Kit.text("kmipkit-interop");
        Item parameters = derivationParameters(hashing(wanted.hash()), null, info, salt, null);
        byte[] key = derive(s, base, DerivationMethod.HKDF, parameters, 256);
        byte[] expected = Local.hkdf(wanted.hash(), material, salt, info, 32);
        Session.ensure(same(key, expected), "the derived key is not what OpenSSL derives");
    }

    private static void deriveHash(Session s) throws Fail {
        byte[] material = Kit.bytes(73, 32);
        String base = derivationBase(s, material);
        Item parameters = derivationParameters(hashing(HashingAlgorithm.SHA_256), null, null, null, null);
        byte[] key = derive(s, base, DerivationMethod.HASH, parameters, 128);
        byte[] expected = Local.hashed(HashingAlgorithm.SHA_256, material);
        Session.ensure(expected != null && same(key, slice(expected, 0, 16)),
            "the derived key is not the truncated hash of the base key");
    }

    private static void deriveHmac(Session s) throws Fail {
        byte[] material = Kit.bytes(74, 32);
        String base = derivationBase(s, material);
        byte[] data = Kit.text("kmipkit-interop");
        Item parameters = derivationParameters(hashing(HashingAlgorithm.SHA_256), null, data, null, null);
        byte[] key = derive(s, base, DerivationMethod.HMAC, parameters, 128);
        byte[] expected = Local.hmac(HashingAlgorithm.SHA_256, material, data);
        Session.ensure(expected != null && same(key, slice(expected, 0, 16)),
            "the derived key is not the truncated HMAC of the derivation data");
    }

    /**
     * One side of a key agreement: the shared secret of a private key and the
     * other side's public key, and a key derived from it.
     */
    private static byte[] agree(Session s, String privateId, String publicId) throws Fail {
        io.github.kmipkit.Attributes attributes = new io.github.kmipkit.Attributes()
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256).addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK,
                CryptographicUsageMask.DERIVE_KEY);
        DeriveKeyRequest request = new DeriveKeyRequest().objectType(ObjectType.SECRET_DATA)
            .uniqueIdentifiers(List.of(Id.of(privateId), Id.of(publicId)))
            .derivationMethod(DerivationMethod.ASYMMETRIC_KEY)
            .derivationParameters(derivationParameters(null, null, null, null, null)).attributes(attributes);
        String secret = Kit.text(s.go("Derive Key", request).uniqueIdentifier());
        s.track(secret);
        Kit.activate(s, secret);
        // The server does not let the shared secret out (Not Extractable), so
        // a key derived from it is compared.
        Item parameters = derivationParameters(hashing(HashingAlgorithm.SHA_256), null, Kit.text("kmipkit-interop"),
            Kit.bytes(78, 16), null);
        return derive(s, secret, DerivationMethod.HKDF, parameters, 256);
    }

    private static void deriveByAgreement(Session s) throws Fail {
        int usage = CryptographicUsageMask.KEY_AGREEMENT | CryptographicUsageMask.DERIVE_KEY;
        Kit.Pair a = Kit.keyPair(s, CryptographicAlgorithm.ECDH, 256, RecommendedCurve.CURVE25519, usage, usage);
        Kit.Pair b = Kit.keyPair(s, CryptographicAlgorithm.ECDH, 256, RecommendedCurve.CURVE25519, usage, usage);
        byte[] one = agree(s, a.privateId(), b.publicId());
        byte[] other = agree(s, b.privateId(), a.publicId());
        Session.ensure(one.length == 32 && same(one, other), "the two sides derive different keys");
        Kit.Pair c = Kit.keyPair(s, CryptographicAlgorithm.ECDH, 256, RecommendedCurve.CURVE25519, usage, usage);
        Session.ensure(!same(agree(s, a.privateId(), c.publicId()), one),
            "the key agreed with a third pair is the same");
    }

    /** A row of the table for a derivation method this suite only asks for. */
    private record OtherDerivation(String row, int method) {}

    /**
     * The Derivation Data of AWS Signature Version 4 are three, in order: the
     * Date, the Region and the Service (KMIP 2.1, 7.12). It is HMAC with SHA-256.
     */
    private static Item awsParameters(String region) {
        List<Item> fields = new ArrayList<>(List.of(hashing(HashingAlgorithm.SHA_256)));
        for (String part : List.of("20150830", region, "iam")) {
            fields.add(Item.bytes(Tag.DERIVATION_DATA, part.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        }
        return Item.structure(Tag.DERIVATION_PARAMETERS, fields);
    }

    private static void deriveOther(Session s, OtherDerivation wanted) throws Fail {
        byte[] material = Kit.bytes(75, 32);
        String base = derivationBase(s, material);
        byte[] iv = Kit.bytes(76, 16);
        byte[] data = Kit.bytes(77, 16);
        Item cryptographic = new Kit.Parameters().mode(BlockCipherMode.CBC).hash(HashingAlgorithm.SHA_256)
            .algorithm(CryptographicAlgorithm.AES).item();
        boolean aws = wanted.method() == DerivationMethod.AWS_SIGNATURE_VERSION_4;
        Item parameters = aws ? awsParameters("us-east-1")
            : derivationParameters(cryptographic, iv, data, null, null);
        byte[] key = derive(s, base, wanted.method(), parameters, 128);
        Session.ensure(key.length == 16, () -> "the derived key has " + key.length + " bytes");
        if (wanted.method() == DerivationMethod.ENCRYPT) {
            Session.ensure(same(key, Local.crypt(Local.Ciphers.AES_256_CBC, Local.Mode.ENCRYPT, material, iv, data,
                false)), "the derived key is not the Derivation Data encrypted with the base key");
            return;
        }
        Session.ensure(same(key, derive(s, base, wanted.method(), parameters, 128)),
            "the same request gives another key");
        byte[] other = derive(s, base, wanted.method(), aws ? awsParameters("eu-west-1")
            : derivationParameters(cryptographic, iv, Kit.bytes(79, 16), null, null), 128);
        Session.ensure(other.length == 16, () -> "the derived key has " + other.length + " bytes");
        Session.ensure(!same(key, other), "other Derivation Data gives the same key");
    }

    private static void derivations(Session s) {
        HashedDerivation[] pbkdf2 = {
            new HashedDerivation("PBKDF2, SHA-1", HashingAlgorithm.SHA_1),
            new HashedDerivation("PBKDF2, SHA-256", HashingAlgorithm.SHA_256),
            new HashedDerivation("PBKDF2, SHA-512", HashingAlgorithm.SHA_512),
        };
        for (HashedDerivation wanted : pbkdf2) {
            // [derivations/pbkdf2]
            // The key derived from a password is the one that OpenSSL derives with the same salt,
            // iterations and hash.
            // It makes 3 checks: PBKDF2, SHA-1 | PBKDF2, SHA-256 | PBKDF2, SHA-512.
            // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8
            // in 2.0, 7.12 in 2.1, 7.13 in 3.0).
            // It sends, in KMIP 2.1, for PBKDF2, SHA-1 (in the others change HashingAlgorithm):
            //   <Operation type="Enumeration" value="DeriveKey"/>
            //   <RequestPayload>
            //     <ObjectType type="Enumeration" value="SymmetricKey"/>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <DerivationMethod type="Enumeration" value="PBKDF2"/>
            //     <DerivationParameters>
            //       <CryptographicParameters>
            //         <HashingAlgorithm type="Enumeration" value="SHA_1"/>
            //       </CryptographicParameters>
            //       <Salt type="ByteString" value="466584A3C2E1001F3E5D7C9BBAD9F817"/>
            //       <IterationCount type="Integer" value="1000"/>
            //     </DerivationParameters>
            //     <Attributes>
            //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
            //       <CryptographicLength type="Integer" value="256"/>
            //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
            //     </Attributes>
            //   </RequestPayload>
            s.check(Area.DERIVATION, wanted.row(), "from Secret Data, 1000 iterations",
                "Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, "
                    + "Iteration Count 1000; AES-256); Get; compare with OpenSSL",
                x -> derivePbkdf2(x, wanted));
        }

        HashedDerivation[] hkdf = {
            new HashedDerivation("HKDF, SHA-256", HashingAlgorithm.SHA_256),
            new HashedDerivation("HKDF, SHA-512", HashingAlgorithm.SHA_512),
        };
        for (HashedDerivation wanted : hkdf) {
            // [derivations/hkdf]
            // The key is the one that OpenSSL derives with the same salt and hash. The Derivation
            // Data are the `info` of HKDF.
            // It makes 2 checks: HKDF, SHA-256 | HKDF, SHA-512.
            // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8
            // in 2.0, 7.12 in 2.1, 7.13 in 3.0).
            // It sends, in KMIP 2.1, for HKDF, SHA-256 (in the others change HashingAlgorithm):
            //   <Operation type="Enumeration" value="DeriveKey"/>
            //   <RequestPayload>
            //     <ObjectType type="Enumeration" value="SymmetricKey"/>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <DerivationMethod type="Enumeration" value="HKDF"/>
            //     <DerivationParameters>
            //       <CryptographicParameters>
            //         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
            //       </CryptographicParameters>
            //       <DerivationData type="ByteString" value="6B6D69706B69742D696E7465726F70"/>
            //       <Salt type="ByteString" value="486786A5C4E30221405F7E9DBCDBFA19"/>
            //     </DerivationParameters>
            //     <Attributes>
            //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
            //       <CryptographicLength type="Integer" value="256"/>
            //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
            //     </Attributes>
            //   </RequestPayload>
            s.check(Area.DERIVATION, wanted.row(), "with Salt and Derivation Data as info",
                "Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation "
                    + "Data; AES-256); Get; compare with OpenSSL",
                x -> deriveHkdf(x, wanted));
        }

        // [derivations/hash-sha-256]
        // The key is the start of the hash of the base key.
        // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in
        // 2.0, 7.12 in 2.1, 7.13 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="DeriveKey"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <DerivationMethod type="Enumeration" value="HASH"/>
        //     <DerivationParameters>
        //       <CryptographicParameters>
        //         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       </CryptographicParameters>
        //     </DerivationParameters>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="128"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.check(Area.DERIVATION, "HASH, SHA-256", "the hash of the base key",
            "Register (AES-256, Derive Key); Activate; Derive Key (HASH, SHA-256; AES-128); Get; compare with the "
                + "first 16 bytes of SHA-256 of the key",
            Algorithms::deriveHash);
        // [derivations/hmac-sha-256]
        // The key is the start of the HMAC of the Derivation Data with the base key.
        // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in
        // 2.0, 7.12 in 2.1, 7.13 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="DeriveKey"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <DerivationMethod type="Enumeration" value="HMAC"/>
        //     <DerivationParameters>
        //       <CryptographicParameters>
        //         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       </CryptographicParameters>
        //       <DerivationData type="ByteString" value="6B6D69706B69742D696E7465726F70"/>
        //     </DerivationParameters>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="128"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.check(Area.DERIVATION, "HMAC, SHA-256", "HMAC of the Derivation Data under the base key",
            "Register (AES-256, Derive Key); Activate; Derive Key (HMAC, SHA-256, Derivation Data; AES-128); Get; "
                + "compare with the first 16 bytes of the HMAC",
            Algorithms::deriveHmac);

        // [derivations/asymmetric-key]
        // Two pairs agree on one secret, from both sides, and another pair does not get it. It is
        // looked at in the keys derived from it, because the secret may not leave the server.
        // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in
        // 2.0, 7.12 in 2.1, 7.13 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="CreateKeyPair"/>
        //   <RequestPayload>
        //     <CommonAttributes>
        //       <CryptographicAlgorithm type="Enumeration" value="ECDH"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicDomainParameters>
        //         <RecommendedCurve type="Enumeration" value="CURVE25519"/>
        //       </CryptographicDomainParameters>
        //     </CommonAttributes>
        //     <PrivateKeyAttributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0-private"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //       <CryptographicUsageMask type="Integer" value="DeriveKey KeyAgreement"/>
        //     </PrivateKeyAttributes>
        //     <PublicKeyAttributes>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0-public"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //       <CryptographicUsageMask type="Integer" value="DeriveKey KeyAgreement"/>
        //     </PublicKeyAttributes>
        //   </RequestPayload>
        s.check(Area.DERIVATION, "Asymmetric Key", "key agreement between two X25519 pairs, from both sides",
            "Create Key Pair twice (ECDH, CURVE25519, Key Agreement | Derive Key); Activate; Derive Key (Asymmetric "
                + "Key; private key of one, public key of the other; Secret Data of 256 bits) from each side; Derive "
                + "Key (HKDF, SHA-256; AES-256) from each secret; Get both keys; compare; the same from the "
                + "first side with a third pair, which must give another key",
            Algorithms::deriveByAgreement);

        OtherDerivation[] others = {
            new OtherDerivation("ENCRYPT", DerivationMethod.ENCRYPT),
            new OtherDerivation("NIST 800-108-C", DerivationMethod.NIST800_108_C),
            new OtherDerivation("NIST 800-108-F", DerivationMethod.NIST800_108_F),
            new OtherDerivation("NIST 800-108-DPI", DerivationMethod.NIST800_108_DPI),
            new OtherDerivation("AWS Signature Version 4", DerivationMethod.AWS_SIGNATURE_VERSION_4),
        };
        for (OtherDerivation wanted : others) {
            // The standard leaves open what the others give (the counter, the
            // label).
            String proof = wanted.method() == DerivationMethod.ENCRYPT ? "Get; compare with OpenSSL"
                : "Get; the same request again, which must give the same key; the same with other Derivation Data, "
                    + "which must give another key";
            String sent = wanted.method() == DerivationMethod.AWS_SIGNATURE_VERSION_4
                ? "the method, SHA-256, Derivation Data: a date, a region and a service"
                : "the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data";
            // [derivations/from-a-key]
            // The key is the one that is computed here in the same way if KMIP says enough to do
            // it; if not, the same request gives the same key, and other data another one.
            // It makes 5 checks: ENCRYPT | NIST 800-108-C | NIST 800-108-F | NIST 800-108-DPI | and
            // more.
            // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8
            // in 2.0, 7.12 in 2.1, 7.13 in 3.0).
            // It sends, in KMIP 2.1, for ENCRYPT (in the others change BlockCipherMode,
            // DerivationData, DerivationMethod, InitializationVector):
            //   <Operation type="Enumeration" value="DeriveKey"/>
            //   <RequestPayload>
            //     <ObjectType type="Enumeration" value="SymmetricKey"/>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <DerivationMethod type="Enumeration" value="ENCRYPT"/>
            //     <DerivationParameters>
            //       <CryptographicParameters>
            //         <BlockCipherMode type="Enumeration" value="CBC"/>
            //         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
            //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
            //       </CryptographicParameters>
            //       <InitializationVector type="ByteString"
            //           value="4C6B8AA9C8E70625446382A1C0DFFE1D"/>
            //       <DerivationData type="ByteString" value="4D6C8BAAC9E80726456483A2C1E0FF1E"/>
            //     </DerivationParameters>
            //     <Attributes>
            //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
            //       <CryptographicLength type="Integer" value="128"/>
            //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
            //     </Attributes>
            //   </RequestPayload>
            s.check(Area.DERIVATION, wanted.row(), "from an AES-256 key",
                "Register (AES-256, Derive Key); Activate; Derive Key (" + sent + "; AES-128); " + proof,
                x -> deriveOther(x, wanted));
        }
    }

    // ---- Key wrapping

    /**
     * An Encryption Key Information or MAC/Signature Key Information structure
     * ({@code tag}). {@code parameters} may be null.
     */
    private static Item keyInformation(Session s, int tag, String key, Item parameters) {
        Item information = Item.structure(tag, Item.uniqueIdentifier(Tag.UNIQUE_IDENTIFIER, key, s.version()));
        return parameters != null ? information.with(parameters) : information;
    }

    /**
     * A Key Wrapping Specification that encrypts with {@code kek}.
     * {@code parameters} may be null, and {@code encoding} 0: not given.
     */
    private static Item specification(Session s, String kek, Item parameters, int encoding) {
        Item item = Item.structure(Tag.KEY_WRAPPING_SPECIFICATION,
            Item.enumeration(Tag.WRAPPING_METHOD, WrappingMethod.ENCRYPT),
            keyInformation(s, Tag.ENCRYPTION_KEY_INFORMATION, kek, parameters));
        return encoding != 0 ? item.with(Item.enumeration(Tag.ENCODING_OPTION, encoding)) : item;
    }

    /** What a wrapped key block holds: the wrapped bytes and its Key Wrapping Data. */
    private record Wrapped(Item object, byte[] bytes, Item data) {}

    /** The wrapped bytes of a key block, which must say how it was wrapped. */
    private static Wrapped wrappedBytes(Item object) throws Fail {
        Item block = Kit.keyBlock(object);
        if (block == null) {
            throw Fail.wrong("the response has no key block");
        }
        Item data = block.child(Tag.KEY_WRAPPING_DATA);
        if (data == null) {
            throw Fail.wrong("the key block has no Key Wrapping Data: the key came unwrapped");
        }
        Item value = block.child(Tag.KEY_VALUE);
        if (value == null || value.type() != ItemType.BYTE_STRING) {
            throw Fail.wrong("the key block has Key Wrapping Data, and a Key Value that is a structure instead of "
                + "the wrapped bytes");
        }
        return new Wrapped(object, value.bytesValue(), data);
    }

    /**
     * Key Wrapping Data must say how the key was encoded before it was
     * wrapped: without an Encoding Option, in TTLV (2.1 §3.1, Key Wrapping
     * Data).
     */
    private static void expectEncoding(Item data, int expected) throws Fail {
        int option = Kit.childEnumeration(data, Tag.ENCODING_OPTION);
        int said = option != 0 ? option : EncodingOption.TTLV_ENCODING;
        Session.ensure(said == expected, () -> "Key Wrapping Data says " + Kit.enumName(Tag.ENCODING_OPTION, said)
            + (option == 0 ? " (it has no Encoding Option)" : "") + ", and the key is wrapped with "
            + Kit.enumName(Tag.ENCODING_OPTION, expected));
    }

    /** Get with a Key Wrapping Specification: what comes back, wrapped. */
    private static Wrapped getWrapped(Session s, String key, Item spec) throws Fail {
        return wrappedBytes(s.go("Get", new GetRequest().uniqueIdentifier(key).keyWrappingSpecification(spec))
            .object());
    }

    /** A symmetric wrapping scheme to check against the local side. */
    private enum WrapScheme {
        KEY_WRAP, KEY_WRAP_PADDED,
        /**
         * The IV in Key Wrapping Data, "if required by the wrapping method"
         * (KMIP 2.1, 3.3), and the tag after the ciphertext.
         */
        GCM,
        /** The IV before the ciphertext, and nothing in Key Wrapping Data. */
        GCM_IV_INSIDE;

        Item parameters() {
            int mode = this == KEY_WRAP ? BlockCipherMode.NISTKEYWRAP
                : this == KEY_WRAP_PADDED ? BlockCipherMode.AESKEYWRAPPADDING : BlockCipherMode.GCM;
            return Kit.mode(CryptographicAlgorithm.AES, mode, 0);
        }
    }

    /** Unwraps locally what the server wrapped; {@code data} is its Key Wrapping Data. */
    private static byte[] schemeUnwrap(WrapScheme scheme, byte[] kek, byte[] wrapped, Item data) throws Fail {
        switch (scheme) {
            case KEY_WRAP:
                try {
                    return Local.aesUnwrap(kek, wrapped, false);
                } catch (Fail f) {
                    throw Fail.wrong("OpenSSL cannot unwrap the key with AES Key Wrap (RFC 3394)");
                }
            case KEY_WRAP_PADDED:
                try {
                    return Local.aesUnwrap(kek, wrapped, true);
                } catch (Fail f) {
                    throw Fail.wrong("OpenSSL cannot unwrap the key with AES Key Wrap with Padding (RFC 5649)");
                }
            case GCM:
                byte[] iv = Kit.childBytes(data, Tag.IV_COUNTER_NONCE);
                Session.ensure(iv != null, "no IV/Counter/Nonce in Key Wrapping Data: nobody can unwrap it");
                int body = wrapped.length > 16 ? wrapped.length - 16 : 0;
                Kit.isSealed(iv, slice(wrapped, body, wrapped.length - body));
                try {
                    return Local.open(Local.Ciphers.AES_256_GCM, kek, iv, NO_BYTES, slice(wrapped, 0, body),
                        slice(wrapped, body, wrapped.length - body));
                } catch (Fail f) {
                    throw Fail.wrong("OpenSSL cannot open the wrapped key with the IV of Key Wrapping Data");
                }
            case GCM_IV_INSIDE:
                break;
        }
        Session.ensure(wrapped.length > 28, "the wrapped key is too short");
        try {
            return Local.open(Local.Ciphers.AES_256_GCM, kek, slice(wrapped, 0, 12), NO_BYTES,
                slice(wrapped, 12, wrapped.length - 28), slice(wrapped, wrapped.length - 16, 16));
        } catch (Fail f) {
            throw Fail.wrong("OpenSSL cannot open the wrapped key as IV || ciphertext || tag");
        }
    }

    /** A key wrapped here, and the IV for Key Wrapping Data; null if none goes there. */
    private record WrappedHere(byte[] bytes, byte[] iv) {}

    /** Wraps locally, the way the server is expected to unwrap. */
    private static WrappedHere schemeWrap(WrapScheme scheme, byte[] kek, byte[] key) throws Fail {
        if (scheme == WrapScheme.KEY_WRAP || scheme == WrapScheme.KEY_WRAP_PADDED) {
            return new WrappedHere(Local.aesWrap(kek, key, scheme == WrapScheme.KEY_WRAP_PADDED), null);
        }
        byte[] iv = Kit.bytes(80, 12);
        Local.Sealed sealed = Local.seal(Local.Ciphers.AES_256_GCM, kek, iv, NO_BYTES, key);
        byte[] withTag = Objects.joined(sealed.ciphertext(), sealed.tag());
        return scheme == WrapScheme.GCM ? new WrappedHere(withTag, iv) : new WrappedHere(Objects.joined(iv, withTag), null);
    }

    /** The key encryption key and the key to wrap, both known here. */
    private record WrappingPair(String kek, byte[] kekMaterial, String key, byte[] keyMaterial) {}

    /** Registers the key encryption key and the key to wrap. */
    private static WrappingPair wrappingPair(Session s, WrapScheme scheme) throws Fail {
        // A server wraps only with Cryptographic Parameters that the wrapping
        // key has as an attribute (KMIP 2.1, 7.18): those of the scheme.
        byte[] kekMaterial = Kit.bytes(81, 32);
        byte[] keyMaterial = Kit.bytes(82, 32);
        String kek = Kit.registerSymmetric(s, CryptographicAlgorithm.AES, kekMaterial, Kit.WRAP_USAGE,
            scheme.parameters());
        String key = Kit.registerSymmetric(s, CryptographicAlgorithm.AES, keyMaterial, Kit.CIPHER_USAGE);
        return new WrappingPair(kek, kekMaterial, key, keyMaterial);
    }

    /** A Symmetric Key whose key block holds a wrapped key and says how it was wrapped. */
    private static Item wrappedKey(Session s, String kek, Item parameters, WrappedHere wrapped) {
        List<Item> how = new ArrayList<>(List.of(Item.enumeration(Tag.WRAPPING_METHOD, WrappingMethod.ENCRYPT),
            keyInformation(s, Tag.ENCRYPTION_KEY_INFORMATION, kek, parameters)));
        if (wrapped.iv() != null) {
            how.add(Item.bytes(Tag.IV_COUNTER_NONCE, wrapped.iv()));
        }
        how.add(Item.enumeration(Tag.ENCODING_OPTION, EncodingOption.NO_ENCODING));
        Item data = Item.structure(Tag.KEY_WRAPPING_DATA, how.toArray(Item[]::new));
        Item block = Item.structure(Tag.KEY_BLOCK, Item.enumeration(Tag.KEY_FORMAT_TYPE, KeyFormatType.RAW),
            // The Key Value of a wrapped key is the wrapped bytes themselves.
            Item.bytes(Tag.KEY_VALUE, wrapped.bytes()),
            Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
            Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256), data);
        return Kit.makeKey(Tag.SYMMETRIC_KEY, block);
    }

    /**
     * Import of a wrapped key the server is to unwrap, and Get of the result:
     * its key bytes must be {@code keyMaterial}.
     */
    private static void importUnwrapping(Session s, Item object, byte[] keyMaterial) throws Fail {
        ImportRequest request = new ImportRequest().uniqueIdentifier(s.name()).objectType(ObjectType.SYMMETRIC_KEY)
            .keyWrapType(KeyWrapType.NOT_WRAPPED)
            .attributes(Kit.keyAttributes(CryptographicAlgorithm.AES, 256, Kit.CIPHER_USAGE)).object(object);
        String imported = Kit.text(s.go("Import", request).uniqueIdentifier());
        s.track(imported);
        Item got = Kit.get(s, imported);
        byte[] bytes = Kit.keyBytes(s, got);
        Session.ensure(bytes != null && same(bytes, keyMaterial), () -> "Get returned " + Kit.describe(got));
    }

    /** Get with a Key Wrap Type: the object. */
    private static Item getAs(Session s, String step, String id, int keyWrapType) throws Fail {
        return s.go(step, new GetRequest().uniqueIdentifier(id).keyWrapType(keyWrapType)).object();
    }

    private static void getWrappedAndUnwrap(Session s, WrapScheme scheme) throws Fail {
        WrappingPair pair = wrappingPair(s, scheme);
        Item spec = specification(s, pair.kek(), scheme.parameters(), EncodingOption.NO_ENCODING);
        Wrapped wrapped = getWrapped(s, pair.key(), spec);
        int method = Kit.childEnumeration(wrapped.data(), Tag.WRAPPING_METHOD);
        Session.ensure(method == WrappingMethod.ENCRYPT,
            () -> "the Wrapping Method is " + Kit.enumName(Tag.WRAPPING_METHOD, method));
        expectEncoding(wrapped.data(), EncodingOption.NO_ENCODING);
        byte[] unwrapped = schemeUnwrap(scheme, pair.kekMaterial(), wrapped.bytes(), wrapped.data());
        Session.ensure(same(unwrapped, pair.keyMaterial()),
            () -> "what OpenSSL unwraps (" + unwrapped.length + " bytes) is not the key");
    }

    private static void exportWrappedAndUnwrap(Session s, WrapScheme scheme) throws Fail {
        WrappingPair pair = wrappingPair(s, scheme);
        ExportRequest request = new ExportRequest().uniqueIdentifier(pair.key())
            .keyWrappingSpecification(specification(s, pair.kek(), scheme.parameters(), EncodingOption.NO_ENCODING));
        Kit.Exported out = Kit.export(s, request);
        Wrapped wrapped = wrappedBytes(out.object());
        expectEncoding(wrapped.data(), EncodingOption.NO_ENCODING);
        byte[] unwrapped = schemeUnwrap(scheme, pair.kekMaterial(), wrapped.bytes(), wrapped.data());
        Session.ensure(same(unwrapped, pair.keyMaterial()), "what OpenSSL unwraps is not the key");
    }

    private static void registerWrapped(Session s, WrapScheme scheme) throws Fail {
        byte[] kekMaterial = Kit.bytes(83, 32);
        String kek = Kit.registerSymmetric(s, CryptographicAlgorithm.AES, kekMaterial, Kit.WRAP_USAGE);
        byte[] keyMaterial = Kit.bytes(84, 32);
        WrappedHere wrapped = schemeWrap(scheme, kekMaterial, keyMaterial);
        Item object = wrappedKey(s, kek, scheme.parameters(), wrapped);
        String id = Kit.register(s, object, Kit.keyAttributes(CryptographicAlgorithm.AES, 256, Kit.CIPHER_USAGE));
        Item plain = getAs(s, "Get (Not Wrapped)", id, KeyWrapType.NOT_WRAPPED);
        byte[] bytes = Kit.keyBytes(s, plain);
        Session.ensure(bytes != null && same(bytes, keyMaterial), () -> "Get (Not Wrapped) returned "
            + Kit.describe(plain));
        Item registered = getAs(s, "Get (As Registered)", id, KeyWrapType.AS_REGISTERED);
        Session.ensure(same(wrappedBytes(registered).bytes(), wrapped.bytes()),
            "Get (As Registered) returned other bytes than the ones registered");
    }

    private static void importWrapped(Session s, WrapScheme scheme) throws Fail {
        byte[] kekMaterial = Kit.bytes(85, 32);
        String kek = Kit.registerSymmetric(s, CryptographicAlgorithm.AES, kekMaterial, Kit.WRAP_USAGE);
        byte[] keyMaterial = Kit.bytes(86, 32);
        WrappedHere wrapped = schemeWrap(scheme, kekMaterial, keyMaterial);
        importUnwrapping(s, wrappedKey(s, kek, scheme.parameters(), wrapped), keyMaterial);
    }

    /** An Encoding Option of a response as the Rust verifier prints it. */
    private static String encodingText(Item data) {
        int encoding = Kit.childEnumeration(data, Tag.ENCODING_OPTION);
        return switch (encoding) {
            case 0 -> "None";
            case EncodingOption.NO_ENCODING -> "Some(NoEncoding)";
            case EncodingOption.TTLV_ENCODING -> "Some(TtlvEncoding)";
            default -> String.format("Some(Unknown(0x%08x))", encoding);
        };
    }

    /** The unwrapped bytes must be the TTLV encoding of a Key Value with the key. */
    private static void expectTtlvKeyValue(Session s, byte[] unwrapped, byte[] keyMaterial) throws Fail {
        Item item;
        try {
            item = Item.decode(Encoding.TTLV, unwrapped);
        } catch (KmipException e) {
            throw Fail.wrong("the unwrapped data (" + unwrapped.length + " bytes) is not TTLV: " + e.getMessage());
        }
        Session.ensure(item.tag() == Tag.KEY_VALUE,
            () -> "the unwrapped TTLV is a " + Kit.tagLabel(item.tag()) + ", expected a Key Value");
        Item material = item.child(Tag.KEY_MATERIAL);
        if (material == null) {
            throw Fail.wrong("the Key Value has no Key Material");
        }
        s.note("the unwrapped data is a TTLV-encoded Key Value");
        if (material.type() == ItemType.BYTE_STRING) {
            Session.ensure(same(material.bytesValue(), keyMaterial), "the Key Material is not the key");
            return;
        }
        Item inner = material.child(Tag.KEY);
        Session.ensure(inner != null && inner.type() == ItemType.BYTE_STRING && same(inner.bytesValue(), keyMaterial),
            "the Key Material structure does not hold the key");
    }

    /** What {@link #getEncoded} gives. */
    private record Encoded(byte[] keyMaterial, Item data, byte[] unwrapped) {}

    /** Get wrapped with AES Key Wrap with Padding and this Encoding Option (0: none), unwrapped locally. */
    private static Encoded getEncoded(Session s, int encoding, boolean noteEncoding) throws Fail {
        WrappingPair pair = wrappingPair(s, WrapScheme.KEY_WRAP_PADDED);
        Wrapped wrapped = getWrapped(s, pair.key(),
            specification(s, pair.kek(), WrapScheme.KEY_WRAP_PADDED.parameters(), encoding));
        if (noteEncoding) {
            s.note("Encoding Option in the response: " + encodingText(wrapped.data()));
        }
        byte[] unwrapped = schemeUnwrap(WrapScheme.KEY_WRAP_PADDED, pair.kekMaterial(), wrapped.bytes(),
            wrapped.data());
        return new Encoded(pair.keyMaterial(), wrapped.data(), unwrapped);
    }

    private static void ttlvEncodingAsked(Session s) throws Fail {
        Encoded encoded = getEncoded(s, EncodingOption.TTLV_ENCODING, false);
        expectEncoding(encoded.data(), EncodingOption.TTLV_ENCODING);
        expectTtlvKeyValue(s, encoded.unwrapped(), encoded.keyMaterial());
    }

    private static void ttlvEncodingByDefault(Session s) throws Fail {
        Encoded encoded = getEncoded(s, 0, true);
        if (same(encoded.unwrapped(), encoded.keyMaterial())) {
            expectEncoding(encoded.data(), EncodingOption.NO_ENCODING);
            s.note("the server chose No Encoding and said so");
            return;
        }
        expectEncoding(encoded.data(), EncodingOption.TTLV_ENCODING);
        expectTtlvKeyValue(s, encoded.unwrapped(), encoded.keyMaterial());
    }

    /** A way of wrapping with an RSA key. */
    private record RsaWrapping(String row, String variant, int padding, int hash, Item parameters) {}

    private static RsaWrapping rsaWrapping(String row, String variant, int padding, int hash) {
        return new RsaWrapping(row, variant, padding, hash, rsaPadded(padding, hash));
    }

    private static final RsaWrapping[] RSA_WRAPPING = {
        rsaWrapping("RSA-OAEP", "SHA-256", PaddingMethod.OAEP, HashingAlgorithm.SHA_256),
        rsaWrapping("RSA-OAEP", "SHA-1", PaddingMethod.OAEP, HashingAlgorithm.SHA_1),
        rsaWrapping("RSA PKCS#1 v1.5", "Padding Method PKCS1 v1.5", PaddingMethod.PKCS1_V1_5, 0),
        rsaWrapping("Key wrapping: RSA-AES (CKM_RSA_AES_KEY_WRAP)", "Padding Method None, SHA-256", PaddingMethod.NONE,
            HashingAlgorithm.SHA_256),
    };

    private static void rsaGetWrapped(Session s, RsaWrapping wanted) throws Fail {
        String publicId = Objects.registerRsaPublic(s, wanted.parameters());
        byte[] keyMaterial = Kit.bytes(87, 32);
        String key = Kit.registerSymmetric(s, CryptographicAlgorithm.AES, keyMaterial, Kit.CIPHER_USAGE);
        Item spec = specification(s, publicId, wanted.parameters(), EncodingOption.NO_ENCODING);
        Wrapped answer = getWrapped(s, key, spec);
        expectEncoding(answer.data(), EncodingOption.NO_ENCODING);
        byte[] wrapped = answer.bytes();
        int hash = wanted.hash();
        byte[] unwrapped;
        if (wanted.padding() == PaddingMethod.NONE) {
            // RSA-OAEP of an AES key, then that key wrapping ours with RFC 5649.
            Session.ensure(wrapped.length > 256, () -> "the wrapped key has only " + wrapped.length + " bytes");
            byte[] aes;
            try {
                aes = Local.rsaDecrypt(Local.rsa().getPrivate(), hash, slice(wrapped, 0, 256));
            } catch (Fail f) {
                throw Fail.wrong("OpenSSL cannot decrypt the first 256 bytes with RSA-OAEP");
            }
            try {
                unwrapped = Local.aesUnwrap(aes, slice(wrapped, 256, wrapped.length - 256), true);
            } catch (Fail f) {
                throw Fail.wrong("OpenSSL cannot unwrap the rest with RFC 5649");
            }
        } else {
            try {
                unwrapped = Local.rsaDecrypt(Local.rsa().getPrivate(), hash, wrapped);
            } catch (Fail f) {
                throw Fail.wrong("OpenSSL cannot decrypt the wrapped key with these parameters");
            }
        }
        Session.ensure(same(unwrapped, keyMaterial), "what OpenSSL unwraps is not the key");
    }

    /**
     * A private key wrapped through the library, which asks for the two wrappings and reads nothing: they are opened
     * here.
     */
    private static void wrappedForACloud(Session s) throws Fail {
        Kit.Pair pair = Objects.registerRsa(s);
        byte[] cloud = Local.publicKeyToDer(Local.rsa().getPublic());
        byte[] wrapped =
            Envelopes.step(s, "Wrap for a cloud", c -> Byok.wrap(c, pair.privateId(), Cloud.AWS, cloud));
        Session.ensure(wrapped.length > 256, () -> "the wrapped key has only " + wrapped.length + " bytes");
        byte[] aes;
        try {
            aes = Local.rsaDecrypt(Local.rsa().getPrivate(), HashingAlgorithm.SHA_256, slice(wrapped, 0, 256));
        } catch (Fail f) {
            throw Fail.wrong("OpenSSL cannot decrypt the first 256 bytes with RSA-OAEP");
        }
        byte[] unwrapped;
        try {
            unwrapped = Local.aesUnwrap(aes, slice(wrapped, 256, wrapped.length - 256), true);
        } catch (Fail f) {
            throw Fail.wrong("OpenSSL cannot unwrap the rest with RFC 5649");
        }
        // Its bytes may be others: PKCS#8 has more than one way to write a key.
        java.security.PrivateKey key = Objects.privateOf(s,
            Kit.makeKeyBlock(KeyFormatType.PKCS_8, unwrapped, CryptographicAlgorithm.RSA, 2048));
        Session.ensure(Local.publicEquals(key, Local.rsa().getPrivate()), "what OpenSSL unwraps is not the key");
    }

    private static void rsaRegisterWrapped(Session s) throws Fail {
        Kit.Pair pair = Objects.registerRsa(s);
        byte[] keyMaterial = Kit.bytes(88, 32);
        byte[] wrapped = Local.rsaEncrypt(Local.rsa().getPublic(), HashingAlgorithm.SHA_256, keyMaterial);
        Item object = wrappedKey(s, pair.privateId(), oaep(HashingAlgorithm.SHA_256), new WrappedHere(wrapped, null));
        String id = Kit.register(s, object, Kit.keyAttributes(CryptographicAlgorithm.AES, 256, Kit.CIPHER_USAGE));
        Item plain = getAs(s, "Get (Not Wrapped)", id, KeyWrapType.NOT_WRAPPED);
        byte[] bytes = Kit.keyBytes(s, plain);
        Session.ensure(bytes != null && same(bytes, keyMaterial),
            () -> "Get (Not Wrapped) returned " + Kit.describe(plain));
    }

    /** Adds to {@code fields} the item {@code tag} of {@code source}, if it has one. */
    private static void copyChild(List<Item> fields, Item source, int tag) {
        Item child = source != null ? source.child(tag) : null;
        if (child != null) {
            fields.add(child);
        }
    }

    /** A key pair the server generates to wrap with. */
    private record WrappingPairRow(String row, String variant, int algorithm, int curve) {}

    private static void wrapWithPair(Session s, WrappingPairRow wanted) throws Fail {
        Kit.Pair pair = Kit.keyPair(s, wanted.algorithm(), 256, wanted.curve(),
            CryptographicUsageMask.DECRYPT | CryptographicUsageMask.UNWRAP_KEY,
            CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.WRAP_KEY);
        byte[] keyMaterial = Kit.bytes(89, 32);
        String key = Kit.registerSymmetric(s, CryptographicAlgorithm.AES, keyMaterial, Kit.CIPHER_USAGE);
        Item spec = specification(s, pair.publicId(), null, EncodingOption.NO_ENCODING);
        Wrapped wrapped = getWrapped(s, key, spec);
        expectEncoding(wrapped.data(), EncodingOption.NO_ENCODING);
        Session.ensure(!same(wrapped.bytes(), keyMaterial), "the key came back unwrapped");
        // The block as it came, with the private key named as the one that
        // unwraps it.
        Item data = wrapped.data();
        List<Item> newData = new ArrayList<>();
        copyChild(newData, data, Tag.WRAPPING_METHOD);
        newData.add(keyInformation(s, Tag.ENCRYPTION_KEY_INFORMATION, pair.privateId(), null));
        copyChild(newData, data, Tag.MAC_SIGNATURE_KEY_INFORMATION);
        copyChild(newData, data, Tag.MAC_SIGNATURE);
        copyChild(newData, data, Tag.IV_COUNTER_NONCE);
        copyChild(newData, data, Tag.ENCODING_OPTION);
        Item block = Kit.keyBlock(wrapped.object());
        List<Item> newBlock = new ArrayList<>();
        copyChild(newBlock, block, Tag.KEY_FORMAT_TYPE);
        copyChild(newBlock, block, Tag.KEY_COMPRESSION_TYPE);
        copyChild(newBlock, block, Tag.KEY_VALUE);
        copyChild(newBlock, block, Tag.CRYPTOGRAPHIC_ALGORITHM);
        copyChild(newBlock, block, Tag.CRYPTOGRAPHIC_LENGTH);
        newBlock.add(Item.structure(Tag.KEY_WRAPPING_DATA, newData));
        Item again = Kit.makeKey(Tag.SYMMETRIC_KEY, Item.structure(Tag.KEY_BLOCK, newBlock));
        importUnwrapping(s, again, keyMaterial);
    }

    private static void getWithMac(Session s) throws Fail {
        byte[] macMaterial = Kit.bytes(90, 32);
        byte[] keyMaterial = Kit.bytes(91, 32);
        Item parameters = new Kit.Parameters().algorithm(CryptographicAlgorithm.HMAC_SHA256).item();
        String macKey = Kit.registerSymmetric(s, CryptographicAlgorithm.HMAC_SHA256, macMaterial, Kit.MAC_USAGE,
            parameters);
        String key = Kit.registerSymmetric(s, CryptographicAlgorithm.AES, keyMaterial, Kit.CIPHER_USAGE);
        Item spec = Item.structure(Tag.KEY_WRAPPING_SPECIFICATION,
            Item.enumeration(Tag.WRAPPING_METHOD, WrappingMethod.MAC_SIGN),
            keyInformation(s, Tag.MAC_SIGNATURE_KEY_INFORMATION, macKey, parameters),
            Item.enumeration(Tag.ENCODING_OPTION, EncodingOption.NO_ENCODING));
        Item object = s.go("Get", new GetRequest().uniqueIdentifier(key).keyWrappingSpecification(spec)).object();
        Item block = Kit.keyBlock(object);
        if (block == null) {
            throw Fail.wrong("no key block");
        }
        Item data = block.child(Tag.KEY_WRAPPING_DATA);
        if (data == null) {
            throw Fail.wrong("the key block has no Key Wrapping Data");
        }
        int method = Kit.childEnumeration(data, Tag.WRAPPING_METHOD);
        Session.ensure(method == WrappingMethod.MAC_SIGN,
            () -> "the Wrapping Method is " + Kit.enumName(Tag.WRAPPING_METHOD, method));
        Item information = data.child(Tag.MAC_SIGNATURE_KEY_INFORMATION);
        Session.ensure(information != null && macKey.equals(Kit.childText(information, Tag.UNIQUE_IDENTIFIER)),
            "Key Wrapping Data does not name the MAC key");
        // Nothing is encrypted: the key is there, as it is.
        Item value = block.child(Tag.KEY_VALUE);
        byte[] found = value != null && value.type() == ItemType.BYTE_STRING ? value.bytesValue()
            : Kit.blockBytes(Item.structure(Tag.KEY_BLOCK,
                block.children().stream().filter(child -> child.tag() != Tag.KEY_WRAPPING_DATA).toList()));
        Session.ensure(same(found, keyMaterial), "Get returned other key material");
        Session.ensure(Arrays.equals(Kit.childBytes(data, Tag.MAC_SIGNATURE),
            Local.hmac(HashingAlgorithm.SHA_256, macMaterial, keyMaterial)),
            "the MAC/Signature is not the HMAC-SHA256 of the key");
    }

    private static void wrapping(Session s) {
        record SymmetricWrapping(String row, WrapScheme scheme) {}
        SymmetricWrapping[] symmetricWrapping = {
            new SymmetricWrapping("AES Key Wrap (RFC 3394)", WrapScheme.KEY_WRAP),
            new SymmetricWrapping("AES Key Wrap with Padding (RFC 5649)", WrapScheme.KEY_WRAP_PADDED),
            new SymmetricWrapping("AES-GCM", WrapScheme.GCM),
            new SymmetricWrapping("Key wrapping: AES-GCM, the IV inside the wrapped key", WrapScheme.GCM_IV_INSIDE),
        };
        for (SymmetricWrapping wanted : symmetricWrapping) {
            WrapScheme scheme = wanted.scheme();
            Area area = Catalogue.areaOf(wanted.row(), Area.WRAPPING);
            // [wrapping/aes-get]
            // OpenSSL unwraps with the wrapping key what Get gives, and has the bytes of the key.
            // It makes 6 checks: AES Key Wrap (RFC 3394) | Key Wrapping Data | Key Wrapping
            // Specification | AES Key Wrap with Padding (RFC 5649) | and more.
            // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in
            // 2.0, 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
            // It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change
            // BlockCipherMode, TagLength):
            //   <Operation type="Enumeration" value="Get"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <KeyWrappingSpecification>
            //       <WrappingMethod type="Enumeration" value="Encrypt"/>
            //       <EncryptionKeyInformation>
            //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
            //         <CryptographicParameters>
            //           <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
            //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
            //         </CryptographicParameters>
            //       </EncryptionKeyInformation>
            //       <EncodingOption type="Enumeration" value="NoEncoding"/>
            //     </KeyWrappingSpecification>
            //   </RequestPayload>
            s.check(area, wanted.row(), "Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL",
                "Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key "
                    + "(AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the "
                    + "wrapping key, the mode, No Encoding); unwrap with OpenSSL",
                x -> getWrappedAndUnwrap(x, scheme));
            if (scheme == WrapScheme.KEY_WRAP) {
                s.also(Area.BASE_OBJECT, "Key Wrapping Data");
                s.also(Area.BASE_OBJECT, "Key Wrapping Specification");
            }
            // [wrapping/aes-export]
            // OpenSSL unwraps with the wrapping key what Export gives, and has the bytes of the
            // key.
            // It makes 4 checks: AES Key Wrap (RFC 3394) | AES Key Wrap with Padding (RFC 5649) |
            // AES-GCM | Key wrapping: AES-GCM, the IV inside the wrapped key.
            // KMIP: Export (6.1.18 in 2.0 and 2.1, 6.1.24 in 3.0); Key Wrapping Specification (7.14
            // in 2.0, 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
            // It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change
            // BlockCipherMode, TagLength):
            //   <Operation type="Enumeration" value="Export"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <KeyWrappingSpecification>
            //       <WrappingMethod type="Enumeration" value="Encrypt"/>
            //       <EncryptionKeyInformation>
            //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
            //         <CryptographicParameters>
            //           <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
            //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
            //         </CryptographicParameters>
            //       </EncryptionKeyInformation>
            //       <EncodingOption type="Enumeration" value="NoEncoding"/>
            //     </KeyWrappingSpecification>
            //   </RequestPayload>
            s.check(area, wanted.row(), "Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL",
                "Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key "
                    + "(AES-256); Activate; Export (Key Wrapping Specification: Encrypt, "
                    + "the wrapping key, the mode, No Encoding); unwrap with OpenSSL",
                x -> exportWrappedAndUnwrap(x, scheme));
            // [wrapping/aes-register]
            // The server unwraps a key that OpenSSL wrapped: Get gives its bytes if it is asked for
            // it not wrapped, and the wrapped ones if it is asked for it as it was registered.
            // It makes 4 checks: AES Key Wrap (RFC 3394) | AES Key Wrap with Padding (RFC 5649) |
            // AES-GCM | Key wrapping: AES-GCM, the IV inside the wrapped key.
            // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Wrapping Data
            // (3.3); Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0).
            // It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change
            // BlockCipherMode, IVCounterNonce, KeyValue, TagLength):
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
            //         <KeyValue type="ByteString" value="(40 bytes)"/>
            //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
            //         <CryptographicLength type="Integer" value="256"/>
            //         <KeyWrappingData>
            //           <WrappingMethod type="Enumeration" value="Encrypt"/>
            //           <EncryptionKeyInformation>
            //             <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //             <CryptographicParameters>
            //               <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
            //               <CryptographicAlgorithm type="Enumeration" value="AES"/>
            //             </CryptographicParameters>
            //           </EncryptionKeyInformation>
            //           <EncodingOption type="Enumeration" value="NoEncoding"/>
            //         </KeyWrappingData>
            //       </KeyBlock>
            //     </SymmetricKey>
            //   </RequestPayload>
            s.check(area, wanted.row(),
                "Register a key wrapped with OpenSSL; Get it unwrapped and as registered",
                "Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key "
                    + "Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not "
                    + "Wrapped); Get (Key Wrap Type As Registered)",
                x -> registerWrapped(x, scheme));
            // [wrapping/aes-import]
            // Import takes a key that OpenSSL wrapped, and keeps it not wrapped: Get gives its
            // bytes.
            // It makes 4 checks: AES Key Wrap (RFC 3394) | AES Key Wrap with Padding (RFC 5649) |
            // AES-GCM | Key wrapping: AES-GCM, the IV inside the wrapped key.
            // KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Key Wrapping Data (3.3).
            // It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change
            // BlockCipherMode, IVCounterNonce, KeyValue, TagLength):
            //   <Operation type="Enumeration" value="Import"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$NAME_0"/>
            //     <ObjectType type="Enumeration" value="SymmetricKey"/>
            //     <KeyWrapType type="Enumeration" value="NotWrapped"/>
            //     <Attributes>
            //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
            //       <CryptographicLength type="Integer" value="256"/>
            //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
            //     </Attributes>
            //     <SymmetricKey>
            //       <KeyBlock>
            //         <KeyFormatType type="Enumeration" value="Raw"/>
            //         <KeyValue type="ByteString" value="(40 bytes)"/>
            //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
            //         <CryptographicLength type="Integer" value="256"/>
            //         <KeyWrappingData>
            //           <WrappingMethod type="Enumeration" value="Encrypt"/>
            //           <EncryptionKeyInformation>
            //             <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //             <CryptographicParameters>
            //               <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
            //               <CryptographicAlgorithm type="Enumeration" value="AES"/>
            //             </CryptographicParameters>
            //           </EncryptionKeyInformation>
            //           <EncodingOption type="Enumeration" value="NoEncoding"/>
            //         </KeyWrappingData>
            //       </KeyBlock>
            //     </SymmetricKey>
            //   </RequestPayload>
            s.check(area, wanted.row(),
                "Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)",
                "Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key "
                    + "block); Get",
                x -> importWrapped(x, scheme));
        }

        // [wrapping/encoding-option-ttlv-encoding/get-wrapped-encoding-option-ttlv]
        // What is wrapped is the whole Key Value, in TTLV: OpenSSL unwraps it, and it can be read
        // and has the bytes of the key.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in
        // 2.0, 7.18 in 2.1, 7.19 in 3.0); Encoding Option Enumeration (11.18 in 2.0 and 2.1, 11.19
        // in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyWrappingSpecification>
        //       <WrappingMethod type="Enumeration" value="Encrypt"/>
        //       <EncryptionKeyInformation>
        //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        //         <CryptographicParameters>
        //           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         </CryptographicParameters>
        //       </EncryptionKeyInformation>
        //       <EncodingOption type="Enumeration" value="TTLVEncoding"/>
        //     </KeyWrappingSpecification>
        //   </RequestPayload>
        s.check(Area.WRAPPING, "Encoding Option: TTLV Encoding", "Get wrapped, Encoding Option TTLV Encoding",
            "Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key; "
                + "Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with "
                + "Padding, TTLV Encoding); unwrap with OpenSSL; decode the TTLV",
            Algorithms::ttlvEncodingAsked);
        // [wrapping/encoding-option-ttlv-encoding/get-wrapped-with-no-encoding-option]
        // With no Encoding Option it is TTLV Encoding, as KMIP says: what is wrapped is the whole
        // Key Value.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in
        // 2.0, 7.18 in 2.1, 7.19 in 3.0); Encoding Option Enumeration (11.18 in 2.0 and 2.1, 11.19
        // in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyWrappingSpecification>
        //       <WrappingMethod type="Enumeration" value="Encrypt"/>
        //       <EncryptionKeyInformation>
        //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        //         <CryptographicParameters>
        //           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         </CryptographicParameters>
        //       </EncryptionKeyInformation>
        //     </KeyWrappingSpecification>
        //   </RequestPayload>
        s.check(Area.WRAPPING, "Encoding Option: TTLV Encoding",
            "Get wrapped with no Encoding Option (the standard's default is TTLV Encoding)",
            "Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key; "
                + "Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with "
                + "Padding, no Encoding Option); unwrap with OpenSSL; decode the TTLV",
            Algorithms::ttlvEncodingByDefault);

        for (RsaWrapping wanted : RSA_WRAPPING) {
            // [wrapping/rsa-get]
            // OpenSSL decrypts with the private key what Get gives wrapped with the public one, and
            // has the bytes of the key.
            // It makes 4 checks: RSA-OAEP: Get wrapped (SHA-256); unwrap with OpenSSL | RSA-OAEP:
            // Get wrapped (SHA-1); unwrap with OpenSSL | RSA PKCS#1 v1.5: Get wrapped (Padding
            // Method PKCS1 v1.5); unwrap with OpenSSL | Key wrapping: RSA-AES
            // (CKM_RSA_AES_KEY_WRAP): Get wrapped (Padding Method None, SHA-256); unwrap with
            // OpenSSL.
            // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in
            // 2.0, 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
            // It sends, in KMIP 2.1, for RSA-OAEP: Get wrapped (SHA-256); unwrap with OpenSSL (in
            // the others change HashingAlgorithm, MaskGenerator, MaskGeneratorHashingAlgorithm,
            // PaddingMethod):
            //   <Operation type="Enumeration" value="Get"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <KeyWrappingSpecification>
            //       <WrappingMethod type="Enumeration" value="Encrypt"/>
            //       <EncryptionKeyInformation>
            //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
            //         <CryptographicParameters>
            //           <PaddingMethod type="Enumeration" value="OAEP"/>
            //           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
            //           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
            //           <MaskGenerator type="Enumeration" value="MGF1"/>
            //           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
            //         </CryptographicParameters>
            //       </EncryptionKeyInformation>
            //       <EncodingOption type="Enumeration" value="NoEncoding"/>
            //     </KeyWrappingSpecification>
            //   </RequestPayload>
            s.check(Catalogue.areaOf(wanted.row(), Area.WRAPPING), wanted.row(),
                "Get wrapped (" + wanted.variant() + "); unwrap with OpenSSL",
                "Register an RSA-2048 public key made here (with the parameters as its Cryptographic Parameters) "
                    + "and an AES-256 key; Activate; Get (Key Wrapping "
                    + "Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL",
                x -> rsaGetWrapped(x, wanted));
        }
        // [wrapping/wrapped-for-a-cloud-rsa-oaep-then-rfc]
        // A private key goes out as the clouds take it: wrapped by a new AES key, and that one by
        // an RSA key. OpenSSL opens both, and has the key.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in
        // 2.0, 7.18 in 2.1, 7.19 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyFormatType type="Enumeration" value="PKCS_8"/>
        //     <KeyWrappingSpecification>
        //       <WrappingMethod type="Enumeration" value="Encrypt"/>
        //       <EncryptionKeyInformation>
        //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        //         <CryptographicParameters>
        //           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         </CryptographicParameters>
        //       </EncryptionKeyInformation>
        //       <EncodingOption type="Enumeration" value="NoEncoding"/>
        //     </KeyWrappingSpecification>
        //   </RequestPayload>
        s.check(Area.WRAPPING, "Wrapped for a cloud (RSA-OAEP, then RFC 5649)", "a private key, PKCS#8; unwrap with OpenSSL",
            "Register an RSA-2048 pair made here; Activate; Register a public key; Create an AES-256 "
                + "key; Get it wrapped (RSA-OAEP, SHA-256); Get the private key wrapped by it (PKCS#8, AES "
                + "Key Wrap with Padding); unwrap both with OpenSSL",
            Algorithms::wrappedForACloud);
        // [wrapping/rsa-oaep]
        // The server unwraps with its private key what OpenSSL wrapped with the public one: Get
        // gives the bytes of the key.
        // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Wrapping Data (3.3).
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
        //         <KeyValue type="ByteString" value="(bytes)"/>
        //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         <CryptographicLength type="Integer" value="256"/>
        //         <KeyWrappingData>
        //           <WrappingMethod type="Enumeration" value="Encrypt"/>
        //           <EncryptionKeyInformation>
        //             <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //             <CryptographicParameters>
        //               <PaddingMethod type="Enumeration" value="OAEP"/>
        //               <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //               <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //               <MaskGenerator type="Enumeration" value="MGF1"/>
        //               <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
        //             </CryptographicParameters>
        //           </EncryptionKeyInformation>
        //           <EncodingOption type="Enumeration" value="NoEncoding"/>
        //         </KeyWrappingData>
        //       </KeyBlock>
        //     </SymmetricKey>
        //   </RequestPayload>
        s.check(Area.WRAPPING, "RSA-OAEP", "Register a key wrapped with OpenSSL (SHA-256); Get it unwrapped",
            "Register an RSA-2048 pair made here; wrap a key with OpenSSL (RSA-OAEP, SHA-256); Register (the wrapped "
                + "bytes; Key Wrapping Data naming the private key); Get (Key Wrap Type Not Wrapped)",
            Algorithms::rsaRegisterWrapped);

        WrappingPairRow[] pairs = {
            new WrappingPairRow("ECIES (NIST curves)", "P-256", CryptographicAlgorithm.EC, RecommendedCurve.P_256),
            new WrappingPairRow("Salsa sealed box (X25519)", "X25519", CryptographicAlgorithm.ECDH,
                RecommendedCurve.CURVE25519),
        };
        for (WrappingPairRow wanted : pairs) {
            // [vendor-cosmian/wrapped-with-a-public-key]
            // Cosmian KMS wraps a key with a public key of a curve, with a scheme that KMIP does
            // not have, and unwraps it with the private one: the key is the same.
            // It makes 2 checks: ECIES (NIST curves): Get wrapped with a P-256 public key; Import
            // it back with the private key | Salsa sealed box (X25519): Get wrapped with a X25519
            // public key; Import it back with the private key.
            // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Import (6.1.24 in 2.0, 6.1.25 in
            // 2.1, 6.1.31 in 3.0); Key Wrapping Specification (7.14 in 2.0, 7.18 in 2.1, 7.19 in
            // 3.0).
            // It sends, in KMIP 2.1, for ECIES (NIST curves): Get wrapped with a P-256 public key;
            // Import it back with the private key:
            //   <Operation type="Enumeration" value="Get"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <KeyWrappingSpecification>
            //       <WrappingMethod type="Enumeration" value="Encrypt"/>
            //       <EncryptionKeyInformation>
            //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
            //       </EncryptionKeyInformation>
            //       <EncodingOption type="Enumeration" value="NoEncoding"/>
            //     </KeyWrappingSpecification>
            //   </RequestPayload>
            s.check(Area.VENDOR_COSMIAN, wanted.row(),
                "Get wrapped with a " + wanted.variant() + " public key; Import it back with the private key",
                "Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: Encrypt, the "
                    + "public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped block naming the "
                    + "private key); Get",
                x -> wrapWithPair(x, wanted));
        }

        // [wrapping/wrapping-method-mac-sign]
        // Get gives the key with a MAC over it, which is the one that OpenSSL computes.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in
        // 2.0, 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyWrappingSpecification>
        //       <WrappingMethod type="Enumeration" value="MACSign"/>
        //       <MACSignatureKeyInformation>
        //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        //         <CryptographicParameters>
        //           <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
        //         </CryptographicParameters>
        //       </MACSignatureKeyInformation>
        //       <EncodingOption type="Enumeration" value="NoEncoding"/>
        //     </KeyWrappingSpecification>
        //   </RequestPayload>
        s.check(Area.WRAPPING, "Wrapping Method: MAC/sign", "Get with a MAC over the key",
            "Register an HMAC-SHA256 key (with the parameters as its Cryptographic Parameters) and an "
                + "AES-256 key; Activate; Get (Key Wrapping Specification: MAC/sign, "
                + "MAC/Signature Key Information, No Encoding); compare the key and the MAC with OpenSSL",
            Algorithms::getWithMac);
    }
}
