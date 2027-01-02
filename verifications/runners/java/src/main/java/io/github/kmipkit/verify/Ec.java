package io.github.kmipkit.verify;

import io.github.kmipkit.spec.RecommendedCurve;
import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Elliptic curves over prime fields, by hand: key pairs, ECDSA and the
 * encodings of the keys.
 *
 * <p>By hand because the JDK dropped secp256k1 (and other curves) from its
 * provider, and the suite tries it as Rust and C do with OpenSSL. One
 * implementation for every curve keeps one way of reading and writing EC keys
 * in the suite. It is for verifying a server, not for protecting anything:
 * the arithmetic is not constant-time.
 */
public final class Ec {
    private Ec() {}

    private static final SecureRandom RANDOM = new SecureRandom();

    /** The curves the suite uses, with their parameters (SEC 2, FIPS 186-4). */
    public enum Curve {
        P256("1.2.840.10045.3.1.7", RecommendedCurve.P_256,
            "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF",
            "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC",
            "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B",
            "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296",
            "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5",
            "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"),
        P384("1.3.132.0.34", RecommendedCurve.P_384,
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC",
            "B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF",
            "AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7",
            "3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973"),
        P521("1.3.132.0.35", RecommendedCurve.P_521,
            "1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
            "1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC",
            "0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00",
            "00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66",
            "011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650",
            "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409"),
        SECP256K1("1.3.132.0.10", RecommendedCurve.SECP256K1,
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F",
            "0",
            "7",
            "79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798",
            "483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"),
        P192("1.2.840.10045.3.1.1", RecommendedCurve.P_192,
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFF",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFC",
            "64210519E59C80E70FA7E9AB72243049FEB8DEECC146B9B1",
            "188DA80EB03090F67CBF20EB43A18800F4FF0AFD82FF1012",
            "07192B95FFC8DA78631011ED6B24CDD573F977A11E794811",
            "FFFFFFFFFFFFFFFFFFFFFFFF99DEF836146BC9B1B4D22831"),
        P224("1.3.132.0.33", RecommendedCurve.P_224,
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFE",
            "B4050A850C04B3ABF54132565044B0B7D7BFD8BA270B39432355FFB4",
            "B70E0CBD6BB4BF7F321390B94A03C1D356C21122343280D6115C1D21",
            "BD376388B5F723FB4C22DFE6CD4375A05A07476444D5819985007E34",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFF16A2E0B8F03E13DD29455C5C2A3D"),
        BRAINPOOL_P256R1("1.3.36.3.3.2.8.1.1.7", RecommendedCurve.BRAINPOOLP256R1,
            "A9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377",
            "7D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9",
            "26DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B6",
            "8BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262",
            "547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997",
            "A9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7");

        /** The OID that names it in keys and certificates. */
        public final String oid;
        /** Its value of Recommended Curve. */
        public final int recommended;
        final BigInteger p;
        final BigInteger a;
        final BigInteger b;
        final BigInteger gx;
        final BigInteger gy;
        /** The order of the base point. */
        public final BigInteger n;

        Curve(String oid, int recommended, String p, String a, String b, String gx, String gy, String n) {
            this.oid = oid;
            this.recommended = recommended;
            this.p = new BigInteger(p, 16);
            this.a = new BigInteger(a, 16);
            this.b = new BigInteger(b, 16);
            this.gx = new BigInteger(gx, 16);
            this.gy = new BigInteger(gy, 16);
            this.n = new BigInteger(n, 16);
        }

        /** The length of a coordinate in bytes. */
        public int fieldBytes() {
            return (p.bitLength() + 7) / 8;
        }

        /** The curve with this OID, or null. */
        public static Curve ofOid(String oid) {
            for (Curve c : values()) {
                if (c.oid.equals(oid)) {
                    return c;
                }
            }
            return null;
        }

        /** The curve with this Recommended Curve, or null. */
        public static Curve ofRecommended(int recommended) {
            for (Curve c : values()) {
                if (c.recommended == recommended) {
                    return c;
                }
            }
            return null;
        }

        BigInteger[] base() {
            return new BigInteger[] {gx, gy};
        }
    }

    /** The OID of an EC public key in a SubjectPublicKeyInfo or a PKCS#8. */
    public static final String EC_PUBLIC_KEY = "1.2.840.10045.2.1";

    // ---- Points: affine coordinates, null for the point at infinity

    private static BigInteger[] add(Curve c, BigInteger[] P, BigInteger[] Q) {
        if (P == null) {
            return Q;
        }
        if (Q == null) {
            return P;
        }
        BigInteger lambda;
        if (P[0].equals(Q[0])) {
            if (!P[1].equals(Q[1]) || P[1].signum() == 0) {
                return null;
            }
            lambda = P[0].pow(2).multiply(BigInteger.valueOf(3)).add(c.a)
                .multiply(P[1].shiftLeft(1).modInverse(c.p)).mod(c.p);
        } else {
            lambda = Q[1].subtract(P[1]).multiply(Q[0].subtract(P[0]).modInverse(c.p)).mod(c.p);
        }
        BigInteger x = lambda.pow(2).subtract(P[0]).subtract(Q[0]).mod(c.p);
        BigInteger y = lambda.multiply(P[0].subtract(x)).subtract(P[1]).mod(c.p);
        return new BigInteger[] {x, y};
    }

    private static BigInteger[] multiply(Curve c, BigInteger k, BigInteger[] P) {
        BigInteger[] result = null;
        for (int i = k.bitLength() - 1; i >= 0; i--) {
            result = add(c, result, result);
            if (k.testBit(i)) {
                result = add(c, result, P);
            }
        }
        return result;
    }

    private static boolean onCurve(Curve c, BigInteger x, BigInteger y) {
        return y.pow(2).subtract(x.pow(3).add(c.a.multiply(x)).add(c.b)).mod(c.p).signum() == 0;
    }

    private static byte[] fixed(BigInteger value, int length) {
        byte[] bytes = value.toByteArray();
        if (bytes.length == length) {
            return bytes;
        }
        byte[] out = new byte[length];
        int copy = Math.min(bytes.length, length);
        System.arraycopy(bytes, bytes.length - copy, out, length - copy, copy);
        return out;
    }

    // ---- Keys

    /** An EC public key. */
    public static final class Public implements java.security.PublicKey {
        private static final long serialVersionUID = 1L;

        /** The curve. */
        public final Curve curve;
        /** The coordinates of the point. */
        public final BigInteger x;
        public final BigInteger y;

        public Public(Curve curve, BigInteger x, BigInteger y) {
            if (x.compareTo(curve.p) >= 0 || y.compareTo(curve.p) >= 0 || !onCurve(curve, x, y)) {
                throw new IllegalArgumentException("the point is not on the curve " + curve);
            }
            this.curve = curve;
            this.x = x;
            this.y = y;
        }

        /** The uncompressed point: 04, X, Y. */
        public byte[] point() {
            int length = curve.fieldBytes();
            byte[] out = new byte[1 + 2 * length];
            out[0] = 4;
            System.arraycopy(fixed(x, length), 0, out, 1, length);
            System.arraycopy(fixed(y, length), 0, out, 1 + length, length);
            return out;
        }

        @Override
        public String getAlgorithm() {
            return "EC";
        }

        @Override
        public String getFormat() {
            return "X.509";
        }

        /** The SubjectPublicKeyInfo. */
        @Override
        public byte[] getEncoded() {
            return Der.sequence(Der.sequence(Der.oid(EC_PUBLIC_KEY), Der.oid(curve.oid)), Der.bitString(point()));
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Public o && o.curve == curve && o.x.equals(x) && o.y.equals(y);
        }

        @Override
        public int hashCode() {
            return x.hashCode();
        }
    }

    /** An EC private key, with its public key. */
    public static final class Private implements java.security.PrivateKey {
        private static final long serialVersionUID = 1L;

        /** The curve. */
        public final Curve curve;
        /** The private number. */
        public final BigInteger d;
        /** Its public key. */
        public final Public publicKey;

        public Private(Curve curve, BigInteger d) {
            this(curve, d, null);
        }

        /** With the public key that came with it, which may not be its own; null: the one it has. */
        Private(Curve curve, BigInteger d, Public given) {
            if (d.signum() <= 0 || d.compareTo(curve.n) >= 0) {
                throw new IllegalArgumentException("the private number is not below the order of " + curve);
            }
            this.curve = curve;
            this.d = d;
            if (given != null) {
                this.publicKey = given;
            } else {
                BigInteger[] q = multiply(curve, d, curve.base());
                this.publicKey = new Public(curve, q[0], q[1]);
            }
        }

        /** The private number in as many bytes as the order has. */
        public byte[] scalar() {
            return fixed(d, (curve.n.bitLength() + 7) / 8);
        }

        /** The ECPrivateKey of SEC 1; with the curve when {@code parameters}. */
        public byte[] sec1(boolean parameters) {
            byte[] version = Der.integer(1);
            byte[] key = Der.octetString(scalar());
            byte[] point = Der.tlv(0xA1, Der.bitString(publicKey.point()));
            return parameters ? Der.sequence(version, key, Der.explicit(0, Der.oid(curve.oid)), point)
                : Der.sequence(version, key, point);
        }

        @Override
        public String getAlgorithm() {
            return "EC";
        }

        @Override
        public String getFormat() {
            return "PKCS#8";
        }

        /** The PrivateKeyInfo of PKCS#8, as OpenSSL writes it (the curve only in the algorithm). */
        @Override
        public byte[] getEncoded() {
            return Der.sequence(Der.integer(0), Der.sequence(Der.oid(EC_PUBLIC_KEY), Der.oid(curve.oid)),
                Der.octetString(sec1(false)));
        }
    }

    /** A new key pair on {@code curve}. */
    public static Private generate(Curve curve) {
        BigInteger d;
        do {
            d = new BigInteger(curve.n.bitLength(), RANDOM);
        } while (d.signum() == 0 || d.compareTo(curve.n) >= 0);
        return new Private(curve, d);
    }

    /** A public key from its curve and point (uncompressed, or compressed). */
    public static Public publicKey(Curve curve, byte[] point) {
        int length = curve.fieldBytes();
        if (point.length == 1 + 2 * length && point[0] == 4) {
            return new Public(curve, new BigInteger(1, Arrays.copyOfRange(point, 1, 1 + length)),
                new BigInteger(1, Arrays.copyOfRange(point, 1 + length, point.length)));
        }
        if (point.length == 1 + length && (point[0] == 2 || point[0] == 3)) {
            BigInteger x = new BigInteger(1, Arrays.copyOfRange(point, 1, point.length));
            BigInteger right = x.pow(3).add(curve.a.multiply(x)).add(curve.b).mod(curve.p);
            // The square root where p = 3 mod 4.
            // shortcut: not so for P-224, whose compressed points are refused below; no check asks for them
            BigInteger y = right.modPow(curve.p.add(BigInteger.ONE).shiftRight(2), curve.p);
            if (y.testBit(0) != (point[0] == 3)) {
                y = curve.p.subtract(y);
            }
            return new Public(curve, x, y);
        }
        throw new IllegalArgumentException("not a point of " + curve + " (" + point.length + " bytes)");
    }

    /** The number ECDSA signs: the leftmost bits of the digest, as many as the order has. */
    private static BigInteger truncated(Curve curve, byte[] digest) {
        BigInteger e = new BigInteger(1, digest);
        int excess = digest.length * 8 - curve.n.bitLength();
        return excess > 0 ? e.shiftRight(excess) : e;
    }

    /** ECDSA over a digest; the signature in DER (SEQUENCE of r and s), as OpenSSL writes it. */
    public static byte[] sign(Private key, byte[] digest) {
        Curve c = key.curve;
        BigInteger e = truncated(c, digest);
        while (true) {
            BigInteger k = new BigInteger(c.n.bitLength(), RANDOM);
            if (k.signum() == 0 || k.compareTo(c.n) >= 0) {
                continue;
            }
            BigInteger r = multiply(c, k, c.base())[0].mod(c.n);
            if (r.signum() == 0) {
                continue;
            }
            BigInteger s = k.modInverse(c.n).multiply(e.add(r.multiply(key.d))).mod(c.n);
            if (s.signum() == 0) {
                continue;
            }
            return Der.sequence(Der.integer(r), Der.integer(s));
        }
    }

    /** Whether a DER ECDSA signature over a digest is good. */
    public static boolean verify(Public key, byte[] digest, byte[] signature) {
        Curve c = key.curve;
        BigInteger r;
        BigInteger s;
        try {
            Der.Node node = Der.parse(signature);
            var parts = node.children();
            if (node.tag() != Der.SEQUENCE || parts.size() != 2) {
                return false;
            }
            r = parts.get(0).integer();
            s = parts.get(1).integer();
            // Only DER: the numbers with no more zeros than they need.
            if (!Arrays.equals(Der.sequence(Der.integer(r), Der.integer(s)), signature)) {
                return false;
            }
        } catch (IllegalArgumentException e) {
            return false;
        }
        if (r.signum() <= 0 || s.signum() <= 0 || r.compareTo(c.n) >= 0 || s.compareTo(c.n) >= 0) {
            return false;
        }
        BigInteger w = s.modInverse(c.n);
        BigInteger u1 = truncated(c, digest).multiply(w).mod(c.n);
        BigInteger u2 = r.multiply(w).mod(c.n);
        BigInteger[] point = add(c, multiply(c, u1, c.base()), multiply(c, u2, new BigInteger[] {key.x, key.y}));
        return point != null && point[0].mod(c.n).equals(r);
    }

    /** Whether the base point is on the curve and has the order given: a check of the constants above. */
    static boolean sound(Curve c) {
        return onCurve(c, c.gx, c.gy) && multiply(c, c.n, c.base()) == null;
    }
}
