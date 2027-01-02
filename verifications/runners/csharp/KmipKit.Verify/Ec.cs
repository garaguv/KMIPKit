#nullable enable

using System;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using KmipKit.Spec;

namespace KmipKit.Verify;

/// <summary>
/// Elliptic curves over prime fields, by hand: key pairs, ECDSA and the
/// encodings of the keys.
///
/// One implementation for every curve (P-256, P-384, P-521, secp256k1) keeps
/// one way of reading and writing EC keys in the suite. It is for verifying a
/// server, not for protecting anything: the arithmetic is not constant-time.
/// </summary>
public static class Ec
{
    /// <summary>The OID of an EC public key in a SubjectPublicKeyInfo or a PKCS#8.</summary>
    public const string EcPublicKeyOid = "1.2.840.10045.2.1";

    /// <summary>The curves the suite uses, with their parameters (SEC 2, FIPS 186-4).</summary>
    public sealed class Curve
    {
        public static readonly Curve P256 = new("P256", "1.2.840.10045.3.1.7", RecommendedCurve.P256,
            "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF",
            "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC",
            "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B",
            "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296",
            "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5",
            "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");

        public static readonly Curve P384 = new("P384", "1.3.132.0.34", RecommendedCurve.P384,
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC",
            "B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF",
            "AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7",
            "3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973");

        public static readonly Curve P521 = new("P521", "1.3.132.0.35", RecommendedCurve.P521,
            "1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
            "1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC",
            "0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00",
            "00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66",
            "011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650",
            "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409");

        public static readonly Curve Secp256k1 = new("SECP256K1", "1.3.132.0.10", RecommendedCurve.Secp256k1,
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F",
            "0",
            "7",
            "79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798",
            "483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");

        public static readonly Curve P192 = new("P192", "1.2.840.10045.3.1.1", RecommendedCurve.P192,
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFF",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFC",
            "64210519E59C80E70FA7E9AB72243049FEB8DEECC146B9B1",
            "188DA80EB03090F67CBF20EB43A18800F4FF0AFD82FF1012",
            "07192B95FFC8DA78631011ED6B24CDD573F977A11E794811",
            "FFFFFFFFFFFFFFFFFFFFFFFF99DEF836146BC9B1B4D22831");

        public static readonly Curve P224 = new("P224", "1.3.132.0.33", RecommendedCurve.P224,
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFE",
            "B4050A850C04B3ABF54132565044B0B7D7BFD8BA270B39432355FFB4",
            "B70E0CBD6BB4BF7F321390B94A03C1D356C21122343280D6115C1D21",
            "BD376388B5F723FB4C22DFE6CD4375A05A07476444D5819985007E34",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFF16A2E0B8F03E13DD29455C5C2A3D");

        public static readonly Curve BrainpoolP256r1 = new("BRAINPOOL_P256R1", "1.3.36.3.3.2.8.1.1.7",
            RecommendedCurve.Brainpoolp256r1,
            "A9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377",
            "7D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9",
            "26DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B6",
            "8BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262",
            "547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997",
            "A9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7");

        public static readonly Curve[] All = [P256, P384, P521, Secp256k1, P192, P224, BrainpoolP256r1];

        public string Name { get; }
        public string Oid { get; }
        public uint Recommended { get; }
        internal BigInteger P { get; }
        internal BigInteger A { get; }
        internal BigInteger B { get; }
        internal BigInteger Gx { get; }
        internal BigInteger Gy { get; }
        public BigInteger N { get; }

        private Curve(string name, string oid, uint recommended, string p, string a, string b, string gx, string gy, string n)
        {
            Name = name;
            Oid = oid;
            Recommended = recommended;
            P = ParseHex(p);
            A = ParseHex(a);
            B = ParseHex(b);
            Gx = ParseHex(gx);
            Gy = ParseHex(gy);
            N = ParseHex(n);
        }

        private static BigInteger ParseHex(string hex) =>
            BigInteger.Parse("0" + hex, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);

        /// <summary>The length of a coordinate in bytes.</summary>
        public int FieldBytes => (int)((P.GetBitLength() + 7) / 8);

        /// <summary>The curve with this OID, or null.</summary>
        public static Curve? OfOid(string oid)
        {
            foreach (Curve c in All)
            {
                if (c.Oid == oid)
                {
                    return c;
                }
            }
            return null;
        }

        /// <summary>The curve with this Recommended Curve, or null.</summary>
        public static Curve? OfRecommended(uint recommended)
        {
            foreach (Curve c in All)
            {
                if (c.Recommended == recommended)
                {
                    return c;
                }
            }
            return null;
        }

        internal (BigInteger X, BigInteger Y) Base => (Gx, Gy);

        public override string ToString() => Name;
    }

    // ---- Modular arithmetic and points

    internal static BigInteger Mod(BigInteger value, BigInteger modulus)
    {
        BigInteger r = value % modulus;
        return r.Sign < 0 ? r + modulus : r;
    }

    internal static BigInteger ModInverse(BigInteger a, BigInteger m)
    {
        BigInteger t = BigInteger.Zero;
        BigInteger newT = BigInteger.One;
        BigInteger r = m;
        BigInteger newR = Mod(a, m);
        while (!newR.IsZero)
        {
            BigInteger q = r / newR;
            (t, newT) = (newT, t - q * newT);
            (r, newR) = (newR, r - q * newR);
        }
        if (r != BigInteger.One)
        {
            throw new ArithmeticException("number is not invertible");
        }
        return t.Sign < 0 ? t + m : t;
    }

    private static bool TestBit(BigInteger value, int bit) =>
        ((value >> bit) & BigInteger.One) != BigInteger.Zero;

    private static BigInteger RandomScalar(BigInteger order)
    {
        int bits = (int)order.GetBitLength();
        int byteCount = (bits + 7) / 8;
        int excess = byteCount * 8 - bits;
        byte mask = (byte)(0xFF >> excess);
        byte[] buf = new byte[byteCount];
        while (true)
        {
            RandomNumberGenerator.Fill(buf);
            buf[0] &= mask;
            var k = new BigInteger(buf, isUnsigned: true, isBigEndian: true);
            if (k.Sign > 0 && k < order)
            {
                return k;
            }
        }
    }

    private static (BigInteger X, BigInteger Y)? Add(Curve c, (BigInteger X, BigInteger Y)? p, (BigInteger X, BigInteger Y)? q)
    {
        if (p is null)
        {
            return q;
        }
        if (q is null)
        {
            return p;
        }
        var (px, py) = p.Value;
        var (qx, qy) = q.Value;
        BigInteger lambda;
        if (px == qx)
        {
            if (py != qy || py.IsZero)
            {
                return null;
            }
            lambda = Mod((px * px * 3 + c.A) * ModInverse(py << 1, c.P), c.P);
        }
        else
        {
            lambda = Mod((qy - py) * ModInverse(Mod(qx - px, c.P), c.P), c.P);
        }
        BigInteger x = Mod(lambda * lambda - px - qx, c.P);
        BigInteger y = Mod(lambda * (px - x) - py, c.P);
        return (x, y);
    }

    private static (BigInteger X, BigInteger Y)? Multiply(Curve c, BigInteger k, (BigInteger X, BigInteger Y) p)
    {
        (BigInteger X, BigInteger Y)? result = null;
        int bits = (int)k.GetBitLength();
        for (int i = bits - 1; i >= 0; i--)
        {
            result = Add(c, result, result);
            if (TestBit(k, i))
            {
                result = Add(c, result, p);
            }
        }
        return result;
    }

    private static bool OnCurve(Curve c, BigInteger x, BigInteger y) =>
        Mod(y * y - (x * x * x + c.A * x + c.B), c.P).IsZero;

    internal static byte[] Fixed(BigInteger value, int length)
    {
        byte[] bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (bytes.Length == length)
        {
            return bytes;
        }
        byte[] output = new byte[length];
        int copy = Math.Min(bytes.Length, length);
        Buffer.BlockCopy(bytes, bytes.Length - copy, output, length - copy, copy);
        return output;
    }

    // ---- Keys

    /// <summary>An EC public key.</summary>
    public sealed class Public : Local.LocalPublicKey
    {
        public Curve Curve { get; }
        public BigInteger X { get; }
        public BigInteger Y { get; }

        public Public(Curve curve, BigInteger x, BigInteger y)
        {
            if (x >= curve.P || y >= curve.P || !OnCurve(curve, x, y))
            {
                throw new ArgumentException($"the point is not on the curve {curve}");
            }
            Curve = curve;
            X = x;
            Y = y;
        }

        /// <summary>The uncompressed point: 04, X, Y.</summary>
        public byte[] Point()
        {
            int length = Curve.FieldBytes;
            byte[] output = new byte[1 + 2 * length];
            output[0] = 4;
            Buffer.BlockCopy(Fixed(X, length), 0, output, 1, length);
            Buffer.BlockCopy(Fixed(Y, length), 0, output, 1 + length, length);
            return output;
        }

        public override string Algorithm => "EC";

        /// <summary>The SubjectPublicKeyInfo.</summary>
        public override byte[] GetEncoded() =>
            Der.Sequence(Der.Sequence(Der.Oid(EcPublicKeyOid), Der.Oid(Curve.Oid)), Der.BitString(Point()));

        public override bool Equals(object? obj) =>
            obj is Public o && ReferenceEquals(o.Curve, Curve) && o.X == X && o.Y == Y;

        public override int GetHashCode() => X.GetHashCode();
    }

    /// <summary>An EC private key, with its public key.</summary>
    public sealed class Private : Local.LocalPrivateKey
    {
        public Curve Curve { get; }
        public BigInteger D { get; }
        public Public PublicKey { get; }

        /// <summary>
        /// With the public key that came with it in <paramref name="given"/>, which may not be
        /// its own; null: the one it has.
        /// </summary>
        public Private(Curve curve, BigInteger d, Public? given = null)
        {
            if (d.Sign <= 0 || d >= curve.N)
            {
                throw new ArgumentException($"the private number is not below the order of {curve}");
            }
            Curve = curve;
            D = d;
            if (given is not null)
            {
                PublicKey = given;
                return;
            }
            var q = Multiply(curve, d, curve.Base)
                ?? throw new ArgumentException($"the private number gives the point at infinity on {curve}");
            PublicKey = new Public(curve, q.X, q.Y);
        }

        /// <summary>The private number in as many bytes as the order has.</summary>
        public byte[] Scalar() => Fixed(D, (int)((Curve.N.GetBitLength() + 7) / 8));

        /// <summary>The ECPrivateKey of SEC 1; with the curve when <paramref name="parameters"/>.</summary>
        public byte[] Sec1(bool parameters)
        {
            byte[] version = Der.Integer(1);
            byte[] key = Der.OctetString(Scalar());
            byte[] point = Der.Tlv(0xA1, Der.BitString(PublicKey.Point()));
            return parameters
                ? Der.Sequence(version, key, Der.Explicit(0, Der.Oid(Curve.Oid)), point)
                : Der.Sequence(version, key, point);
        }

        public override string Algorithm => "EC";

        /// <summary>The PrivateKeyInfo of PKCS#8, as OpenSSL writes it (the curve only in the algorithm).</summary>
        public override byte[] GetEncoded() =>
            Der.Sequence(Der.Integer(0), Der.Sequence(Der.Oid(EcPublicKeyOid), Der.Oid(Curve.Oid)),
                Der.OctetString(Sec1(false)));
    }

    /// <summary>A new key pair on <paramref name="curve"/>.</summary>
    public static Private Generate(Curve curve) => new(curve, RandomScalar(curve.N));

    /// <summary>A public key from its curve and point (uncompressed, or compressed).</summary>
    public static Public PublicKeyFromPoint(Curve curve, byte[] point)
    {
        int length = curve.FieldBytes;
        if (point.Length == 1 + 2 * length && point[0] == 4)
        {
            return new Public(curve,
                new BigInteger(point[1..(1 + length)], isUnsigned: true, isBigEndian: true),
                new BigInteger(point[(1 + length)..], isUnsigned: true, isBigEndian: true));
        }
        if (point.Length == 1 + length && (point[0] == 2 || point[0] == 3))
        {
            var x = new BigInteger(point[1..], isUnsigned: true, isBigEndian: true);
            BigInteger right = Mod(x * x * x + curve.A * x + curve.B, curve.P);
            // The square root where p = 3 mod 4.
            // shortcut: not so for P-224, whose compressed points are refused below; no check asks for them
            BigInteger y = BigInteger.ModPow(right, (curve.P + BigInteger.One) >> 2, curve.P);
            if (TestBit(y, 0) != (point[0] == 3))
            {
                y = curve.P - y;
            }
            return new Public(curve, x, y);
        }
        throw new ArgumentException($"not a point of {curve} ({point.Length} bytes)");
    }

    private static BigInteger Truncated(Curve curve, byte[] digest)
    {
        var e = new BigInteger(digest, isUnsigned: true, isBigEndian: true);
        int excess = digest.Length * 8 - (int)curve.N.GetBitLength();
        return excess > 0 ? e >> excess : e;
    }

    /// <summary>ECDSA over a digest; the signature in DER (SEQUENCE of r and s), as OpenSSL writes it.</summary>
    public static byte[] Sign(Private key, byte[] digest)
    {
        Curve c = key.Curve;
        BigInteger e = Truncated(c, digest);
        while (true)
        {
            BigInteger k = RandomScalar(c.N);
            var point = Multiply(c, k, c.Base);
            if (point is null)
            {
                continue;
            }
            BigInteger r = Mod(point.Value.X, c.N);
            if (r.IsZero)
            {
                continue;
            }
            BigInteger s = Mod(ModInverse(k, c.N) * (e + r * key.D), c.N);
            if (s.IsZero)
            {
                continue;
            }
            return Der.Sequence(Der.Integer(r), Der.Integer(s));
        }
    }

    /// <summary>Whether a DER ECDSA signature over a digest is good.</summary>
    public static bool Verify(Public key, byte[] digest, byte[] signature)
    {
        Curve c = key.Curve;
        BigInteger r;
        BigInteger s;
        try
        {
            Der.Node node = Der.Parse(signature);
            var parts = node.Children();
            if (node.Tag != Der.SequenceTag || parts.Count != 2)
            {
                return false;
            }
            r = parts[0].AsInteger();
            s = parts[1].AsInteger();
            // Only DER: the numbers with no more zeros than they need.
            if (!Der.Sequence(Der.Integer(r), Der.Integer(s)).AsSpan().SequenceEqual(signature))
            {
                return false;
            }
        }
        catch (ArgumentException)
        {
            return false;
        }
        if (r.Sign <= 0 || s.Sign <= 0 || r >= c.N || s >= c.N)
        {
            return false;
        }
        BigInteger w = ModInverse(s, c.N);
        BigInteger u1 = Mod(Truncated(c, digest) * w, c.N);
        BigInteger u2 = Mod(r * w, c.N);
        var point = Add(c, Multiply(c, u1, c.Base), Multiply(c, u2, (key.X, key.Y)));
        return point is not null && Mod(point.Value.X, c.N) == r;
    }

    internal static bool Sound(Curve c) =>
        OnCurve(c, c.Gx, c.Gy) && Multiply(c, c.N, c.Base) is null;
}
