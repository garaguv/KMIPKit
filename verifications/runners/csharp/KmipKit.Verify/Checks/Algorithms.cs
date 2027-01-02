#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Numerics;
using System.Text;
using KmipKit;
using KmipKit.Spec;
using KmipKit.Vendors;
using KmipAttributes = KmipKit.Attributes;

namespace KmipKit.Verify.Checks;

/// <summary>
/// The checks of verifications/runners/rust/src/checks/algorithms.rs: key generation,
/// key pairs, encryption, signatures, MACs, hashes, key derivation and key wrapping.
/// </summary>
public static class Algorithms
{
    private const uint SignUsage = CryptographicUsageMask.Sign;
    private const uint VerifyUsage = CryptographicUsageMask.Verify;
    private static readonly byte[] NoBytes = Array.Empty<byte>();

    public static void Run(Session s)
    {
        KeyGeneration(s);
        KeyPairs(s);
        SymmetricEncryption(s);
        AsymmetricEncryption(s);
        Signatures(s);
        Macs(s);
        Hashes(s);
        Derivations(s);
        Wrapping(s);
    }

    // ---- Small helpers

    private static bool Same(byte[]? a, byte[]? b)
    {
        if (a is null || b is null)
        {
            return a is null && b is null;
        }
        return a.AsSpan().SequenceEqual(b);
    }

    private static byte[] Slice(byte[] bytes, int from, int length) => bytes[from..(from + length)];

    private static string ValidityText(uint indicator) => indicator switch
    {
        0 => "None",
        ValidityIndicator.Valid => "Some(Valid)",
        ValidityIndicator.Invalid => "Some(Invalid)",
        ValidityIndicator.Unknown => "Some(Unknown)",
        _ => $"Some(Unknown(0x{indicator:x8}))",
    };

    private static void InvalidOrRefused(Session s, Func<uint> request, string what)
    {
        uint indicator;
        try
        {
            indicator = request();
        }
        catch (Fail f)
        {
            if (!f.WasRefused)
            {
                throw;
            }
            s.Note($"{what} is refused with {f.RefusalReason} instead of answered Invalid");
            return;
        }
        Session.Ensure(indicator == ValidityIndicator.Invalid, () => $"{what} gives {ValidityText(indicator)}");
    }

    // ---- Create

    private sealed record GeneratedKey(string Row, uint Algorithm, int Bits, uint Usage);

    private static readonly GeneratedKey[] GeneratedKeys = [
        new GeneratedKey("AES-128", CryptographicAlgorithm.Aes, 128, Kit.CipherUsage),
        new GeneratedKey("AES-192", CryptographicAlgorithm.Aes, 192, Kit.CipherUsage),
        new GeneratedKey("AES-256", CryptographicAlgorithm.Aes, 256, Kit.CipherUsage),
        new GeneratedKey("AES-512 (for XTS)", CryptographicAlgorithm.Aes, 512, Kit.CipherUsage),
        new GeneratedKey("ChaCha20-256", CryptographicAlgorithm.ChaCha20, 256, Kit.CipherUsage),
        new GeneratedKey("ChaCha20-Poly1305-256", CryptographicAlgorithm.ChaCha20Poly1305, 256, Kit.CipherUsage),
        new GeneratedKey("HMAC-SHA1", CryptographicAlgorithm.HmacSha1, 160, Kit.MacUsage),
        new GeneratedKey("HMAC-SHA224", CryptographicAlgorithm.HmacSha224, 224, Kit.MacUsage),
        new GeneratedKey("HMAC-SHA256", CryptographicAlgorithm.HmacSha256, 256, Kit.MacUsage),
        new GeneratedKey("HMAC-SHA384", CryptographicAlgorithm.HmacSha384, 384, Kit.MacUsage),
        new GeneratedKey("HMAC-SHA512", CryptographicAlgorithm.HmacSha512, 512, Kit.MacUsage),
        new GeneratedKey("HMAC-SHA3-256", CryptographicAlgorithm.HmacSha3_256, 256, Kit.MacUsage),
        new GeneratedKey("HMAC-SHA3-512", CryptographicAlgorithm.HmacSha3_512, 512, Kit.MacUsage),
        new GeneratedKey("3DES-168", CryptographicAlgorithm.TripleDes, 168, Kit.CipherUsage),
        new GeneratedKey("Camellia-256", CryptographicAlgorithm.Camellia, 256, Kit.CipherUsage),
        new GeneratedKey("ARIA-256", CryptographicAlgorithm.Aria, 256, Kit.CipherUsage),
        new GeneratedKey("SM4-128", CryptographicAlgorithm.Sm4, 128, Kit.CipherUsage),
        new GeneratedKey("Twofish-256", CryptographicAlgorithm.Twofish, 256, Kit.CipherUsage),
    ];

    private static void CreateAndGet(Session s, GeneratedKey wanted)
    {
        KmipAttributes attributes = new KmipAttributes()
            .AddEnumeration(Tag.CryptographicAlgorithm, wanted.Algorithm)
            .AddInteger(Tag.CryptographicLength, wanted.Bits)
            .AddMask(Tag.CryptographicUsageMask, wanted.Usage).AddName(s.Name());
        string id = Kit.TextOf(s.Go("Create", new CreateRequest()
            .WithObjectType(ObjectType.SymmetricKey).WithAttributes(attributes)).UniqueIdentifier)!;
        s.Track(id);

        byte[] key = Kit.GetBytes(s, id);
        Session.Ensure(Kit.KeyBits(wanted.Algorithm, key.Length) == wanted.Bits,
            () => $"the key has {key.Length * 8} bits");
        IReadOnlyList<Item> found = Kit.GetAttributes(s, id, Tag.CryptographicAlgorithm, Tag.CryptographicLength);
        Item algorithm = Item.Enumeration(Tag.CryptographicAlgorithm, wanted.Algorithm);
        Item length = Item.Integer(Tag.CryptographicLength, wanted.Bits);
        Session.Ensure(Kit.ItemsContain(found, algorithm) && Kit.ItemsContain(found, length),
            () => $"the attributes are {Kit.ItemsLine(found)}");
    }

    private static void KeyGeneration(Session s)
    {
        foreach (GeneratedKey key in GeneratedKeys)
        {
            GeneratedKey k = key;
            string sent = $"Create (Symmetric Key, {Kit.EnumName(Tag.CryptographicAlgorithm, k.Algorithm)}, "
                + $"{k.Bits}); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length)";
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
            s.Check(Area.KeyGeneration, k.Row, "Create and Get", sent, x => CreateAndGet(x, k));
        }
    }

    // ---- Create Key Pair

    private enum PairKind
    {
        Rsa,
        Ec,
        Other,
        Dsa,
        Dh,

        /// <summary>An algorithm .NET may not have: Expected is the bytes of the key, after <see cref="SpkiStart"/>.</summary>
        Spki,
    }

    /// <summary>
    /// How the SubjectPublicKeyInfo of an algorithm of FIPS 203, 204 or 205
    /// starts, up to the key, with the object identifier NIST gives it.
    /// </summary>
    internal static byte[] SpkiStart(uint algorithm) => Convert.FromHexString(algorithm switch
    {
        CryptographicAlgorithm.MlKem512 => "30820332300B06096086480165030404010382032100",
        CryptographicAlgorithm.MlKem768 => "308204B2300B0609608648016503040402038204A100",
        CryptographicAlgorithm.MlKem1024 => "30820632300B06096086480165030404030382062100",
        CryptographicAlgorithm.MlDsa44 => "30820532300B06096086480165030403110382052100",
        CryptographicAlgorithm.MlDsa65 => "308207B2300B0609608648016503040312038207A100",
        CryptographicAlgorithm.MlDsa87 => "30820A32300B060960864801650304031303820A2100",
        CryptographicAlgorithm.SlhDsaSha2_128s => "3030300B0609608648016503040314032100",
        _ => throw new InvalidOperationException($"no SubjectPublicKeyInfo of algorithm {algorithm}"),
    });

    /// <summary>
    /// The SubjectPublicKeyInfo of a public key that came as its bytes: one of RFC 8410 by the
    /// algorithm its key block says, since one of SLH-DSA has as many, and a post-quantum one by
    /// how many there are.
    /// </summary>
    internal static byte[] PublicKeyInfo(uint algorithm, byte[] raw)
    {
        string? edwards = (algorithm, raw.Length) switch
        {
            (CryptographicAlgorithm.Ed25519, 32) => "302A300506032B6570032100",
            (CryptographicAlgorithm.Ed448, 57) => "3043300506032B6571033A00",
            (CryptographicAlgorithm.Ecdh, 32) => "302A300506032B656E032100",
            (CryptographicAlgorithm.Ecdh, 56) => "3042300506032B656F033900",
            _ => null,
        };
        if (edwards is not null)
        {
            return [.. Convert.FromHexString(edwards), .. raw];
        }
        KeyPairCase known = Array.Find(KeyPairCases, one => one.Kind == PairKind.Spki && one.Expected == raw.Length)
            ?? throw Fail.Wrong($"the public key came as {raw.Length} bytes, of no known algorithm");
        return [.. SpkiStart(known.Algorithm), .. raw];
    }

    private const int EvpPkeyRsa = 6;
    private const int EvpPkeyDh = 28;
    private const int EvpPkeyDsa = 116;
    private const int EvpPkeyDhx = 920;
    private const int EvpPkeyEc = 408;
    private const int EvpPkeyX25519 = 1034;
    private const int EvpPkeyX448 = 1035;
    private const int EvpPkeyEd25519 = 1087;
    private const int EvpPkeyEd448 = 1088;
    private const int NidPrime192v1 = 409;
    private const int NidSecp224r1 = 713;
    private const int NidPrime256v1 = 415;
    private const int NidSecp384r1 = 715;
    private const int NidSecp521r1 = 716;
    private const int NidSecp256k1 = 714;
    private const int NidBrainpoolP256r1 = 927;

    private static int KeyType(string oid) => oid switch
    {
        "1.2.840.113549.1.1.1" => EvpPkeyRsa,
        "1.2.840.113549.1.1.10" => 912,
        "1.2.840.10040.4.1" => EvpPkeyDsa,
        "1.2.840.113549.1.3.1" => EvpPkeyDh,
        "1.2.840.10046.2.1" => EvpPkeyDhx,
        Ec.EcPublicKeyOid => EvpPkeyEc,
        "1.3.101.110" => EvpPkeyX25519,
        "1.3.101.111" => EvpPkeyX448,
        "1.3.101.112" => EvpPkeyEd25519,
        "1.3.101.113" => EvpPkeyEd448,
        _ => 0,
    };

    private static int CurveNid(string oid) => oid switch
    {
        "1.2.840.10045.3.1.1" => NidPrime192v1,
        "1.3.132.0.33" => NidSecp224r1,
        "1.2.840.10045.3.1.7" => NidPrime256v1,
        "1.3.132.0.34" => NidSecp384r1,
        "1.3.132.0.35" => NidSecp521r1,
        "1.3.132.0.10" => NidSecp256k1,
        "1.3.36.3.3.2.8.1.1.7" => NidBrainpoolP256r1,
        _ => 0,
    };

    private readonly record struct Spki(int Type, int Bits, int Curve);

    /// <summary>
    /// Reads a SubjectPublicKeyInfo, the key inside included, as far as the
    /// checks look into it.
    /// </summary>
    private static Spki ReadSpki(byte[] der)
    {
        Der.Node spki = Der.Parse(der);
        List<Der.Node> parts = spki.Children();
        if (spki.Tag != Der.SequenceTag || parts.Count != 2 || parts[0].Tag != Der.SequenceTag
            || parts[1].Tag != Der.BitStringTag)
        {
            throw new ArgumentException("not a SubjectPublicKeyInfo");
        }
        List<Der.Node> algorithm = parts[0].Children();
        string oid = algorithm[0].AsOid();
        int type = KeyType(oid);
        switch (type)
        {
            case EvpPkeyRsa:
            {
                List<Der.Node> numbers = parts[1].Inner().Children();
                if (numbers.Count != 2)
                {
                    throw new ArgumentException("not an RSA public key");
                }
                Positive(numbers[1]);
                return new Spki(type, (int)Positive(numbers[0]).GetBitLength(), 0);
            }
            case EvpPkeyDsa or EvpPkeyDh or EvpPkeyDhx:
            {
                // The parameters start with p, whatever comes after.
                BigInteger p = Positive(algorithm[1].Children()[0]);
                if (Positive(parts[1].Inner()) >= p)
                {
                    throw new ArgumentException("the public number is not below p");
                }
                return new Spki(type, (int)p.GetBitLength(), 0);
            }
            case EvpPkeyEc:
            {
                string curve = algorithm[1].AsOid();
                Ec.Curve known = Ec.Curve.OfOid(curve) ?? throw new ArgumentException($"a key on the curve {curve}");
                Ec.PublicKeyFromPoint(known, parts[1].Bits());
                return new Spki(type, (int)known.N.GetBitLength(), CurveNid(curve));
            }
            case EvpPkeyX25519 or EvpPkeyX448 or EvpPkeyEd25519 or EvpPkeyEd448:
            {
                int length = type == EvpPkeyX448 ? 56 : type == EvpPkeyEd448 ? 57 : 32;
                if (parts[1].Bits().Length != length)
                {
                    throw new ArgumentException($"a key of {parts[1].Bits().Length} bytes");
                }
                return new Spki(type, 0, 0);
            }
            default:
                throw new ArgumentException($"a public key of the algorithm {oid}");
        }
    }

    private static BigInteger Positive(Der.Node number)
    {
        BigInteger value = number.AsInteger();
        return value.Sign > 0 ? value : throw new ArgumentException("a number that is not positive");
    }

    private static string KeyTypeText(int type) => $"Id({type})";
    private static string CurveText(int nid) => nid == 0 ? "None" : $"Some(Nid({nid}))";

    private sealed record KeyPairCase(string Row, string Variant, uint Algorithm, bool ByValue, int Bits, uint Curve,
        PairKind Kind, int Expected);

    private const string ByValue = "by the KMIP 3.0 value, in this version's message";

    private static readonly KeyPairCase[] KeyPairCases = [
        new KeyPairCase("RSA-1024", "RSA", CryptographicAlgorithm.Rsa, false, 1024, 0, PairKind.Rsa, 1024),
        new KeyPairCase("RSA-2048", "RSA", CryptographicAlgorithm.Rsa, false, 2048, 0, PairKind.Rsa, 2048),
        new KeyPairCase("RSA-3072", "RSA", CryptographicAlgorithm.Rsa, false, 3072, 0, PairKind.Rsa, 3072),
        new KeyPairCase("RSA-4096", "RSA", CryptographicAlgorithm.Rsa, false, 4096, 0, PairKind.Rsa, 4096),
        new KeyPairCase("EC P-192", "EC", CryptographicAlgorithm.Ec, false, 192, RecommendedCurve.P192, PairKind.Ec,
            NidPrime192v1),
        new KeyPairCase("EC P-224", "EC", CryptographicAlgorithm.Ec, false, 224, RecommendedCurve.P224, PairKind.Ec,
            NidSecp224r1),
        new KeyPairCase("EC P-256", "EC", CryptographicAlgorithm.Ec, false, 256, RecommendedCurve.P256, PairKind.Ec,
            NidPrime256v1),
        new KeyPairCase("EC P-256", "ECDSA", CryptographicAlgorithm.Ecdsa, false, 256, RecommendedCurve.P256,
            PairKind.Ec, NidPrime256v1),
        new KeyPairCase("EC P-256", "ECDH", CryptographicAlgorithm.Ecdh, false, 256, RecommendedCurve.P256,
            PairKind.Ec, NidPrime256v1),
        new KeyPairCase("EC P-256", "EC, the curve implied by the length", CryptographicAlgorithm.Ec, false, 256, 0,
            PairKind.Ec, NidPrime256v1),
        new KeyPairCase("EC P-384", "EC", CryptographicAlgorithm.Ec, false, 384, RecommendedCurve.P384, PairKind.Ec,
            NidSecp384r1),
        new KeyPairCase("EC P-521", "EC", CryptographicAlgorithm.Ec, false, 521, RecommendedCurve.P521, PairKind.Ec,
            NidSecp521r1),
        new KeyPairCase("EC secp256k1", "EC", CryptographicAlgorithm.Ec, false, 256, RecommendedCurve.Secp256k1,
            PairKind.Ec, NidSecp256k1),
        new KeyPairCase("EC brainpoolP256r1", "EC", CryptographicAlgorithm.Ec, false, 256,
            RecommendedCurve.Brainpoolp256r1, PairKind.Ec, NidBrainpoolP256r1),
        new KeyPairCase("X25519", "ECDH with CURVE25519", CryptographicAlgorithm.Ecdh, false, 256,
            RecommendedCurve.Curve25519, PairKind.Other, EvpPkeyX25519),
        new KeyPairCase("X25519", "EC with CURVE25519", CryptographicAlgorithm.Ec, false, 256,
            RecommendedCurve.Curve25519, PairKind.Other, EvpPkeyX25519),
        new KeyPairCase("X448", "ECDH with CURVE448", CryptographicAlgorithm.Ecdh, false, 448,
            RecommendedCurve.Curve448, PairKind.Other, EvpPkeyX448),
        new KeyPairCase("Ed25519", "Cryptographic Algorithm Ed25519", CryptographicAlgorithm.Ed25519, false, 256, 0,
            PairKind.Other, EvpPkeyEd25519),
        new KeyPairCase("Ed25519", "Cryptographic Algorithm Ed25519 with CURVE25519", CryptographicAlgorithm.Ed25519,
            false, 256, RecommendedCurve.Curve25519, PairKind.Other, EvpPkeyEd25519),
        new KeyPairCase("Ed448", "Cryptographic Algorithm Ed448", CryptographicAlgorithm.Ed448, false, 456, 0,
            PairKind.Other, EvpPkeyEd448),
        new KeyPairCase("DSA-2048", "DSA", CryptographicAlgorithm.Dsa, false, 2048, 0, PairKind.Dsa, 2048),
        new KeyPairCase("DH-2048", "DH", CryptographicAlgorithm.Dh, false, 2048, 0, PairKind.Dh, 2048),
        new KeyPairCase("ML-KEM-512", "by name", CryptographicAlgorithm.MlKem512, false, 0, 0, PairKind.Spki, 800),
        new KeyPairCase("ML-KEM-512", ByValue, CryptographicAlgorithm.MlKem512, true, 0, 0, PairKind.Spki, 800),
        new KeyPairCase("ML-KEM-768", "by name", CryptographicAlgorithm.MlKem768, false, 0, 0, PairKind.Spki, 1184),
        new KeyPairCase("ML-KEM-768", ByValue, CryptographicAlgorithm.MlKem768, true, 0, 0, PairKind.Spki, 1184),
        new KeyPairCase("ML-KEM-1024", "by name", CryptographicAlgorithm.MlKem1024, false, 0, 0, PairKind.Spki, 1568),
        new KeyPairCase("ML-KEM-1024", ByValue, CryptographicAlgorithm.MlKem1024, true, 0, 0, PairKind.Spki, 1568),
        new KeyPairCase("ML-DSA-44", "by name", CryptographicAlgorithm.MlDsa44, false, 0, 0, PairKind.Spki, 1312),
        new KeyPairCase("ML-DSA-44", ByValue, CryptographicAlgorithm.MlDsa44, true, 0, 0, PairKind.Spki, 1312),
        new KeyPairCase("ML-DSA-65", "by name", CryptographicAlgorithm.MlDsa65, false, 0, 0, PairKind.Spki, 1952),
        new KeyPairCase("ML-DSA-65", ByValue, CryptographicAlgorithm.MlDsa65, true, 0, 0, PairKind.Spki, 1952),
        new KeyPairCase("ML-DSA-87", "by name", CryptographicAlgorithm.MlDsa87, false, 0, 0, PairKind.Spki, 2592),
        new KeyPairCase("ML-DSA-87", ByValue, CryptographicAlgorithm.MlDsa87, true, 0, 0, PairKind.Spki, 2592),
        new KeyPairCase("SLH-DSA-SHA2-128s", "by name", CryptographicAlgorithm.SlhDsaSha2_128s, false, 0, 0,
            PairKind.Spki, 32),
        new KeyPairCase("SLH-DSA-SHA2-128s", ByValue, CryptographicAlgorithm.SlhDsaSha2_128s, true, 0, 0,
            PairKind.Spki, 32),
    ];

    private static void CreateKeyPair(Session s, KeyPairCase pair)
    {
        bool agreement = pair.Kind == PairKind.Other
            && (pair.Expected == EvpPkeyX25519 || pair.Expected == EvpPkeyX448);
        uint privateUsage = agreement ? CryptographicUsageMask.Decrypt : SignUsage;
        uint publicUsage = agreement ? CryptographicUsageMask.Encrypt : VerifyUsage;
        if (pair.Kind == PairKind.Dh)
        {
            privateUsage = CryptographicUsageMask.KeyAgreement;
            publicUsage = CryptographicUsageMask.KeyAgreement;
        }
        else if (pair.Algorithm is CryptographicAlgorithm.MlKem512 or CryptographicAlgorithm.MlKem768
            or CryptographicAlgorithm.MlKem1024)
        {
            privateUsage = Versions.KemPrivateUsage;
            publicUsage = Versions.KemPublicUsage;
        }
        Kit.Pair created = pair.ByValue
            ? Kit.CreateKeyPairByValue(s, pair.Algorithm, pair.Bits, pair.Curve, privateUsage, publicUsage)
            : Kit.CreateKeyPair(s, pair.Algorithm, pair.Bits, pair.Curve, privateUsage, publicUsage);
        Operations.ExpectLink(s, created.PrivateId, LinkType.PublicKeyLink, created.PublicId);
        Operations.ExpectLink(s, created.PublicId, LinkType.PrivateKeyLink, created.PrivateId);
        byte[] der = Kit.PublicKeyInfo(s, created.PublicId);
        if (pair.Kind == PairKind.Spki)
        {
            byte[] start = SpkiStart(pair.Algorithm);
            Session.Ensure(der.Length == start.Length + pair.Expected && der.AsSpan().StartsWith(start),
                () => $"the public key is not a SubjectPublicKeyInfo of {pair.Row}: {Kit.Hex(der)}");
            return;
        }
        Spki key;
        try
        {
            key = ReadSpki(der);
        }
        catch (Exception e) when (e is ArgumentException or ArgumentOutOfRangeException or IndexOutOfRangeException)
        {
            throw Fail.Wrong($"OpenSSL cannot read the public key: {e.Message}");
        }
        switch (pair.Kind)
        {
            case PairKind.Rsa:
                Session.Ensure(key.Type == EvpPkeyRsa && key.Bits == pair.Expected,
                    () => $"the public key is {KeyTypeText(key.Type)} of {key.Bits} bits");
                break;
            case PairKind.Ec:
                Session.Ensure(key.Curve == pair.Expected,
                    () => $"the public key is {KeyTypeText(key.Type)} on {CurveText(key.Curve)}");
                break;
            case PairKind.Other:
                Session.Ensure(key.Type == pair.Expected,
                    () => $"the public key is {KeyTypeText(key.Type)}, expected {KeyTypeText(pair.Expected)}");
                break;
            case PairKind.Dsa:
                Session.Ensure(key.Type == EvpPkeyDsa && key.Bits == pair.Expected,
                    () => $"the public key is {KeyTypeText(key.Type)} of {key.Bits} bits");
                break;
            case PairKind.Dh:
                Session.Ensure(key.Type is EvpPkeyDh or EvpPkeyDhx && key.Bits == pair.Expected,
                    () => $"the public key is {KeyTypeText(key.Type)} of {key.Bits} bits");
                break;
        }
    }

    private static string Value(uint tag, uint value) => Kit.EnumName(tag, value);

    private static void KeyPairs(Session s)
    {
        foreach (KeyPairCase pair in KeyPairCases)
        {
            KeyPairCase p = pair;
            string algorithm = p.ByValue ? string.Format(CultureInfo.InvariantCulture, "0x{0:X8}", p.Algorithm)
                : Value(Tag.CryptographicAlgorithm, p.Algorithm);
            var sent = new StringBuilder($"Create Key Pair (Cryptographic Algorithm {algorithm}");
            if (p.Bits != 0)
            {
                sent.Append(", Cryptographic Length ").Append(p.Bits);
            }
            if (p.Curve != 0)
            {
                sent.Append(", Recommended Curve ").Append(Value(Tag.RecommendedCurve, p.Curve));
            }
            sent.Append("); Get the public key (PKCS#8); Get Attributes (Link)");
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
            s.Check(Area.KeyPair, p.Row, p.Variant, sent.ToString(), x => CreateKeyPair(x, p));
        }
    }

    // ---- Encrypt and Decrypt

    private sealed record Symmetric(string Row, string Variant, uint KeyAlgorithm, int KeyBytes, uint Algorithm,
        uint Mode, uint Padding, int IvBytes, int PlaintextBytes, Local.Ciphers? LocalCipher, bool Pads, bool Aead,
        Area Area = Area.Encryption)
    {
        public Item Parameters() => Kit.Mode(Algorithm, Mode, Padding);
    }

    private const uint AesAlg = CryptographicAlgorithm.Aes;

    private static readonly Symmetric[] SymmetricCases = [
        new Symmetric("AES-GCM", "AES-128", AesAlg, 16, AesAlg, BlockCipherMode.Gcm, 0, 12, 45, Local.Ciphers.Aes128Gcm,
            false, true),
        new Symmetric("AES-GCM", "AES-192", AesAlg, 24, AesAlg, BlockCipherMode.Gcm, 0, 12, 45, Local.Ciphers.Aes192Gcm,
            false, true),
        new Symmetric("AES-GCM", "AES-256", AesAlg, 32, AesAlg, BlockCipherMode.Gcm, 0, 12, 45, Local.Ciphers.Aes256Gcm,
            false, true),
        new Symmetric("AES-CBC (PKCS#5 padding)", "AES-256", AesAlg, 32, AesAlg, BlockCipherMode.Cbc, PaddingMethod.Pkcs5,
            16, 45, Local.Ciphers.Aes256Cbc, true, false),
        new Symmetric("AES-CBC (PKCS#5 padding)", "AES-128", AesAlg, 16, AesAlg, BlockCipherMode.Cbc, PaddingMethod.Pkcs5,
            16, 45, Local.Ciphers.Aes128Cbc, true, false),
        new Symmetric("AES-CBC (no padding)", "AES-256, Padding Method None", AesAlg, 32, AesAlg, BlockCipherMode.Cbc,
            PaddingMethod.None, 16, 48, Local.Ciphers.Aes256Cbc, false, false),
        new Symmetric("AES-CBC (PKCS#5 padding)",
            "AES-256, no Padding Method: the server pads (the standard gives no default)", AesAlg, 32, AesAlg,
            BlockCipherMode.Cbc, 0, 16, 48, Local.Ciphers.Aes256Cbc, true, false),
        new Symmetric("AES-ECB", "AES-256, Padding Method None", AesAlg, 32, AesAlg, BlockCipherMode.Ecb, PaddingMethod.None,
            0, 48, Local.Ciphers.Aes256Ecb, false, false),
        new Symmetric("AES-ECB", "AES-256, PKCS5", AesAlg, 32, AesAlg, BlockCipherMode.Ecb, PaddingMethod.Pkcs5, 0, 45,
            Local.Ciphers.Aes256Ecb, true, false),
        new Symmetric("AES-CTR", "AES-256", AesAlg, 32, AesAlg, BlockCipherMode.Ctr, 0, 16, 45, Local.Ciphers.Aes256Ctr,
            false, false),
        new Symmetric("AES-CFB", "AES-256", AesAlg, 32, AesAlg, BlockCipherMode.Cfb, 0, 16, 45, Local.Ciphers.Aes256Cfb128,
            false, false),
        new Symmetric("AES-OFB", "AES-256", AesAlg, 32, AesAlg, BlockCipherMode.Ofb, 0, 16, 45, Local.Ciphers.Aes256Ofb,
            false, false),
        new Symmetric("AES-CCM", "AES-256", AesAlg, 32, AesAlg, BlockCipherMode.Ccm, 0, 12, 45, Local.Ciphers.Aes256Ccm,
            false, true),
        new Symmetric("AES-XTS", "a 512-bit key", AesAlg, 64, AesAlg, BlockCipherMode.Xts, 0, 16, 48,
            Local.Ciphers.Aes256Xts, false, false),
        new Symmetric("AES-XTS", "a 256-bit key", AesAlg, 32, AesAlg, BlockCipherMode.Xts, 0, 16, 48,
            Local.Ciphers.Aes128Xts, false, false),
        // KMIP has no Block Cipher Mode for GCM-SIV.
        new Symmetric("AES-GCM-SIV", "AES-256, Cosmian's Block Cipher Mode 0x80000002", AesAlg, 32, AesAlg,
            Cosmian.BlockCipherMode.GcmSiv, 0, 12, 45, null, false, true, Area.VendorCosmian),
        new Symmetric("AES Key Wrap (RFC 3394) as a mode of Encrypt", "AES-256", AesAlg, 32, AesAlg,
            BlockCipherMode.NISTKeyWrap, 0, 0, 32, null, false, false),
        new Symmetric("AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt", "AES-256", AesAlg, 32, AesAlg,
            BlockCipherMode.AESKeyWrapPadding, 0, 0, 20, null, false, false),
        new Symmetric("ChaCha20-Poly1305", "a ChaCha20-Poly1305 key", CryptographicAlgorithm.ChaCha20Poly1305, 32,
            CryptographicAlgorithm.ChaCha20Poly1305, 0, 0, 12, 45, Local.Ciphers.ChaCha20Poly1305, false, true),
        new Symmetric("ChaCha20-Poly1305", "a ChaCha20 key, Cryptographic Algorithm ChaCha20Poly1305",
            CryptographicAlgorithm.ChaCha20, 32, CryptographicAlgorithm.ChaCha20Poly1305, 0, 0, 12, 45,
            Local.Ciphers.ChaCha20Poly1305, false, true),
        new Symmetric("ChaCha20", "a 12-byte nonce (RFC 8439)", CryptographicAlgorithm.ChaCha20, 32,
            CryptographicAlgorithm.ChaCha20, 0, 0, 12, 45, Local.Ciphers.ChaCha20, false, false),
        new Symmetric("ChaCha20", "an 8-byte nonce (the original ChaCha20)", CryptographicAlgorithm.ChaCha20, 32,
            CryptographicAlgorithm.ChaCha20, 0, 0, 8, 45, Local.Ciphers.ChaCha20, false, false),
        new Symmetric("3DES-CBC", "a 192-bit key, PKCS5", CryptographicAlgorithm.TripleDes, 24,
            CryptographicAlgorithm.TripleDes, BlockCipherMode.Cbc, PaddingMethod.Pkcs5, 8, 45, Local.Ciphers.DesEde3Cbc,
            true, false),
    ];

    /// <summary>
    /// What AES-256-GCM-SIV (RFC 8452) gives for the key, the nonce and the
    /// data of <see cref="SymmetricCipher"/>, computed with OpenSSL 3.5: .NET does
    /// not have it.
    /// </summary>
    private static readonly Local.Sealed GcmSiv = new(
        Convert.FromHexString("8ae923e8ee2f1245621155701770e4a8ea181d1c9284ff681b79cc159b6e1028f6c692e998898c38950770254e"),
        Convert.FromHexString("75db0fd5e1619d831e48ed14c7245d44"));

    private static void SymmetricCipher(Session s, Symmetric cipher)
    {
        byte[] material = Kit.Bytes(50, cipher.KeyBytes);
        string id = Kit.RegisterSymmetric(s, cipher.KeyAlgorithm, material, Kit.CipherUsage);
        byte[] plaintext = Kit.Bytes(51, cipher.PlaintextBytes);
        byte[] iv = Kit.Bytes(52, cipher.IvBytes);
        Item parameters = cipher.Parameters();

        EncryptRequest encrypt = new EncryptRequest().WithUniqueIdentifier(id).WithCryptographicParameters(parameters)
            .WithData(plaintext);
        if (iv.Length > 0)
        {
            encrypt.WithIvCounterNonce(iv);
        }
        EncryptResponse encrypted = s.Go("Encrypt", encrypt);
        if (encrypted.Data is null)
        {
            throw Fail.Wrong("no Data");
        }
        byte[] ciphertext = encrypted.Data;
        byte[]? tag = encrypted.AuthenticatedEncryptionTag;
        if (cipher.Aead)
        {
            Session.Ensure(tag is not null, "no Authenticated Encryption Tag in the response");
        }
        if (encrypted.IvCounterNonce is not null)
        {
            Session.Ensure(Same(encrypted.IvCounterNonce, iv),
                "the response has another IV/Counter/Nonce than the request");
        }

        // The server's ciphertext is the one computed here.
        byte[] expected;
        byte[]? expectedTag = null;
        if (cipher.LocalCipher is not null && cipher.Aead)
        {
            Local.Sealed sealedData = Local.Seal(cipher.LocalCipher.Value, material, iv, NoBytes, plaintext);
            expected = sealedData.Ciphertext;
            expectedTag = sealedData.Tag;
        }
        else if (cipher.LocalCipher is not null)
        {
            int counter = cipher.Row == "ChaCha20" ? 16 - iv.Length : 0;
            byte[]? localIv = null;
            if (counter + iv.Length > 0)
            {
                localIv = new byte[counter + iv.Length];
                Buffer.BlockCopy(iv, 0, localIv, counter, iv.Length);
            }
            expected = Local.Crypt(cipher.LocalCipher.Value, Local.Mode.Encrypt, material, localIv, plaintext, cipher.Pads);
        }
        else if (cipher.Mode == BlockCipherMode.NISTKeyWrap)
        {
            expected = Local.AesWrap(material, plaintext, false);
        }
        else if (cipher.Mode == BlockCipherMode.AESKeyWrapPadding)
        {
            expected = Local.AesWrap(material, plaintext, true);
        }
        else
        {
            expected = GcmSiv.Ciphertext;
            expectedTag = GcmSiv.Tag;
        }
        Session.Ensure(Same(ciphertext, expected), () => $"the ciphertext ({Kit.Hex(ciphertext)})"
            + $" is not the one OpenSSL computes ({Kit.Hex(expected)})");
        if (expectedTag is not null)
        {
            Session.Ensure(tag is not null && Same(tag, expectedTag), "the tag is not the one OpenSSL computes");
            tag = expectedTag;
        }

        // And the server decrypts it.
        DecryptRequest decrypt = new DecryptRequest().WithUniqueIdentifier(id).WithCryptographicParameters(parameters)
            .WithData(expected);
        if (iv.Length > 0)
        {
            decrypt.WithIvCounterNonce(iv);
        }
        if (tag is not null)
        {
            decrypt.WithAuthenticatedEncryptionTag(tag);
        }
        DecryptResponse decrypted = s.Go("Decrypt", decrypt);
        Session.Ensure(decrypted.Data is not null && Same(decrypted.Data, plaintext), "Decrypt returned other data");
    }

    private static void SymmetricEncryption(Session s)
    {
        foreach (Symmetric cipher in SymmetricCases)
        {
            Symmetric c = cipher;
            var sent = new StringBuilder();
            sent.Append("Register (").Append(Value(Tag.CryptographicAlgorithm, c.KeyAlgorithm))
                .Append(" key of ").Append(Kit.KeyBits(c.KeyAlgorithm, c.KeyBytes)).Append(" bits); Activate; Encrypt (");
            sent.Append("Cryptographic Algorithm ").Append(Value(Tag.CryptographicAlgorithm, c.Algorithm));
            if (c.Mode != 0)
            {
                sent.Append(", Block Cipher Mode ").Append(Value(Tag.BlockCipherMode, c.Mode));
            }
            if (c.Padding != 0)
            {
                sent.Append(", Padding Method ").Append(Value(Tag.PaddingMethod, c.Padding));
            }
            sent.Append(", IV/Counter/Nonce of ").Append(c.IvBytes).Append(" bytes, ")
                .Append(c.PlaintextBytes)
                .Append(" bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext");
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
            s.Check(c.Area, c.Row, c.Variant, sent.ToString(), x => SymmetricCipher(x, c));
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
        s.Check(Area.Encryption, "AES-GCM", "AES-256, without Tag Length",
            "Register (AES key of 256 bits); Activate; Encrypt (AES, GCM, IV/Counter/Nonce, Tag Length 16), which "
                + "must work; Encrypt (another IV/Counter/Nonce, no Tag Length): it is refused, or the ciphertext and the tag are "
                + "those OpenSSL computes",
            WithoutTagLength);
    }

    private static void WithoutTagLength(Session s)
    {
        byte[] material = Kit.Bytes(50, 32);
        string id = Kit.RegisterSymmetric(s, CryptographicAlgorithm.Aes, material, Kit.CipherUsage);
        byte[] plaintext = Kit.Bytes(51, 45);
        byte[] iv = Kit.Bytes(52, 12);
        (byte[] ciphertext, byte[] expected) = Local.Seal(Local.Ciphers.Aes256Gcm, material, iv, NoBytes, plaintext);
        EncryptResponse Encrypt(Item parameters) => s.Go("Encrypt", new EncryptRequest().WithUniqueIdentifier(id)
            .WithData(plaintext).WithCryptographicParameters(parameters).WithIvCounterNonce(iv));
        // Without this, a server that has no AES-GCM would pass.
        EncryptResponse whole = Encrypt(Kit.Mode(CryptographicAlgorithm.Aes, BlockCipherMode.Gcm, 0));
        Session.Ensure(whole.Data.AsSpan().SequenceEqual(ciphertext)
            && whole.AuthenticatedEncryptionTag.AsSpan().SequenceEqual(expected),
            "with a Tag Length, it is not what OpenSSL computes");
        // A key takes an IV only once (NIST SP 800-38D, 8), so this has another.
        iv = Kit.Bytes(53, 12);
        (ciphertext, expected) = Local.Seal(Local.Ciphers.Aes256Gcm, material, iv, NoBytes, plaintext);
        EncryptResponse encrypted;
        try
        {
            encrypted = Encrypt(new Kit.Parameters().Mode(BlockCipherMode.Gcm)
                .Algorithm(CryptographicAlgorithm.Aes).ToItem());
        }
        catch (Fail f) when (f.WasRefused)
        {
            s.Note($"refused with {f.RefusalReason}: KMIP 2.1 (4.16) says that it SHALL be provided");
            return;
        }
        byte[] tag = encrypted.AuthenticatedEncryptionTag ?? NoBytes;
        s.Note($"the server takes it, with a tag of {tag.Length} bytes");
        Session.Ensure(encrypted.Data.AsSpan().SequenceEqual(ciphertext),
            "the ciphertext is not the one OpenSSL computes");
        Session.Ensure(tag.Length >= 4 && expected.AsSpan().StartsWith(tag), "the tag is not the one OpenSSL computes");
    }

    private static void RoundTrip(Session s, string encryptionKey, string decryptionKey, Item? parameters)
    {
        byte[] plaintext = Kit.Bytes(53, 32);
        EncryptRequest encrypt = new EncryptRequest().WithUniqueIdentifier(encryptionKey).WithData(plaintext);
        if (parameters is not null)
        {
            encrypt.WithCryptographicParameters(parameters);
        }
        EncryptResponse encrypted = s.Go("Encrypt", encrypt);
        if (encrypted.Data is null)
        {
            throw Fail.Wrong("no Data");
        }
        byte[] ciphertext = encrypted.Data;
        Session.Ensure(!Same(ciphertext, plaintext), "the data came back as it was sent");
        byte[]? iv = encrypted.IvCounterNonce;
        byte[]? tag = encrypted.AuthenticatedEncryptionTag;
        s.Note($"{ciphertext.Length} bytes of ciphertext for 32 of plaintext; IV/Counter/Nonce "
            + (iv is null ? "absent" : $"{iv.Length} bytes") + ", tag "
            + (tag is null ? "absent" : $"{tag.Length} bytes"));

        DecryptRequest decrypt = new DecryptRequest().WithUniqueIdentifier(decryptionKey).WithData(ciphertext);
        if (parameters is not null)
        {
            decrypt.WithCryptographicParameters(parameters);
        }
        if (iv is not null)
        {
            decrypt.WithIvCounterNonce(iv);
        }
        if (tag is not null)
        {
            decrypt.WithAuthenticatedEncryptionTag(tag);
        }
        DecryptResponse decrypted = s.Go("Decrypt", decrypt);
        Session.Ensure(decrypted.Data is not null && Same(decrypted.Data, plaintext), "Decrypt returned other data");
    }

    private static Item RsaPadded(uint padding, uint hash) =>
        Kit.Padded(CryptographicAlgorithm.Rsa, padding, hash);

    private sealed record RsaEncryption(string Row, string Variant, Item Parameters, uint Hash);

    private static readonly RsaEncryption[] RsaEncryptionCases = [
        new RsaEncryption("RSA-OAEP", "Hashing Algorithm SHA-1", RsaPadded(PaddingMethod.Oaep, HashingAlgorithm.Sha1),
            HashingAlgorithm.Sha1),
        new RsaEncryption("RSA-OAEP", "Hashing Algorithm SHA-256", RsaPadded(PaddingMethod.Oaep, HashingAlgorithm.Sha256),
            HashingAlgorithm.Sha256),
        new RsaEncryption("RSA-OAEP", "Hashing Algorithm SHA-384", RsaPadded(PaddingMethod.Oaep, HashingAlgorithm.Sha384),
            HashingAlgorithm.Sha384),
        new RsaEncryption("RSA-OAEP", "Hashing Algorithm SHA-512", RsaPadded(PaddingMethod.Oaep, HashingAlgorithm.Sha512),
            HashingAlgorithm.Sha512),
        new RsaEncryption("RSA PKCS#1 v1.5", "Padding Method PKCS1 v1.5", RsaPadded(PaddingMethod.Pkcs1V1_5, 0), 0),
    ];

    /// <summary>The Cryptographic Parameters of a padding with SHA-256 and nothing of its mask.</summary>
    private static Item Maskless(uint padding)
    {
        Kit.Parameters parameters = new Kit.Parameters().Padding(padding).Hash(HashingAlgorithm.Sha256)
            .Algorithm(CryptographicAlgorithm.Rsa);
        return (padding == PaddingMethod.Pss ? parameters.SaltLength(32) : parameters).ToItem();
    }

    /// <summary>
    /// A check whose request leaves out the Mask Generator Hashing Algorithm, with SHA-256 for
    /// the message. The standard says two things of it: SHA-1 (KMIP 2.1, 4.16), and SHA-256 in
    /// the test case CS-AC-M-2. Either is right, and a note says which it is.
    /// </summary>
    private static void WithEitherMask(Session s, Action<uint> body)
    {
        uint hash = HashingAlgorithm.Sha1;
        try
        {
            body(hash);
        }
        catch (Fail f) when (f.Outcome.Kind == Outcome.OutcomeKind.Wrong)
        {
            hash = HashingAlgorithm.Sha256;
            body(hash);
        }
        s.Note("without a Mask Generator Hashing Algorithm this server takes " + Value(Tag.HashingAlgorithm, hash));
    }

    /// <summary>RSA between the server and OpenSSL, in the two directions; <paramref name="mask"/>: the hash of the mask (0: that of the message).</summary>
    private static void RsaEncryptBothWays(Session s, RsaEncryption scheme, uint mask = 0)
    {
        Kit.Pair pair = Objects.RegisterRsa(s);
        byte[] plaintext = Kit.Bytes(54, 32);
        EncryptResponse encrypted = s.Go("Encrypt", new EncryptRequest().WithUniqueIdentifier(pair.PublicId)
            .WithCryptographicParameters(scheme.Parameters).WithData(plaintext));
        if (encrypted.Data is null)
        {
            throw Fail.Wrong("no Data");
        }
        byte[]? opened;
        try
        {
            opened = Local.RsaDecrypt(Local.Rsa().Private, scheme.Hash, encrypted.Data, mask);
        }
        catch (Fail)
        {
            opened = null;
        }
        Session.Ensure(opened is not null && Same(opened, plaintext),
            "OpenSSL cannot decrypt what the server encrypted with these parameters");
        byte[] ciphertext = Local.RsaEncrypt(Local.Rsa().Public, scheme.Hash, plaintext, mask);
        DecryptResponse decrypted = s.Go("Decrypt", new DecryptRequest().WithUniqueIdentifier(pair.PrivateId)
            .WithCryptographicParameters(scheme.Parameters).WithData(ciphertext));
        Session.Ensure(decrypted.Data is not null && Same(decrypted.Data, plaintext), "Decrypt returned other data");
    }

    private static void RsaHybrid(Session s)
    {
        Kit.Pair pair = Objects.RegisterRsa(s);
        RoundTrip(s, pair.PublicId, pair.PrivateId, Kit.Padded(CryptographicAlgorithm.Aes, 0, 0));
    }

    private sealed record EncryptionPair(string Variant, uint Algorithm, uint Curve, int Bits);

    private static readonly EncryptionPair[] EciesPairs = [
        new EncryptionPair("P-256", CryptographicAlgorithm.Ec, RecommendedCurve.P256, 256),
        new EncryptionPair("P-384", CryptographicAlgorithm.Ec, RecommendedCurve.P384, 384),
        new EncryptionPair("P-521", CryptographicAlgorithm.Ec, RecommendedCurve.P521, 521),
    ];

    private static readonly EncryptionPair X25519Pair = new("an X25519 pair",
        CryptographicAlgorithm.Ecdh, RecommendedCurve.Curve25519, 256);

    private static void PairRoundTrip(Session s, EncryptionPair pair)
    {
        Kit.Pair keys = Kit.KeyPair(s, pair.Algorithm, pair.Bits, pair.Curve, CryptographicUsageMask.Decrypt,
            CryptographicUsageMask.Encrypt);
        RoundTrip(s, keys.PublicId, keys.PrivateId, null);
    }

    private static void AsymmetricEncryption(Session s)
    {
        foreach (RsaEncryption scheme in RsaEncryptionCases)
        {
            RsaEncryption sc = scheme;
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
            s.Check(Area.Encryption, sc.Row, sc.Variant,
                "Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; "
                    + "encrypt with OpenSSL and Decrypt with the private key",
                x => RsaEncryptBothWays(x, sc));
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
        s.Check(Area.Encryption, "RSA-OAEP", "SHA-256, without Mask Generator Hashing Algorithm",
            "The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or SHA-256",
            x => WithEitherMask(x, mask => RsaEncryptBothWays(x,
                new RsaEncryption("", "", Maskless(PaddingMethod.Oaep), HashingAlgorithm.Sha256), mask)));

        // KMIP does not say how data is encrypted with these keys: each product has its own way.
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
        s.Check(Area.VendorCosmian, "RSA-OAEP with AES-128-GCM (hybrid)", "an RSA key, Cryptographic Algorithm AES",
            "Register an RSA-2048 pair; Activate; Encrypt with the public key (Cryptographic Algorithm AES); "
                + "Decrypt with the private key",
            RsaHybrid);
        foreach (EncryptionPair pair in EciesPairs)
        {
            EncryptionPair p = pair;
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
            s.Check(Area.VendorCosmian, "ECIES (NIST curves)", p.Variant,
                "Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no "
                    + "Cryptographic Parameters; Decrypt with the private key",
                x => PairRoundTrip(x, p));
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
        s.Check(Area.VendorCosmian, "Salsa sealed box (X25519)", X25519Pair.Variant,
            "Create Key Pair (ECDH, CURVE25519; Encrypt / Decrypt); Activate; Encrypt with the public key, no "
                + "Cryptographic Parameters; Decrypt with the private key",
            x => PairRoundTrip(x, X25519Pair));
    }

    // ---- Sign and Signature Verify

    private static bool Verifies(Local.LocalPublicKey key, uint hash, Local.RsaScheme? scheme, byte[] data,
        byte[] signature, uint mask = 0)
    {
        try
        {
            return Local.Verify(key, hash, scheme, data, signature, mask);
        }
        catch (Fail)
        {
            return false;
        }
    }

    private static bool VerifyHere(Session s, Local.LocalPublicKey key, uint hash, Local.RsaScheme? scheme, byte[] data,
        byte[] signature, uint mask = 0)
    {
        if (Verifies(key, hash, scheme, data, signature, mask))
        {
            return true;
        }
        if (key is Ec.Public ec && signature.Length == 2 * ((ec.Curve.N.GetBitLength() + 7) / 8))
        {
            int half = signature.Length / 2;
            byte[] structure = Der.Sequence(Der.Integer(Slice(signature, 0, half)),
                Der.Integer(Slice(signature, half, half)));
            if (Verifies(key, hash, scheme, data, structure))
            {
                s.Note("the ECDSA signature is r || s, not the DER structure");
                return true;
            }
        }
        return false;
    }

    private static readonly uint[] UsualHashes = [
        HashingAlgorithm.Sha1, HashingAlgorithm.Sha256, HashingAlgorithm.Sha384, HashingAlgorithm.Sha512,
    ];

    private static string WhatItIs(Local.LocalPublicKey key, byte[] data, byte[] signature)
    {
        bool rsa = key is Local.RsaPublicKey;
        Local.RsaScheme?[] schemes = rsa ? [Local.RsaScheme.Pkcs1, Local.RsaScheme.Pss] : [null];
        foreach (Local.RsaScheme? scheme in schemes)
        {
            foreach (uint hash in UsualHashes)
            {
                if (Verifies(key, hash, scheme, data, signature))
                {
                    string name = scheme == Local.RsaScheme.Pkcs1 ? "RSA PKCS#1 v1.5 with "
                        : scheme == Local.RsaScheme.Pss ? "RSASSA-PSS with " : "ECDSA with ";
                    return "it is a valid " + name + Kit.EnumName(Tag.HashingAlgorithm, hash) + " signature";
                }
            }
        }
        return "it is not valid under PKCS#1 v1.5, PSS or ECDSA with SHA-1, SHA-256, SHA-384 or SHA-512 either";
    }

    private static uint SignatureVerify(Session s, string step, string publicId, Item? parameters, byte[] data,
        byte[] signature)
    {
        SignatureVerifyRequest request = new SignatureVerifyRequest().WithUniqueIdentifier(publicId).WithData(data)
            .WithSignatureData(signature);
        if (parameters is not null)
        {
            request.WithCryptographicParameters(parameters);
        }
        return s.Go(step, request).ValidityIndicator;
    }

    private static byte[] Sign(Session s, string privateId, Item? parameters, SignRequest request)
    {
        request.WithUniqueIdentifier(privateId);
        if (parameters is not null)
        {
            request.WithCryptographicParameters(parameters);
        }
        byte[]? signature = s.Go("Sign", request).SignatureData;
        if (signature is null)
        {
            throw Fail.Wrong("no Signature Data");
        }
        return signature;
    }

    /// <summary><paramref name="mask"/>: the hash of the mask of PSS (0: that of the message).</summary>
    private static void SignBothWays(Session s, Kit.Pair pair, Local.LocalKeyPair key, Item parameters, uint hash,
        Local.RsaScheme? scheme, uint mask = 0)
    {
        byte[] data = Kit.Text("the message both ends sign");
        byte[] signed = Sign(s, pair.PrivateId, parameters, new SignRequest().WithData(data));
        if (!VerifyHere(s, key.Public, hash, scheme, data, signed, mask))
        {
            throw Fail.Wrong("OpenSSL does not accept the server's signature for these parameters; "
                + WhatItIs(key.Public, data, signed));
        }

        byte[] signature = Local.Sign(key.Private, hash, scheme, data, mask);
        uint indicator = SignatureVerify(s, "Signature Verify", pair.PublicId, parameters, data, signature);
        Session.Ensure(indicator == ValidityIndicator.Valid,
            () => $"a signature made by OpenSSL gives {ValidityText(indicator)}");
        InvalidOrRefused(s, () => SignatureVerify(s, "Signature Verify of other data", pair.PublicId, parameters,
            Kit.Text("another message"), signature), "a signature of other data");
    }

    internal static void ServerSignature(Session s, Kit.Pair pair, Item? parameters, bool here)
    {
        byte[] data = Kit.Text("the message the server signs");
        byte[] signature = Sign(s, pair.PrivateId, parameters, new SignRequest().WithData(data));
        s.Note($"a signature of {signature.Length} bytes");
        if (here)
        {
            byte[] spki = Kit.PublicKeyInfo(s, pair.PublicId);
            Local.LocalPublicKey key = Local.PublicKeyFromDer(spki);
            Session.Ensure(Local.Verify(key, 0, null, data, signature),
                "OpenSSL does not accept the server's signature");
        }
        uint indicator = SignatureVerify(s, "Signature Verify", pair.PublicId, parameters, data, signature);
        Session.Ensure(indicator == ValidityIndicator.Valid,
            () => $"the server's own signature gives {ValidityText(indicator)}");
        InvalidOrRefused(s, () => SignatureVerify(s, "Signature Verify of other data", pair.PublicId, parameters,
            Kit.Text("another message"), signature), "a signature of other data");
    }

    private static void Digested(Session s, Kit.Pair pair, Local.LocalKeyPair key, Item parameters, Local.RsaScheme? scheme)
    {
        byte[] data = Kit.Text("the message whose digest is signed");
        byte[]? digest = Local.Hashed(HashingAlgorithm.Sha256, data);
        if (digest is null)
        {
            throw Fail.Wrong("the local computation failed: no SHA-256");
        }
        byte[] signed = Sign(s, pair.PrivateId, parameters, new SignRequest().WithDigestedData(digest));
        Session.Ensure(VerifyHere(s, key.Public, HashingAlgorithm.Sha256, scheme, data, signed),
            "OpenSSL does not accept the signature as one of the message with that digest");
        byte[] signature = Local.Sign(key.Private, HashingAlgorithm.Sha256, scheme, data);
        SignatureVerifyRequest verify = new SignatureVerifyRequest().WithUniqueIdentifier(pair.PublicId)
            .WithCryptographicParameters(parameters).WithDigestedData(digest).WithSignatureData(signature);
        uint indicator = s.Go("Signature Verify", verify).ValidityIndicator;
        Session.Ensure(indicator == ValidityIndicator.Valid,
            () => $"a valid signature gives {ValidityText(indicator)}");
    }

    private static Item BySignatureAlgorithm(uint algorithm) =>
        new Kit.Parameters().Signature(algorithm).ToItem();

    private static Item Ecdsa(uint hash) =>
        new Kit.Parameters().Hash(hash).Algorithm(CryptographicAlgorithm.Ecdsa).ToItem();

    private sealed record SignatureCase(string Row, string Variant, Ec.Curve? Curve, Item Parameters, uint Hash,
        Local.RsaScheme? Scheme);

    private const string PssAndHash = "Padding Method PSS and Hashing Algorithm";
    private const string Pkcs1AndHash = "Padding Method PKCS1 v1.5 and Hashing Algorithm";

    private static readonly SignatureCase[] RsaSignatures = [
        new SignatureCase("RSASSA-PSS, SHA-256", PssAndHash, null,
            RsaPadded(PaddingMethod.Pss, HashingAlgorithm.Sha256), HashingAlgorithm.Sha256, Local.RsaScheme.Pss),
        new SignatureCase("RSASSA-PSS, SHA-256", "Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm", null,
            new Kit.Parameters().Hash(HashingAlgorithm.Sha256).Signature(DigitalSignatureAlgorithm.RsassaPss).SaltLength(32)
                .MaskGenerator(MaskGenerator.Mgf1).MaskGeneratorHash(HashingAlgorithm.Sha256).ToItem(),
            HashingAlgorithm.Sha256, Local.RsaScheme.Pss),
        new SignatureCase("RSASSA-PSS, SHA-384", PssAndHash, null,
            RsaPadded(PaddingMethod.Pss, HashingAlgorithm.Sha384), HashingAlgorithm.Sha384, Local.RsaScheme.Pss),
        new SignatureCase("RSASSA-PSS, SHA-512", PssAndHash, null,
            RsaPadded(PaddingMethod.Pss, HashingAlgorithm.Sha512), HashingAlgorithm.Sha512, Local.RsaScheme.Pss),
        new SignatureCase("RSA PKCS#1 v1.5, SHA-1", Pkcs1AndHash, null,
            RsaPadded(PaddingMethod.Pkcs1V1_5, HashingAlgorithm.Sha1), HashingAlgorithm.Sha1,
            Local.RsaScheme.Pkcs1),
        new SignatureCase("RSA PKCS#1 v1.5, SHA-256", Pkcs1AndHash, null,
            RsaPadded(PaddingMethod.Pkcs1V1_5, HashingAlgorithm.Sha256), HashingAlgorithm.Sha256,
            Local.RsaScheme.Pkcs1),
        new SignatureCase("RSA PKCS#1 v1.5, SHA-256", "Digital Signature Algorithm SHA-256 with RSA Encryption", null,
            BySignatureAlgorithm(DigitalSignatureAlgorithm.Sha256WithRsaEncryption), HashingAlgorithm.Sha256,
            Local.RsaScheme.Pkcs1),
        new SignatureCase("RSA PKCS#1 v1.5, SHA-384", Pkcs1AndHash, null,
            RsaPadded(PaddingMethod.Pkcs1V1_5, HashingAlgorithm.Sha384), HashingAlgorithm.Sha384,
            Local.RsaScheme.Pkcs1),
        new SignatureCase("RSA PKCS#1 v1.5, SHA-384", "Digital Signature Algorithm SHA-384 with RSA Encryption", null,
            BySignatureAlgorithm(DigitalSignatureAlgorithm.Sha384WithRsaEncryption), HashingAlgorithm.Sha384,
            Local.RsaScheme.Pkcs1),
        new SignatureCase("RSA PKCS#1 v1.5, SHA-512", Pkcs1AndHash, null,
            RsaPadded(PaddingMethod.Pkcs1V1_5, HashingAlgorithm.Sha512), HashingAlgorithm.Sha512,
            Local.RsaScheme.Pkcs1),
        new SignatureCase("RSA PKCS#1 v1.5, SHA-512", "Digital Signature Algorithm SHA-512 with RSA Encryption", null,
            BySignatureAlgorithm(DigitalSignatureAlgorithm.Sha512WithRsaEncryption), HashingAlgorithm.Sha512,
            Local.RsaScheme.Pkcs1),
    ];

    private const string AlgorithmAndHash = "Cryptographic Algorithm ECDSA and Hashing Algorithm";

    private static readonly SignatureCase[] EcSignatures = [
        new SignatureCase("ECDSA P-256, SHA-256", AlgorithmAndHash, Ec.Curve.P256, Ecdsa(HashingAlgorithm.Sha256),
            HashingAlgorithm.Sha256, null),
        new SignatureCase("ECDSA P-256, SHA-256", "Digital Signature Algorithm ECDSA with SHA256", Ec.Curve.P256,
            BySignatureAlgorithm(DigitalSignatureAlgorithm.EcdsaWithSha256), HashingAlgorithm.Sha256, null),
        new SignatureCase("ECDSA P-256, SHA-256", "no Cryptographic Parameters", Ec.Curve.P256,
            new Kit.Parameters().ToItem(), HashingAlgorithm.Sha256, null),
        new SignatureCase("ECDSA P-384, SHA-384", AlgorithmAndHash, Ec.Curve.P384, Ecdsa(HashingAlgorithm.Sha384),
            HashingAlgorithm.Sha384, null),
        new SignatureCase("ECDSA P-384, SHA-384", "Digital Signature Algorithm ECDSA with SHA384", Ec.Curve.P384,
            BySignatureAlgorithm(DigitalSignatureAlgorithm.EcdsaWithSha384), HashingAlgorithm.Sha384, null),
        new SignatureCase("ECDSA P-521, SHA-512", AlgorithmAndHash, Ec.Curve.P521, Ecdsa(HashingAlgorithm.Sha512),
            HashingAlgorithm.Sha512, null),
        new SignatureCase("ECDSA P-521, SHA-512", "Digital Signature Algorithm ECDSA with SHA512", Ec.Curve.P521,
            BySignatureAlgorithm(DigitalSignatureAlgorithm.EcdsaWithSha512), HashingAlgorithm.Sha512, null),
        new SignatureCase("ECDSA secp256k1, SHA-256", AlgorithmAndHash, Ec.Curve.Secp256k1,
            Ecdsa(HashingAlgorithm.Sha256), HashingAlgorithm.Sha256, null),
    ];

    private static void SignWithLocalKey(Session s, SignatureCase wanted)
    {
        Kit.Pair pair;
        Local.LocalKeyPair key;
        if (wanted.Curve is null)
        {
            pair = Objects.RegisterRsa(s);
            key = Local.Rsa();
        }
        else
        {
            pair = Objects.RegisterEc(s, wanted.Curve);
            key = Local.EcPair(wanted.Curve);
        }
        SignBothWays(s, pair, key, wanted.Parameters, wanted.Hash, wanted.Scheme);
    }

    private sealed record ServerSigner(string Row, string Variant, uint Algorithm, int Bits, bool Here, bool ByValue);

    private static void SignWithServerKey(Session s, ServerSigner signer)
    {
        Kit.Pair pair = signer.ByValue
            ? Kit.KeyPairByValue(s, signer.Algorithm, signer.Bits, 0, SignUsage, VerifyUsage)
            : Kit.KeyPair(s, signer.Algorithm, signer.Bits, 0, SignUsage, VerifyUsage);
        ServerSignature(s, pair, null, signer.Here);
    }

    private sealed record JwsSigner(string Row, string Name, uint Algorithm, int Bits, uint Curve);

    /// <summary>The signature of a token through the library, which verifies it before it gives it.</summary>
    private static void SignToken(Session s, JwsSigner signer)
    {
        Kit.Pair pair = Kit.KeyPair(s, signer.Algorithm, signer.Bits, signer.Curve, SignUsage, VerifyUsage);
        JwsKey key = Envelopes.Step(s, "Read the public key", c => JwsKey.Read(c, pair.PublicId, signer.Name));
        Envelopes.Step(s, "Sign", c => key.Sign(c, pair.PrivateId, Kit.Text("eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhbmEifQ")));
    }

    private static void DigestedRsa(Session s)
    {
        Kit.Pair pair = Objects.RegisterRsa(s);
        Digested(s, pair, Local.Rsa(), RsaPadded(PaddingMethod.Pss, HashingAlgorithm.Sha256), Local.RsaScheme.Pss);
    }

    private static void DigestedRsaPkcs1(Session s)
    {
        Kit.Pair pair = Objects.RegisterRsa(s);
        Item parameters = new Kit.Parameters().Padding(PaddingMethod.Pkcs1V1_5).Hash(HashingAlgorithm.Sha256)
            .Signature(DigitalSignatureAlgorithm.Sha256WithRsaEncryption).Algorithm(CryptographicAlgorithm.Rsa)
            .ToItem();
        Digested(s, pair, Local.Rsa(), parameters, Local.RsaScheme.Pkcs1);
    }

    private static void DigestedEc(Session s)
    {
        Kit.Pair pair = Objects.RegisterEc(s, Ec.Curve.P256);
        Digested(s, pair, Local.EcPair(Ec.Curve.P256),
            Kit.Padded(CryptographicAlgorithm.Ecdsa, 0, HashingAlgorithm.Sha256), null);
    }

    private static void Signatures(Session s)
    {
        foreach (SignatureCase wanted in RsaSignatures)
        {
            SignatureCase w = wanted;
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
            s.Check(Area.Signature, w.Row, w.Variant,
                "Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and "
                    + "Signature Verify; Signature Verify of other data",
                x => SignWithLocalKey(x, w));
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
        s.Check(Area.Signature, "RSASSA-PSS, SHA-256", "without Mask Generator Hashing Algorithm",
            "The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or SHA-256",
            x => WithEitherMask(x, mask => SignBothWays(x, Objects.RegisterRsa(x), Local.Rsa(),
                Maskless(PaddingMethod.Pss), HashingAlgorithm.Sha256, Local.RsaScheme.Pss, mask)));
        foreach (SignatureCase wanted in EcSignatures)
        {
            SignatureCase w = wanted;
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
            s.Check(Area.Signature, w.Row, w.Variant,
                "Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and "
                    + "Signature Verify; Signature Verify of other data",
                x => SignWithLocalKey(x, w));
        }

        ServerSigner[] edwards = [
            new ServerSigner("Ed25519", "a pair the server generates", CryptographicAlgorithm.Ed25519, 256, true, false),
            new ServerSigner("Ed448", "a pair the server generates", CryptographicAlgorithm.Ed448, 456, true, false),
        ];
        foreach (ServerSigner signer in edwards)
        {
            ServerSigner sg = signer;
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
            s.Check(Area.Signature, sg.Row, sg.Variant,
                "Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key "
                    + "and verify with OpenSSL; Signature Verify (valid, then other data)",
                x => SignWithServerKey(x, sg));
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
        s.Check(Area.Signature, "Digested Data (RSASSA-PSS, SHA-256)", "the digest computed here",
            "Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PSS, SHA-256); verify "
                + "with OpenSSL over the message; Signature Verify (Digested Data)",
            DigestedRsa);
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
        s.Check(Area.Signature, "Digested Data (RSA PKCS#1 v1.5, SHA-256)", "the digest computed here",
            "Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; "
                + "PKCS#1 v1.5, SHA-256, also by the Digital Signature Algorithm); verify with OpenSSL "
                + "over the message; Signature Verify (Digested Data)",
            DigestedRsaPkcs1);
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
        s.Check(Area.Signature, "Digested Data (ECDSA P-256, SHA-256)", "the digest computed here",
            "Register an EC P-256 pair; Activate; Sign (Digested Data: SHA-256 of the message; ECDSA, SHA-256); "
                + "verify with OpenSSL over the message; Signature Verify (Digested Data)",
            DigestedEc);

        ServerSigner[] postQuantum = [
            new ServerSigner("ML-DSA-65", "by name", CryptographicAlgorithm.MlDsa65, 0, false, false),
            new ServerSigner("ML-DSA-65", ByValue, CryptographicAlgorithm.MlDsa65, 0, false, true),
            new ServerSigner("SLH-DSA-SHA2-128s", "by name", CryptographicAlgorithm.SlhDsaSha2_128s, 0, false, false),
            new ServerSigner("SLH-DSA-SHA2-128s", ByValue, CryptographicAlgorithm.SlhDsaSha2_128s, 0, false, true),
        ];
        foreach (ServerSigner signer in postQuantum)
        {
            ServerSigner sg = signer;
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
            s.Check(Area.Signature, sg.Row, sg.Variant,
                $"Create Key Pair ({sg.Row}); Activate; Sign with no Cryptographic Parameters; Signature Verify "
                    + "(valid, then other data)",
                x => SignWithServerKey(x, sg));
        }

        JwsSigner[] jws = [
            new JwsSigner("JWS: RS256", "RS256", CryptographicAlgorithm.Rsa, 2048, 0),
            new JwsSigner("JWS: PS256", "PS256", CryptographicAlgorithm.Rsa, 2048, 0),
            new JwsSigner("JWS: ES256", "ES256", CryptographicAlgorithm.Ec, 256, RecommendedCurve.P256),
            new JwsSigner("JWS: EdDSA (Ed25519)", "EdDSA", CryptographicAlgorithm.Ed25519, 256, 0),
        ];
        foreach (JwsSigner signer in jws)
        {
            JwsSigner sg = signer;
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
            s.Check(Area.Tokens, sg.Row, "a pair the server generates",
                "Create Key Pair; Activate; Get the public key; Sign (the parameters docs/jwt.md gives); "
                    + "verify with OpenSSL the signature as JWS writes it",
                x => SignToken(x, sg));
        }
    }

    // ---- MAC and MAC Verify

    private static uint MacVerifyOnce(Session s, string step, string id, byte[] data, byte[] mac, Item? parameters)
    {
        MacVerifyRequest request = new MacVerifyRequest().WithUniqueIdentifier(id).WithData(data).WithMacData(mac);
        if (parameters is not null)
        {
            request.WithCryptographicParameters(parameters);
        }
        return s.Go(step, request).ValidityIndicator;
    }

    private static void MacVerify(Session s, string id, byte[] data, byte[] mac, Item? parameters)
    {
        uint indicator = MacVerifyOnce(s, "MAC Verify", id, data, mac, parameters);
        Session.Ensure(indicator == ValidityIndicator.Valid, () => $"a valid MAC gives {ValidityText(indicator)}");
        InvalidOrRefused(s,
            () => MacVerifyOnce(s, "MAC Verify of other data", id, Kit.Text("other data"), mac, parameters),
            "the MAC of other data");
    }

    private static byte[] MacOf(Session s, string id, byte[] data, Item? parameters)
    {
        MacRequest request = new MacRequest().WithUniqueIdentifier(id).WithData(data);
        if (parameters is not null)
        {
            request.WithCryptographicParameters(parameters);
        }
        byte[]? mac = s.Go("MAC", request).MacData;
        if (mac is null)
        {
            throw Fail.Wrong("no MAC Data");
        }
        return mac;
    }

    private sealed record HmacCase(string Row, uint Algorithm, uint Hash);

    private static readonly HmacCase[] Hmacs = [
        new HmacCase("HMAC-MD5", CryptographicAlgorithm.HmacMd5, HashingAlgorithm.Md5),
        new HmacCase("HMAC-SHA1", CryptographicAlgorithm.HmacSha1, HashingAlgorithm.Sha1),
        new HmacCase("HMAC-SHA224", CryptographicAlgorithm.HmacSha224, HashingAlgorithm.Sha224),
        new HmacCase("HMAC-SHA256", CryptographicAlgorithm.HmacSha256, HashingAlgorithm.Sha256),
        new HmacCase("HMAC-SHA384", CryptographicAlgorithm.HmacSha384, HashingAlgorithm.Sha384),
        new HmacCase("HMAC-SHA512", CryptographicAlgorithm.HmacSha512, HashingAlgorithm.Sha512),
        new HmacCase("HMAC-SHA3-224", CryptographicAlgorithm.HmacSha3_224, HashingAlgorithm.Sha3_224),
        new HmacCase("HMAC-SHA3-256", CryptographicAlgorithm.HmacSha3_256, HashingAlgorithm.Sha3_256),
        new HmacCase("HMAC-SHA3-384", CryptographicAlgorithm.HmacSha3_384, HashingAlgorithm.Sha3_384),
        new HmacCase("HMAC-SHA3-512", CryptographicAlgorithm.HmacSha3_512, HashingAlgorithm.Sha3_512),
    ];

    private enum HmacNaming
    {
        ByAlgorithm,
        ByKey,
        ByHash,
    }

    private static string HmacVariant(HmacNaming naming) => naming switch
    {
        HmacNaming.ByAlgorithm => "Cryptographic Algorithm in the parameters",
        HmacNaming.ByKey => "no Cryptographic Parameters: the key's algorithm",
        HmacNaming.ByHash => "Hashing Algorithm in the parameters",
        _ => string.Empty,
    };

    private static void HmacBothWays(Session s, HmacCase hmac, HmacNaming naming)
    {
        Item? parameters = naming switch
        {
            HmacNaming.ByAlgorithm => Kit.Padded(hmac.Algorithm, 0, 0),
            HmacNaming.ByHash => Kit.Padded(0, 0, hmac.Hash),
            HmacNaming.ByKey => null,
            _ => null,
        };
        byte[] material = Kit.Bytes(60, 32);
        string id = Kit.RegisterSymmetric(s, hmac.Algorithm, material, Kit.MacUsage);
        byte[] data = Kit.Text("the data both ends authenticate");
        byte[] mac = MacOf(s, id, data, parameters);
        byte[]? expected = Local.Hmac(hmac.Hash, material, data);
        if (expected is null)
        {
            throw Fail.Wrong("this OpenSSL does not have the hash");
        }
        Session.Ensure(Same(mac, expected),
            () => $"MAC Data is {Kit.Hex(mac)}, OpenSSL computes {Kit.Hex(expected)}");
        MacVerify(s, id, data, expected, parameters);
    }

    private static void CmacBothWays(Session s, int bytes)
    {
        byte[] material = Kit.Bytes(61, bytes);
        string id = Kit.RegisterSymmetric(s, CryptographicAlgorithm.Aes, material, Kit.MacUsage);
        byte[] data = Kit.Text("the data both ends authenticate");
        Item parameters = Kit.Mode(CryptographicAlgorithm.Aes, BlockCipherMode.Cmac, 0);
        byte[] mac = MacOf(s, id, data, parameters);
        byte[] expected = Local.Cmac(material, data);
        Session.Ensure(Same(mac, expected),
            () => $"MAC Data is {Kit.Hex(mac)}, OpenSSL computes {Kit.Hex(expected)}");
        MacVerify(s, id, data, expected, parameters);
    }

    private static void Gmac(Session s)
    {
        byte[] material = Kit.Bytes(62, 32);
        string id = Kit.RegisterSymmetric(s, CryptographicAlgorithm.Aes, material, Kit.MacUsage);
        byte[] data = Kit.Text("the data both ends authenticate");
        Item parameters = Kit.Mode(CryptographicAlgorithm.Aes, BlockCipherMode.Gcm, 0);
        byte[] mac = MacOf(s, id, data, parameters);
        Session.Ensure(mac.Length == 28, () => $"MAC Data has {mac.Length} bytes, expected IV (12) and tag (16)");
        byte[] iv = Slice(mac, 0, 12);
        byte[] tag = Slice(mac, 12, 16);
        Local.Sealed expected = Local.Seal(Local.Ciphers.Aes256Gcm, material, iv, data, NoBytes);
        Session.Ensure(Same(tag, expected.Tag), "the tag is not the GMAC OpenSSL computes");
        MacVerify(s, id, data, mac, parameters);
    }

    private static void Macs(Session s)
    {
        HmacNaming[] namings = [HmacNaming.ByAlgorithm, HmacNaming.ByKey, HmacNaming.ByHash];
        foreach (HmacCase hmac in Hmacs)
        {
            HmacCase h = hmac;
            foreach (HmacNaming naming in namings)
            {
                HmacNaming n = naming;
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
                s.Check(Area.Mac, h.Row, HmacVariant(n),
                    "Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify "
                        + "(valid, then other data)",
                    x => HmacBothWays(x, h, n));
            }
        }

        foreach (int bytes in new[] { 16, 24, 32 })
        {
            int b = bytes;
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
            s.Check(Area.Mac, "AES-CMAC", $"AES-{b * 8}",
                "Register (AES key, MAC Generate | MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared "
                    + "with OpenSSL; MAC Verify (valid, then other data)",
                x => CmacBothWays(x, b));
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
        s.Check(Area.VendorCosmian, "AES-GMAC, the IV before the tag", "AES-256",
            "Register (AES-256 key, MAC Generate | MAC Verify); Activate; MAC (AES, Block Cipher Mode GCM); check IV "
                + "|| tag with OpenSSL; MAC Verify (valid, then other data)",
            Gmac);
    }

    // ---- Hash

    private sealed record HashRow(string Row, uint Algorithm);

    private static readonly HashRow[] HashRows = [
        new HashRow("MD5", HashingAlgorithm.Md5),
        new HashRow("SHA-1", HashingAlgorithm.Sha1),
        new HashRow("SHA-224", HashingAlgorithm.Sha224),
        new HashRow("SHA-256", HashingAlgorithm.Sha256),
        new HashRow("SHA-384", HashingAlgorithm.Sha384),
        new HashRow("SHA-512", HashingAlgorithm.Sha512),
        new HashRow("SHA-512/224", HashingAlgorithm.Sha512_224),
        new HashRow("SHA-512/256", HashingAlgorithm.Sha512_256),
        new HashRow("SHA3-224", HashingAlgorithm.Sha3_224),
        new HashRow("SHA3-256", HashingAlgorithm.Sha3_256),
        new HashRow("SHA3-384", HashingAlgorithm.Sha3_384),
        new HashRow("SHA3-512", HashingAlgorithm.Sha3_512),
        new HashRow("RIPEMD-160", HashingAlgorithm.Ripemd160),
    ];

    /// <summary>RIPEMD-160 of the data of <see cref="HashOneRequest"/>, which its authors publish: .NET does not have it.</summary>
    private static readonly byte[] Ripemd160 = Convert.FromHexString("37f332f68db77bd9d7edd4969571ad671cf9dd3b");

    private static void HashOneRequest(Session s, HashRow wanted)
    {
        byte[] data = Kit.Text("The quick brown fox jumps over the lazy dog");
        byte[]? hashed = s.Go("Hash", new HashRequest()
            .WithCryptographicParameters(Kit.Padded(0, 0, wanted.Algorithm))
            .WithData(data)).Data;
        if (hashed is null)
        {
            throw Fail.Wrong("no Data");
        }
        byte[]? expected = wanted.Algorithm == HashingAlgorithm.Ripemd160 ? Ripemd160
            : Local.Hashed(wanted.Algorithm, data);
        if (expected is null)
        {
            throw Fail.Wrong("this OpenSSL does not have the hash");
        }
        Session.Ensure(Same(hashed, expected),
            () => $"the digest is {Kit.Hex(hashed)}, OpenSSL computes {Kit.Hex(expected)}");
    }

    private static void Hashes(Session s)
    {
        foreach (HashRow wanted in HashRows)
        {
            HashRow h = wanted;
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
            s.Check(Area.Hash, h.Row, "one request",
                "Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL", x => HashOneRequest(x, h));
        }
    }

    // ---- Derive Key

    private static Item DerivationParameters(Item? cryptographic, byte[]? initializationVector, byte[]? derivationData,
        byte[]? salt, int? iterationCount)
    {
        var fields = new List<Item>();
        if (cryptographic is not null)
        {
            fields.Add(cryptographic);
        }
        if (initializationVector is not null)
        {
            fields.Add(Item.Bytes(Tag.InitializationVector, initializationVector));
        }
        if (derivationData is not null)
        {
            fields.Add(Item.Bytes(Tag.DerivationData, derivationData));
        }
        if (salt is not null)
        {
            fields.Add(Item.Bytes(Tag.Salt, salt));
        }
        if (iterationCount is not null)
        {
            fields.Add(Item.Integer(Tag.IterationCount, iterationCount.Value));
        }
        return Item.Structure(Tag.DerivationParameters, fields);
    }

    private static Item Hashing(uint hash) => new Kit.Parameters().Hash(hash).ToItem();

    private static byte[] Derive(Session s, string baseId, uint method, Item parameters, int bits)
    {
        DeriveKeyRequest request = new DeriveKeyRequest().WithObjectType(ObjectType.SymmetricKey)
            .WithUniqueIdentifiers([Id.Of(baseId)]).WithDerivationMethod(method).WithDerivationParameters(parameters)
            .WithAttributes(Kit.KeyAttributes(CryptographicAlgorithm.Aes, bits, Kit.CipherUsage));
        string derived = Kit.TextOf(s.Go("Derive Key", request).UniqueIdentifier)!;
        s.Track(derived);
        return Kit.GetBytes(s, derived);
    }

    private static string DerivationBase(Session s, byte[] material) =>
        Kit.RegisterSymmetric(s, CryptographicAlgorithm.Aes, material,
            CryptographicUsageMask.DeriveKey | Kit.CipherUsage);

    private sealed record HashedDerivation(string Row, uint Hash);

    private static void DerivePbkdf2(Session s, HashedDerivation wanted)
    {
        byte[] password = Kit.Text("correct horse battery staple");
        string baseId = Operations.RegisterPassword(s, password);
        byte[] salt = Kit.Bytes(70, 16);
        Item parameters = DerivationParameters(Hashing(wanted.Hash), null, null, salt, 1000);
        byte[] key = Derive(s, baseId, DerivationMethod.Pbkdf2, parameters, 256);
        byte[]? expected = Local.Pbkdf2(wanted.Hash, password, salt, 1000, 32);
        Session.Ensure(expected is not null && Same(key, expected), "the derived key is not what OpenSSL derives");
    }

    private static void DeriveHkdf(Session s, HashedDerivation wanted)
    {
        byte[] material = Kit.Bytes(71, 32);
        string baseId = DerivationBase(s, material);
        byte[] salt = Kit.Bytes(72, 16);
        byte[] info = Kit.Text("kmipkit-interop");
        Item parameters = DerivationParameters(Hashing(wanted.Hash), null, info, salt, null);
        byte[] key = Derive(s, baseId, DerivationMethod.Hkdf, parameters, 256);
        byte[] expected = Local.Hkdf(wanted.Hash, material, salt, info, 32);
        Session.Ensure(Same(key, expected), "the derived key is not what OpenSSL derives");
    }

    private static void DeriveHash(Session s)
    {
        byte[] material = Kit.Bytes(73, 32);
        string baseId = DerivationBase(s, material);
        Item parameters = DerivationParameters(Hashing(HashingAlgorithm.Sha256), null, null, null, null);
        byte[] key = Derive(s, baseId, DerivationMethod.Hash, parameters, 128);
        byte[]? expected = Local.Hashed(HashingAlgorithm.Sha256, material);
        Session.Ensure(expected is not null && Same(key, Slice(expected, 0, 16)),
            "the derived key is not the truncated hash of the base key");
    }

    private static void DeriveHmac(Session s)
    {
        byte[] material = Kit.Bytes(74, 32);
        string baseId = DerivationBase(s, material);
        byte[] data = Kit.Text("kmipkit-interop");
        Item parameters = DerivationParameters(Hashing(HashingAlgorithm.Sha256), null, data, null, null);
        byte[] key = Derive(s, baseId, DerivationMethod.Hmac, parameters, 128);
        byte[]? expected = Local.Hmac(HashingAlgorithm.Sha256, material, data);
        Session.Ensure(expected is not null && Same(key, Slice(expected, 0, 16)),
            "the derived key is not the truncated HMAC of the derivation data");
    }

    private static byte[] Agree(Session s, string privateId, string publicId)
    {
        KmipAttributes attributes = new KmipAttributes()
            .AddInteger(Tag.CryptographicLength, 256).AddMask(Tag.CryptographicUsageMask,
                CryptographicUsageMask.DeriveKey);
        DeriveKeyRequest request = new DeriveKeyRequest().WithObjectType(ObjectType.SecretData)
            .WithUniqueIdentifiers([Id.Of(privateId), Id.Of(publicId)])
            .WithDerivationMethod(DerivationMethod.AsymmetricKey)
            .WithDerivationParameters(DerivationParameters(null, null, null, null, null)).WithAttributes(attributes);
        string secret = Kit.TextOf(s.Go("Derive Key", request).UniqueIdentifier)!;
        s.Track(secret);
        Kit.Activate(s, secret);
        Item parameters = DerivationParameters(Hashing(HashingAlgorithm.Sha256), null, Kit.Text("kmipkit-interop"),
            Kit.Bytes(78, 16), null);
        return Derive(s, secret, DerivationMethod.Hkdf, parameters, 256);
    }

    private static void DeriveByAgreement(Session s)
    {
        const uint usage = CryptographicUsageMask.KeyAgreement | CryptographicUsageMask.DeriveKey;
        Kit.Pair a = Kit.KeyPair(s, CryptographicAlgorithm.Ecdh, 256, RecommendedCurve.Curve25519, usage, usage);
        Kit.Pair b = Kit.KeyPair(s, CryptographicAlgorithm.Ecdh, 256, RecommendedCurve.Curve25519, usage, usage);
        byte[] one = Agree(s, a.PrivateId, b.PublicId);
        byte[] other = Agree(s, b.PrivateId, a.PublicId);
        Session.Ensure(one.Length == 32 && Same(one, other), "the two sides derive different keys");
        Kit.Pair c = Kit.KeyPair(s, CryptographicAlgorithm.Ecdh, 256, RecommendedCurve.Curve25519, usage, usage);
        Session.Ensure(!Same(Agree(s, a.PrivateId, c.PublicId), one), "the key agreed with a third pair is the same");
    }

    private sealed record OtherDerivation(string Row, uint Method);

    /// <summary>
    /// The Derivation Data of AWS Signature Version 4 are three, in order: the
    /// Date, the Region and the Service (KMIP 2.1, 7.12). It is HMAC with SHA-256.
    /// </summary>
    private static Item AwsParameters(string region)
    {
        var fields = new List<Item> { new Kit.Parameters().Hash(HashingAlgorithm.Sha256).ToItem() };
        foreach (string part in new[] { "20150830", region, "iam" })
        {
            fields.Add(Item.Bytes(Tag.DerivationData, System.Text.Encoding.UTF8.GetBytes(part)));
        }
        return Item.Structure(Tag.DerivationParameters, fields.ToArray());
    }

    private static void DeriveOther(Session s, OtherDerivation wanted)
    {
        byte[] material = Kit.Bytes(75, 32);
        string baseId = DerivationBase(s, material);
        byte[] iv = Kit.Bytes(76, 16);
        byte[] data = Kit.Bytes(77, 16);
        Item cryptographic = new Kit.Parameters().Mode(BlockCipherMode.Cbc).Hash(HashingAlgorithm.Sha256)
            .Algorithm(CryptographicAlgorithm.Aes).ToItem();
        bool aws = wanted.Method == DerivationMethod.AwsSignatureVersion4;
        Item parameters = aws ? AwsParameters("us-east-1")
            : DerivationParameters(cryptographic, iv, data, null, null);
        byte[] key = Derive(s, baseId, wanted.Method, parameters, 128);
        Session.Ensure(key.Length == 16, () => $"the derived key has {key.Length} bytes");
        if (wanted.Method == DerivationMethod.Encrypt)
        {
            Session.Ensure(Same(key, Local.Crypt(Local.Ciphers.Aes256Cbc, Local.Mode.Encrypt, material, iv, data, false)),
                "the derived key is not the Derivation Data encrypted with the base key");
            return;
        }
        Session.Ensure(Same(key, Derive(s, baseId, wanted.Method, parameters, 128)),
            "the same request gives another key");
        byte[] other = Derive(s, baseId, wanted.Method, aws ? AwsParameters("eu-west-1")
            : DerivationParameters(cryptographic, iv, Kit.Bytes(79, 16), null, null), 128);
        Session.Ensure(other.Length == 16, () => $"the derived key has {other.Length} bytes");
        Session.Ensure(!Same(key, other), "other Derivation Data gives the same key");
    }

    private static void Derivations(Session s)
    {
        HashedDerivation[] pbkdf2 = [
            new HashedDerivation("PBKDF2, SHA-1", HashingAlgorithm.Sha1),
            new HashedDerivation("PBKDF2, SHA-256", HashingAlgorithm.Sha256),
            new HashedDerivation("PBKDF2, SHA-512", HashingAlgorithm.Sha512),
        ];
        foreach (HashedDerivation wanted in pbkdf2)
        {
            HashedDerivation w = wanted;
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
            s.Check(Area.Derivation, w.Row, "from Secret Data, 1000 iterations",
                "Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, "
                    + "Iteration Count 1000; AES-256); Get; compare with OpenSSL",
                x => DerivePbkdf2(x, w));
        }

        HashedDerivation[] hkdf = [
            new HashedDerivation("HKDF, SHA-256", HashingAlgorithm.Sha256),
            new HashedDerivation("HKDF, SHA-512", HashingAlgorithm.Sha512),
        ];
        foreach (HashedDerivation wanted in hkdf)
        {
            HashedDerivation w = wanted;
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
            s.Check(Area.Derivation, w.Row, "with Salt and Derivation Data as info",
                "Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation "
                    + "Data; AES-256); Get; compare with OpenSSL",
                x => DeriveHkdf(x, w));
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
        s.Check(Area.Derivation, "HASH, SHA-256", "the hash of the base key",
            "Register (AES-256, Derive Key); Activate; Derive Key (HASH, SHA-256; AES-128); Get; compare with the "
                + "first 16 bytes of SHA-256 of the key",
            DeriveHash);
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
        s.Check(Area.Derivation, "HMAC, SHA-256", "HMAC of the Derivation Data under the base key",
            "Register (AES-256, Derive Key); Activate; Derive Key (HMAC, SHA-256, Derivation Data; AES-128); Get; "
                + "compare with the first 16 bytes of the HMAC",
            DeriveHmac);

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
        s.Check(Area.Derivation, "Asymmetric Key", "key agreement between two X25519 pairs, from both sides",
            "Create Key Pair twice (ECDH, CURVE25519, Key Agreement | Derive Key); Activate; Derive Key (Asymmetric "
                + "Key; private key of one, public key of the other; Secret Data of 256 bits) from each side; Derive "
                + "Key (HKDF, SHA-256; AES-256) from each secret; Get both keys; compare; the same from the "
                + "first side with a third pair, which must give another key",
            DeriveByAgreement);

        OtherDerivation[] others = [
            new OtherDerivation("ENCRYPT", DerivationMethod.Encrypt),
            new OtherDerivation("NIST 800-108-C", DerivationMethod.Nist800_108C),
            new OtherDerivation("NIST 800-108-F", DerivationMethod.Nist800_108F),
            new OtherDerivation("NIST 800-108-DPI", DerivationMethod.Nist800_108Dpi),
            new OtherDerivation("AWS Signature Version 4", DerivationMethod.AwsSignatureVersion4),
        ];
        foreach (OtherDerivation wanted in others)
        {
            OtherDerivation w = wanted;
            // The standard leaves open what the others give (the counter, the
            // label).
            string proof = w.Method == DerivationMethod.Encrypt ? "Get; compare with OpenSSL"
                : "Get; the same request again, which must give the same key; the same with other Derivation Data, "
                    + "which must give another key";
            string sent = w.Method == DerivationMethod.AwsSignatureVersion4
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
            s.Check(Area.Derivation, w.Row, "from an AES-256 key",
                $"Register (AES-256, Derive Key); Activate; Derive Key ({sent}; AES-128); {proof}",
                x => DeriveOther(x, w));
        }
    }

    // ---- Key wrapping

    private static Item KeyInformation(Session s, uint tag, string key, Item? parameters)
    {
        Item information = Item.Structure(tag, Item.UniqueIdentifier(Tag.UniqueIdentifier, key, s.Version));
        return parameters is not null ? information.With(parameters) : information;
    }

    private static Item Specification(Session s, string kek, Item? parameters, uint encoding)
    {
        Item item = Item.Structure(Tag.KeyWrappingSpecification,
            Item.Enumeration(Tag.WrappingMethod, WrappingMethod.Encrypt),
            KeyInformation(s, Tag.EncryptionKeyInformation, kek, parameters));
        return encoding != 0 ? item.With(Item.Enumeration(Tag.EncodingOption, encoding)) : item;
    }

    private sealed record Wrapped(Item Object, byte[] Bytes, Item Data);

    private static Wrapped WrappedBytes(Item? obj)
    {
        Item? block = Kit.KeyBlock(obj);
        if (block is null)
        {
            throw Fail.Wrong("the response has no key block");
        }
        Item? data = block.Child(Tag.KeyWrappingData);
        if (data is null)
        {
            throw Fail.Wrong("the key block has no Key Wrapping Data: the key came unwrapped");
        }
        Item? value = block.Child(Tag.KeyValue);
        if (value is null || value.Type != ItemType.ByteString || value.BytesValue is null)
        {
            throw Fail.Wrong("the key block has Key Wrapping Data, and a Key Value that is a structure instead of "
                + "the wrapped bytes");
        }
        return new Wrapped(obj!, value.BytesValue, data);
    }

    /// <summary>
    /// Key Wrapping Data must say how the key was encoded before it was
    /// wrapped: without an Encoding Option, in TTLV (2.1 §3.1, Key Wrapping
    /// Data).
    /// </summary>
    private static void ExpectEncoding(Item data, uint expected)
    {
        uint option = Kit.ChildEnumeration(data, Tag.EncodingOption);
        uint said = option != 0 ? option : EncodingOption.TtlvEncoding;
        Session.Ensure(said == expected, () => $"Key Wrapping Data says {Kit.EnumName(Tag.EncodingOption, said)}"
            + (option == 0 ? " (it has no Encoding Option)" : string.Empty) + ", and the key is wrapped with "
            + Kit.EnumName(Tag.EncodingOption, expected));
    }

    private static Wrapped GetWrapped(Session s, string key, Item spec) =>
        WrappedBytes(s.Go("Get", new GetRequest().WithUniqueIdentifier(key).WithKeyWrappingSpecification(spec)).Object);

    private enum WrapScheme
    {
        KeyWrap,
        KeyWrapPadded,

        /// <summary>
        /// The IV in Key Wrapping Data, "if required by the wrapping method" (KMIP 2.1, 3.3),
        /// and the tag after the ciphertext.
        /// </summary>
        Gcm,

        /// <summary>The IV before the ciphertext, and nothing in Key Wrapping Data.</summary>
        GcmIvInside,
    }

    private static Item SchemeParameters(WrapScheme scheme)
    {
        uint mode = scheme == WrapScheme.KeyWrap ? BlockCipherMode.NISTKeyWrap
            : scheme == WrapScheme.KeyWrapPadded ? BlockCipherMode.AESKeyWrapPadding : BlockCipherMode.Gcm;
        return Kit.Mode(CryptographicAlgorithm.Aes, mode, 0);
    }

    private static byte[] SchemeUnwrap(WrapScheme scheme, byte[] kek, byte[] wrapped, Item data)
    {
        if (scheme == WrapScheme.KeyWrap)
        {
            try
            {
                return Local.AesUnwrap(kek, wrapped, false);
            }
            catch (Fail)
            {
                throw Fail.Wrong("OpenSSL cannot unwrap the key with AES Key Wrap (RFC 3394)");
            }
        }
        if (scheme == WrapScheme.KeyWrapPadded)
        {
            try
            {
                return Local.AesUnwrap(kek, wrapped, true);
            }
            catch (Fail)
            {
                throw Fail.Wrong("OpenSSL cannot unwrap the key with AES Key Wrap with Padding (RFC 5649)");
            }
        }
        if (scheme == WrapScheme.Gcm)
        {
            byte[] iv = Kit.ChildBytes(data, Tag.IvCounterNonce)
                ?? throw Fail.Wrong("no IV/Counter/Nonce in Key Wrapping Data: nobody can unwrap it");
            int body = wrapped.Length > 16 ? wrapped.Length - 16 : 0;
            Kit.IsSealed(iv, Slice(wrapped, body, wrapped.Length - body));
            try
            {
                return Local.Open(Local.Ciphers.Aes256Gcm, kek, iv, NoBytes, Slice(wrapped, 0, body),
                    Slice(wrapped, body, wrapped.Length - body));
            }
            catch (Fail)
            {
                throw Fail.Wrong("OpenSSL cannot open the wrapped key with the IV of Key Wrapping Data");
            }
        }
        Session.Ensure(wrapped.Length > 28, "the wrapped key is too short");
        try
        {
            return Local.Open(Local.Ciphers.Aes256Gcm, kek, Slice(wrapped, 0, 12), NoBytes,
                Slice(wrapped, 12, wrapped.Length - 28), Slice(wrapped, wrapped.Length - 16, 16));
        }
        catch (Fail)
        {
            throw Fail.Wrong("OpenSSL cannot open the wrapped key as IV || ciphertext || tag");
        }
    }

    /// <summary>The wrapped bytes, and the IV of Key Wrapping Data if the scheme has it there.</summary>
    private static (byte[] Wrapped, byte[]? Iv) SchemeWrap(WrapScheme scheme, byte[] kek, byte[] key)
    {
        if (scheme is WrapScheme.KeyWrap or WrapScheme.KeyWrapPadded)
        {
            return (Local.AesWrap(kek, key, scheme == WrapScheme.KeyWrapPadded), null);
        }
        byte[] iv = Kit.Bytes(80, 12);
        Local.Sealed made = Local.Seal(Local.Ciphers.Aes256Gcm, kek, iv, NoBytes, key);
        return scheme == WrapScheme.Gcm ? ([.. made.Ciphertext, .. made.Tag], iv)
            : ([.. iv, .. made.Ciphertext, .. made.Tag], null);
    }

    private sealed record WrappingPair(string Kek, byte[] KekMaterial, string Key, byte[] KeyMaterial);

    private static WrappingPair MakeWrappingPair(Session s, WrapScheme scheme)
    {
        // A server wraps only with Cryptographic Parameters that the wrapping
        // key has as an attribute (KMIP 2.1, 7.18): those of the scheme.
        byte[] kekMaterial = Kit.Bytes(81, 32);
        byte[] keyMaterial = Kit.Bytes(82, 32);
        string kek = Kit.RegisterSymmetric(s, CryptographicAlgorithm.Aes, kekMaterial, Kit.WrapUsage,
            SchemeParameters(scheme));
        string key = Kit.RegisterSymmetric(s, CryptographicAlgorithm.Aes, keyMaterial, Kit.CipherUsage);
        return new WrappingPair(kek, kekMaterial, key, keyMaterial);
    }

    private static Item WrappedKey(Session s, string kek, Item parameters, byte[] wrapped, byte[]? iv = null)
    {
        List<Item> fields = [Item.Enumeration(Tag.WrappingMethod, WrappingMethod.Encrypt),
            KeyInformation(s, Tag.EncryptionKeyInformation, kek, parameters)];
        if (iv is not null)
        {
            fields.Add(Item.Bytes(Tag.IvCounterNonce, iv));
        }
        fields.Add(Item.Enumeration(Tag.EncodingOption, EncodingOption.NoEncoding));
        Item data = Item.Structure(Tag.KeyWrappingData, fields);
        Item block = Item.Structure(Tag.KeyBlock, Item.Enumeration(Tag.KeyFormatType, KeyFormatType.Raw),
            Item.Bytes(Tag.KeyValue, wrapped),
            Item.Enumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes),
            Item.Integer(Tag.CryptographicLength, 256), data);
        return Kit.MakeKey(Tag.SymmetricKey, block);
    }

    private static void ImportUnwrapping(Session s, Item obj, byte[] keyMaterial)
    {
        ImportRequest request = new ImportRequest().WithUniqueIdentifier(s.Name()).WithObjectType(ObjectType.SymmetricKey)
            .WithKeyWrapType(KeyWrapType.NotWrapped)
            .WithAttributes(Kit.KeyAttributes(CryptographicAlgorithm.Aes, 256, Kit.CipherUsage)).WithObject(obj);
        string imported = Kit.TextOf(s.Go("Import", request).UniqueIdentifier)!;
        s.Track(imported);
        Item? got = Kit.Get(s, imported);
        byte[]? bytes = Kit.KeyBytes(s, got);
        Session.Ensure(bytes is not null && Same(bytes, keyMaterial), () => $"Get returned {Kit.Describe(got)}");
    }

    private static Item? GetAs(Session s, string step, string id, uint keyWrapType) =>
        s.Go(step, new GetRequest().WithUniqueIdentifier(id).WithKeyWrapType(keyWrapType)).Object;

    private static void GetWrappedAndUnwrap(Session s, WrapScheme scheme)
    {
        WrappingPair pair = MakeWrappingPair(s, scheme);
        Item spec = Specification(s, pair.Kek, SchemeParameters(scheme), EncodingOption.NoEncoding);
        Wrapped wrapped = GetWrapped(s, pair.Key, spec);
        uint method = Kit.ChildEnumeration(wrapped.Data, Tag.WrappingMethod);
        Session.Ensure(method == WrappingMethod.Encrypt,
            () => $"the Wrapping Method is {Kit.EnumName(Tag.WrappingMethod, method)}");
        ExpectEncoding(wrapped.Data, EncodingOption.NoEncoding);
        byte[] unwrapped = SchemeUnwrap(scheme, pair.KekMaterial, wrapped.Bytes, wrapped.Data);
        Session.Ensure(Same(unwrapped, pair.KeyMaterial),
            () => $"what OpenSSL unwraps ({unwrapped.Length} bytes) is not the key");
    }

    private static void ExportWrappedAndUnwrap(Session s, WrapScheme scheme)
    {
        WrappingPair pair = MakeWrappingPair(s, scheme);
        ExportRequest request = new ExportRequest().WithUniqueIdentifier(pair.Key)
            .WithKeyWrappingSpecification(Specification(s, pair.Kek, SchemeParameters(scheme), EncodingOption.NoEncoding));
        Kit.Exported exported = Kit.Export(s, request);
        Wrapped wrapped = WrappedBytes(exported.Object);
        ExpectEncoding(wrapped.Data, EncodingOption.NoEncoding);
        byte[] unwrapped = SchemeUnwrap(scheme, pair.KekMaterial, wrapped.Bytes, wrapped.Data);
        Session.Ensure(Same(unwrapped, pair.KeyMaterial), "what OpenSSL unwraps is not the key");
    }

    private static void RegisterWrapped(Session s, WrapScheme scheme)
    {
        byte[] kekMaterial = Kit.Bytes(83, 32);
        string kek = Kit.RegisterSymmetric(s, CryptographicAlgorithm.Aes, kekMaterial, Kit.WrapUsage);
        byte[] keyMaterial = Kit.Bytes(84, 32);
        (byte[] wrapped, byte[]? iv) = SchemeWrap(scheme, kekMaterial, keyMaterial);
        Item obj = WrappedKey(s, kek, SchemeParameters(scheme), wrapped, iv);
        string id = Kit.Register(s, obj, Kit.KeyAttributes(CryptographicAlgorithm.Aes, 256, Kit.CipherUsage));
        Item? plain = GetAs(s, "Get (Not Wrapped)", id, KeyWrapType.NotWrapped);
        byte[]? bytes = Kit.KeyBytes(s, plain);
        Session.Ensure(bytes is not null && Same(bytes, keyMaterial),
            () => $"Get (Not Wrapped) returned {Kit.Describe(plain)}");
        Item? registered = GetAs(s, "Get (As Registered)", id, KeyWrapType.AsRegistered);
        Session.Ensure(Same(WrappedBytes(registered).Bytes, wrapped),
            "Get (As Registered) returned other bytes than the ones registered");
    }

    private static void ImportWrapped(Session s, WrapScheme scheme)
    {
        byte[] kekMaterial = Kit.Bytes(85, 32);
        string kek = Kit.RegisterSymmetric(s, CryptographicAlgorithm.Aes, kekMaterial, Kit.WrapUsage);
        byte[] keyMaterial = Kit.Bytes(86, 32);
        (byte[] wrapped, byte[]? iv) = SchemeWrap(scheme, kekMaterial, keyMaterial);
        ImportUnwrapping(s, WrappedKey(s, kek, SchemeParameters(scheme), wrapped, iv), keyMaterial);
    }

    private static string EncodingText(Item data)
    {
        uint encoding = Kit.ChildEnumeration(data, Tag.EncodingOption);
        return encoding switch
        {
            0 => "None",
            EncodingOption.NoEncoding => "Some(NoEncoding)",
            EncodingOption.TtlvEncoding => "Some(TtlvEncoding)",
            _ => $"Some(Unknown(0x{encoding:x8}))",
        };
    }

    private static void ExpectTtlvKeyValue(Session s, byte[] unwrapped, byte[] keyMaterial)
    {
        Item item;
        try
        {
            item = Item.Decode(Encoding.Ttlv, unwrapped);
        }
        catch (KmipException e)
        {
            throw Fail.Wrong($"the unwrapped data ({unwrapped.Length} bytes) is not TTLV: {e.Message}");
        }
        Session.Ensure(item.Tag == Tag.KeyValue,
            () => $"the unwrapped TTLV is a {Kit.TagLabel(item.Tag)}, expected a Key Value");
        Item? material = item.Child(Tag.KeyMaterial);
        if (material is null)
        {
            throw Fail.Wrong("the Key Value has no Key Material");
        }
        s.Note("the unwrapped data is a TTLV-encoded Key Value");
        if (material.Type == ItemType.ByteString)
        {
            Session.Ensure(Same(material.BytesValue, keyMaterial), "the Key Material is not the key");
            return;
        }
        Item? inner = material.Child(Tag.Key);
        Session.Ensure(inner is not null && inner.Type == ItemType.ByteString && Same(inner.BytesValue, keyMaterial),
            "the Key Material structure does not hold the key");
    }

    private sealed record Encoded(byte[] KeyMaterial, Item Data, byte[] Unwrapped);

    private static Encoded GetEncoded(Session s, uint encoding, bool noteEncoding)
    {
        WrappingPair pair = MakeWrappingPair(s, WrapScheme.KeyWrapPadded);
        Wrapped wrapped = GetWrapped(s, pair.Key,
            Specification(s, pair.Kek, SchemeParameters(WrapScheme.KeyWrapPadded), encoding));
        if (noteEncoding)
        {
            s.Note("Encoding Option in the response: " + EncodingText(wrapped.Data));
        }
        byte[] unwrapped = SchemeUnwrap(WrapScheme.KeyWrapPadded, pair.KekMaterial, wrapped.Bytes,
            wrapped.Data);
        return new Encoded(pair.KeyMaterial, wrapped.Data, unwrapped);
    }

    private static void TtlvEncodingAsked(Session s)
    {
        Encoded encoded = GetEncoded(s, EncodingOption.TtlvEncoding, false);
        ExpectEncoding(encoded.Data, EncodingOption.TtlvEncoding);
        ExpectTtlvKeyValue(s, encoded.Unwrapped, encoded.KeyMaterial);
    }

    private static void TtlvEncodingByDefault(Session s)
    {
        Encoded encoded = GetEncoded(s, 0, true);
        if (Same(encoded.Unwrapped, encoded.KeyMaterial))
        {
            ExpectEncoding(encoded.Data, EncodingOption.NoEncoding);
            s.Note("the server chose No Encoding and said so");
            return;
        }
        ExpectEncoding(encoded.Data, EncodingOption.TtlvEncoding);
        ExpectTtlvKeyValue(s, encoded.Unwrapped, encoded.KeyMaterial);
    }

    private sealed record RsaWrapping(string Row, string Variant, uint Padding, uint Hash, Area Area = Area.Wrapping)
    {
        public Item Parameters { get; } = RsaPadded(Padding, Hash);
    }

    private static readonly RsaWrapping[] RsaWrappingCases = [
        new RsaWrapping("RSA-OAEP", "SHA-256", PaddingMethod.Oaep, HashingAlgorithm.Sha256),
        new RsaWrapping("RSA-OAEP", "SHA-1", PaddingMethod.Oaep, HashingAlgorithm.Sha1),
        new RsaWrapping("RSA PKCS#1 v1.5", "Padding Method PKCS1 v1.5", PaddingMethod.Pkcs1V1_5, 0),
        new RsaWrapping("Key wrapping: RSA-AES (CKM_RSA_AES_KEY_WRAP)", "Padding Method None, SHA-256", PaddingMethod.None,
            HashingAlgorithm.Sha256, Area.VendorCosmian),
    ];

    private static void RsaGetWrapped(Session s, RsaWrapping wanted)
    {
        string publicId = Objects.RegisterRsaPublic(s, wanted.Parameters);
        byte[] keyMaterial = Kit.Bytes(87, 32);
        string key = Kit.RegisterSymmetric(s, CryptographicAlgorithm.Aes, keyMaterial, Kit.CipherUsage);
        Item spec = Specification(s, publicId, wanted.Parameters, EncodingOption.NoEncoding);
        Wrapped answer = GetWrapped(s, key, spec);
        ExpectEncoding(answer.Data, EncodingOption.NoEncoding);
        byte[] wrapped = answer.Bytes;
        uint hash = wanted.Hash;
        byte[] unwrapped;
        if (wanted.Padding == PaddingMethod.None)
        {
            Session.Ensure(wrapped.Length > 256, () => $"the wrapped key has only {wrapped.Length} bytes");
            byte[] aes;
            try
            {
                aes = Local.RsaDecrypt(Local.Rsa().Private, hash, Slice(wrapped, 0, 256));
            }
            catch (Fail)
            {
                throw Fail.Wrong("OpenSSL cannot decrypt the first 256 bytes with RSA-OAEP");
            }
            try
            {
                unwrapped = Local.AesUnwrap(aes, Slice(wrapped, 256, wrapped.Length - 256), true);
            }
            catch (Fail)
            {
                throw Fail.Wrong("OpenSSL cannot unwrap the rest with RFC 5649");
            }
        }
        else
        {
            try
            {
                unwrapped = Local.RsaDecrypt(Local.Rsa().Private, hash, wrapped);
            }
            catch (Fail)
            {
                throw Fail.Wrong("OpenSSL cannot decrypt the wrapped key with these parameters");
            }
        }
        Session.Ensure(Same(unwrapped, keyMaterial), "what OpenSSL unwraps is not the key");
    }

    /// <summary>A private key wrapped through the library, which asks for the two wrappings and reads nothing: they are
    /// opened here.</summary>
    private static void WrappedForACloud(Session s)
    {
        Kit.Pair pair = Objects.RegisterRsa(s);
        byte[] cloud = Local.PublicKeyToDer(Local.Rsa().Public);
        byte[] wrapped = Envelopes.Step(s, "Wrap for a cloud", c => Byok.Wrap(c, pair.PrivateId, Cloud.Aws, cloud));
        Session.Ensure(wrapped.Length > 256, () => $"the wrapped key has only {wrapped.Length} bytes");
        byte[] aes;
        try
        {
            aes = Local.RsaDecrypt(Local.Rsa().Private, HashingAlgorithm.Sha256, Slice(wrapped, 0, 256));
        }
        catch (Fail)
        {
            throw Fail.Wrong("OpenSSL cannot decrypt the first 256 bytes with RSA-OAEP");
        }
        byte[] unwrapped;
        try
        {
            unwrapped = Local.AesUnwrap(aes, Slice(wrapped, 256, wrapped.Length - 256), true);
        }
        catch (Fail)
        {
            throw Fail.Wrong("OpenSSL cannot unwrap the rest with RFC 5649");
        }
        // Its bytes may be others: PKCS#8 has more than one way to write a key.
        Local.LocalPrivateKey key = Objects.PrivateOf(s,
            Kit.MakeKeyBlock(KeyFormatType.Pkcs8, unwrapped, CryptographicAlgorithm.Rsa, 2048));
        Session.Ensure(Local.PublicEquals(key, Local.Rsa().Private), "what OpenSSL unwraps is not the key");
    }

    private static void RsaRegisterWrapped(Session s)
    {
        Kit.Pair pair = Objects.RegisterRsa(s);
        byte[] keyMaterial = Kit.Bytes(88, 32);
        byte[] wrapped = Local.RsaEncrypt(Local.Rsa().Public, HashingAlgorithm.Sha256, keyMaterial);
        Item obj = WrappedKey(s, pair.PrivateId, RsaPadded(PaddingMethod.Oaep, HashingAlgorithm.Sha256), wrapped);
        string id = Kit.Register(s, obj, Kit.KeyAttributes(CryptographicAlgorithm.Aes, 256, Kit.CipherUsage));
        Item? plain = GetAs(s, "Get (Not Wrapped)", id, KeyWrapType.NotWrapped);
        byte[]? bytes = Kit.KeyBytes(s, plain);
        Session.Ensure(bytes is not null && Same(bytes, keyMaterial),
            () => $"Get (Not Wrapped) returned {Kit.Describe(plain)}");
    }

    private static void CopyChild(List<Item> fields, Item? source, uint tag)
    {
        Item? child = source?.Child(tag);
        if (child is not null)
        {
            fields.Add(child);
        }
    }

    private sealed record WrappingPairRow(string Row, string Variant, uint Algorithm, uint Curve);

    private static void WrapWithPair(Session s, WrappingPairRow wanted)
    {
        Kit.Pair pair = Kit.KeyPair(s, wanted.Algorithm, 256, wanted.Curve,
            CryptographicUsageMask.Decrypt | CryptographicUsageMask.UnwrapKey,
            CryptographicUsageMask.Encrypt | CryptographicUsageMask.WrapKey);
        byte[] keyMaterial = Kit.Bytes(89, 32);
        string key = Kit.RegisterSymmetric(s, CryptographicAlgorithm.Aes, keyMaterial, Kit.CipherUsage);
        Item spec = Specification(s, pair.PublicId, null, EncodingOption.NoEncoding);
        Wrapped wrapped = GetWrapped(s, key, spec);
        ExpectEncoding(wrapped.Data, EncodingOption.NoEncoding);
        Session.Ensure(!Same(wrapped.Bytes, keyMaterial), "the key came back unwrapped");
        Item data = wrapped.Data;
        var newData = new List<Item>();
        CopyChild(newData, data, Tag.WrappingMethod);
        newData.Add(KeyInformation(s, Tag.EncryptionKeyInformation, pair.PrivateId, null));
        CopyChild(newData, data, Tag.MacSignatureKeyInformation);
        CopyChild(newData, data, Tag.MacSignature);
        CopyChild(newData, data, Tag.IvCounterNonce);
        CopyChild(newData, data, Tag.EncodingOption);
        Item? block = Kit.KeyBlock(wrapped.Object);
        var newBlock = new List<Item>();
        CopyChild(newBlock, block, Tag.KeyFormatType);
        CopyChild(newBlock, block, Tag.KeyCompressionType);
        CopyChild(newBlock, block, Tag.KeyValue);
        CopyChild(newBlock, block, Tag.CryptographicAlgorithm);
        CopyChild(newBlock, block, Tag.CryptographicLength);
        newBlock.Add(Item.Structure(Tag.KeyWrappingData, newData));
        Item again = Kit.MakeKey(Tag.SymmetricKey, Item.Structure(Tag.KeyBlock, newBlock));
        ImportUnwrapping(s, again, keyMaterial);
    }

    private static void GetWithMac(Session s)
    {
        byte[] macMaterial = Kit.Bytes(90, 32);
        byte[] keyMaterial = Kit.Bytes(91, 32);
        Item parameters = new Kit.Parameters().Algorithm(CryptographicAlgorithm.HmacSha256).ToItem();
        string macKey = Kit.RegisterSymmetric(s, CryptographicAlgorithm.HmacSha256, macMaterial, Kit.MacUsage,
            parameters);
        string key = Kit.RegisterSymmetric(s, CryptographicAlgorithm.Aes, keyMaterial, Kit.CipherUsage);
        Item spec = Item.Structure(Tag.KeyWrappingSpecification,
            Item.Enumeration(Tag.WrappingMethod, WrappingMethod.MacSign),
            KeyInformation(s, Tag.MacSignatureKeyInformation, macKey, parameters),
            Item.Enumeration(Tag.EncodingOption, EncodingOption.NoEncoding));
        Item? obj = s.Go("Get", new GetRequest().WithUniqueIdentifier(key).WithKeyWrappingSpecification(spec)).Object;
        Item? block = Kit.KeyBlock(obj);
        if (block is null)
        {
            throw Fail.Wrong("no key block");
        }
        Item? data = block.Child(Tag.KeyWrappingData);
        if (data is null)
        {
            throw Fail.Wrong("the key block has no Key Wrapping Data");
        }
        uint method = Kit.ChildEnumeration(data, Tag.WrappingMethod);
        Session.Ensure(method == WrappingMethod.MacSign,
            () => $"the Wrapping Method is {Kit.EnumName(Tag.WrappingMethod, method)}");
        Item? information = data.Child(Tag.MacSignatureKeyInformation);
        Session.Ensure(information is not null && Kit.ChildText(information, Tag.UniqueIdentifier) == macKey,
            "Key Wrapping Data does not name the MAC key");
        // Nothing is encrypted: the key is there, as it is.
        Item? value = block.Child(Tag.KeyValue);
        byte[]? found = value?.Type == ItemType.ByteString ? value.BytesValue
            : Kit.BlockBytes(Item.Structure(Tag.KeyBlock,
                block.Children.Where(child => child.Tag != Tag.KeyWrappingData).ToList()));
        Session.Ensure(Same(found, keyMaterial), "Get returned other key material");
        Session.Ensure(Same(Kit.ChildBytes(data, Tag.MacSignature),
            Local.Hmac(HashingAlgorithm.Sha256, macMaterial, keyMaterial)),
            "the MAC/Signature is not the HMAC-SHA256 of the key");
    }

    private static void Wrapping(Session s)
    {
        (Area Area, string Row, WrapScheme Scheme)[] symmetricWrapping = [
            (Area.Wrapping, "AES Key Wrap (RFC 3394)", WrapScheme.KeyWrap),
            (Area.Wrapping, "AES Key Wrap with Padding (RFC 5649)", WrapScheme.KeyWrapPadded),
            (Area.Wrapping, "AES-GCM", WrapScheme.Gcm),
            (Area.VendorCosmian, "Key wrapping: AES-GCM, the IV inside the wrapped key", WrapScheme.GcmIvInside),
        ];
        foreach (var (area, row, scheme) in symmetricWrapping)
        {
            WrapScheme sc = scheme;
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
            s.Check(area, row, "Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL",
                "Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key "
                    + "(AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the "
                    + "wrapping key, the mode, No Encoding); unwrap with OpenSSL",
                x => GetWrappedAndUnwrap(x, sc));
            if (sc == WrapScheme.KeyWrap)
            {
                s.Also(Area.BaseObject, "Key Wrapping Data");
                s.Also(Area.BaseObject, "Key Wrapping Specification");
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
            s.Check(area, row, "Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL",
                "Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key "
                    + "(AES-256); Activate; Export (Key Wrapping Specification: Encrypt, "
                    + "the wrapping key, the mode, No Encoding); unwrap with OpenSSL",
                x => ExportWrappedAndUnwrap(x, sc));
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
            s.Check(area, row,
                "Register a key wrapped with OpenSSL; Get it unwrapped and as registered",
                "Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key "
                    + "Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not "
                    + "Wrapped); Get (Key Wrap Type As Registered)",
                x => RegisterWrapped(x, sc));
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
            s.Check(area, row,
                "Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)",
                "Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key "
                    + "block); Get",
                x => ImportWrapped(x, sc));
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
        s.Check(Area.Wrapping, "Encoding Option: TTLV Encoding", "Get wrapped, Encoding Option TTLV Encoding",
            "Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key; "
                + "Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with "
                + "Padding, TTLV Encoding); unwrap with OpenSSL; decode the TTLV",
            TtlvEncodingAsked);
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
        s.Check(Area.Wrapping, "Encoding Option: TTLV Encoding",
            "Get wrapped with no Encoding Option (the standard's default is TTLV Encoding)",
            "Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key; "
                + "Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with "
                + "Padding, no Encoding Option); unwrap with OpenSSL; decode the TTLV",
            TtlvEncodingByDefault);

        foreach (RsaWrapping wanted in RsaWrappingCases)
        {
            RsaWrapping w = wanted;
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
            s.Check(w.Area, w.Row, $"Get wrapped ({w.Variant}); unwrap with OpenSSL",
                "Register an RSA-2048 public key made here (with the parameters as its Cryptographic Parameters) "
                    + "and an AES-256 key; Activate; Get (Key Wrapping "
                    + "Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL",
                x => RsaGetWrapped(x, w));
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
        s.Check(Area.Wrapping, "Wrapped for a cloud (RSA-OAEP, then RFC 5649)", "a private key, PKCS#8; unwrap with OpenSSL",
            "Register an RSA-2048 pair made here; Activate; Register a public key; Create an AES-256 "
                + "key; Get it wrapped (RSA-OAEP, SHA-256); Get the private key wrapped by it (PKCS#8, AES "
                + "Key Wrap with Padding); unwrap both with OpenSSL",
            WrappedForACloud);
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
        s.Check(Area.Wrapping, "RSA-OAEP", "Register a key wrapped with OpenSSL (SHA-256); Get it unwrapped",
            "Register an RSA-2048 pair made here; wrap a key with OpenSSL (RSA-OAEP, SHA-256); Register (the wrapped "
                + "bytes; Key Wrapping Data naming the private key); Get (Key Wrap Type Not Wrapped)",
            RsaRegisterWrapped);

        WrappingPairRow[] pairs = [
            new WrappingPairRow("ECIES (NIST curves)", "P-256", CryptographicAlgorithm.Ec, RecommendedCurve.P256),
            new WrappingPairRow("Salsa sealed box (X25519)", "X25519", CryptographicAlgorithm.Ecdh,
                RecommendedCurve.Curve25519),
        ];
        foreach (WrappingPairRow wanted in pairs)
        {
            WrappingPairRow w = wanted;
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
            s.Check(Area.VendorCosmian, w.Row,
                $"Get wrapped with a {w.Variant} public key; Import it back with the private key",
                "Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: Encrypt, the "
                    + "public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped block naming the "
                    + "private key); Get",
                x => WrapWithPair(x, w));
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
        s.Check(Area.Wrapping, "Wrapping Method: MAC/sign", "Get with a MAC over the key",
            "Register an HMAC-SHA256 key (with the parameters as its Cryptographic Parameters) and an "
                + "AES-256 key; Activate; Get (Key Wrapping Specification: MAC/sign, "
                + "MAC/Signature Key Information, No Encoding); compare the key and the MAC with OpenSSL",
            GetWithMac);
    }
}
