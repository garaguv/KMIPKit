#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Numerics;
using System.Security.Cryptography;
using KmipKit;
using KmipKit.Spec;
using KmipAttributes = KmipKit.Attributes;

namespace KmipKit.Verify.Checks;

/// <summary>
/// Managed objects, base objects, transparent key structures and key format types.
/// </summary>
public static class Objects
{
    private const uint SignUsage = CryptographicUsageMask.Sign;
    private const uint VerifyUsage = CryptographicUsageMask.Verify;
    private const uint PrivateUsage = SignUsage | CryptographicUsageMask.Decrypt | CryptographicUsageMask.UnwrapKey;
    private const uint PublicUsage = VerifyUsage | CryptographicUsageMask.Encrypt | CryptographicUsageMask.WrapKey;

    private static readonly Ec.Curve Curve = Ec.Curve.P256;

    public static void Run(Session s)
    {
        ObjectTypes(s);
        BaseObjects(s);
        TransparentKeys(s);
        SymmetricFormats(s);
        RsaFormats(s);
        EcFormats(s);
        OtherFormats(s);
    }

    // ---- Small things

    private static Item BigInt(uint tag, BigInteger value) =>
        Item.BigInteger(tag, value.ToByteArray(isUnsigned: false, isBigEndian: true));

    private static BigInteger? NumberOf(Item material, uint tag)
    {
        byte[]? bytes = Kit.ChildBytes(material, tag);
        return bytes is not null ? new BigInteger(bytes, isUnsigned: true, isBigEndian: true) : null;
    }

    private static byte[] Joined(byte[] first, byte[] second)
    {
        byte[] output = new byte[first.Length + second.Length];
        Buffer.BlockCopy(first, 0, output, 0, first.Length);
        Buffer.BlockCopy(second, 0, output, first.Length, second.Length);
        return output;
    }

    private static byte[] OrEmpty(byte[]? bytes) => bytes ?? Array.Empty<byte>();

    private static int ChildInteger(Item? parent, uint tag) => parent?.Child(tag)?.IntegerValue ?? -1;

    private static void ExpectObject(Item? obj, uint tag) =>
        Session.Ensure(obj is not null && obj.Tag == tag, () => $"Get returned a {Kit.Describe(obj)}");

    private static string FormatName(uint format) => Kit.EnumName(Tag.KeyFormatType, format);

    private static uint FormatOf(Item? block) => Kit.ChildEnumeration(block, Tag.KeyFormatType);

    private static void ExpectFormat(Item? block, uint format)
    {
        uint found = FormatOf(block);
        Session.Ensure(found == format,
            () => $"the key came in the format {FormatName(found)}, expected {FormatName(format)}");
    }

    private static Ec.Curve CurveOf(uint recommended)
    {
        Ec.Curve? curve = Ec.Curve.OfRecommended(recommended);
        if (curve is null)
        {
            throw Fail.Wrong($"the key is on the curve {Kit.EnumName(Tag.RecommendedCurve, recommended)}");
        }
        return curve;
    }

    // ---- Keys out of key blocks

    private static readonly uint[] RsaFields = [
        Tag.Modulus, Tag.PublicExponent, Tag.PrivateExponent, Tag.P, Tag.Q,
        Tag.PrimeExponentP, Tag.PrimeExponentQ, Tag.CrtCoefficient,
    ];

    /// <summary>
    /// The private key a key block holds, read as its format says (PKCS#8,
    /// PKCS#1, SEC 1, Transparent RSA or EC), whose numbers must fit together.
    /// </summary>
    public static Local.LocalPrivateKey PrivateOf(Session s, Item block)
    {
        Local.LocalPrivateKey key = ReadPrivate(block);
        Session.Ensure(Local.Works(key), "the private key does not belong to its public key");
        return key;
    }

    private static Local.LocalPrivateKey ReadPrivate(Item block)
    {
        uint format = FormatOf(block);
        Item? material = Kit.KeyMaterial(block);
        if (material is not null && material.Type == ItemType.ByteString && material.BytesValue is not null)
        {
            try
            {
                return Local.PrivateKeyFromDer(material.BytesValue, format);
            }
            catch (Fail f)
            {
                throw Fail.Wrong($"OpenSSL cannot read the {FormatName(format)} private key: {f.Message}");
            }
        }
        if (material is not null && material.Type == ItemType.Structure
            && format == KeyFormatType.TransparentRsaPrivateKey
            && material.Child(Tag.Modulus) is not null
            && material.Child(Tag.PrivateExponent) is not null
            && material.Child(Tag.PublicExponent) is not null)
        {
            byte[]?[] numbers = new byte[]?[RsaFields.Length];
            bool all = true;
            for (int i = 0; i < RsaFields.Length; i++)
            {
                numbers[i] = Kit.ChildBytes(material, RsaFields[i]);
                all &= numbers[i] is not null;
            }
            return all
                ? Local.RsaPrivate(numbers[0]!, numbers[1]!, numbers[2]!, numbers[3]!, numbers[4]!, numbers[5]!,
                    numbers[6]!, numbers[7]!)
                : Local.RsaPrivate(numbers[0]!, numbers[1]!, numbers[2]!);
        }
        if (material is not null && material.Type == ItemType.Structure
            && format == KeyFormatType.TransparentEcPrivateKey && material.Child(Tag.D) is not null)
        {
            Ec.Curve curve = CurveOf(Kit.ChildEnumeration(material, Tag.RecommendedCurve));
            return Local.EcPrivate(curve, Kit.ChildBytes(material, Tag.D)!);
        }
        throw Fail.Wrong($"the {FormatName(format)} key block does not hold a private key this suite can read");
    }

    public static Local.LocalPublicKey PublicOf(Session s, Item block)
    {
        uint format = FormatOf(block);
        Item? material = Kit.KeyMaterial(block);
        if (material is not null && material.Type == ItemType.ByteString && material.BytesValue is not null)
        {
            try
            {
                return format == KeyFormatType.Pkcs1 ? Local.RsaPublicFromPkcs1(material.BytesValue)
                    : Local.PublicKeyFromDer(material.BytesValue);
            }
            catch (Fail f)
            {
                throw Fail.Wrong($"OpenSSL cannot read the {FormatName(format)} public key: {f.Message}");
            }
        }
        if (material is not null && material.Type == ItemType.Structure
            && format == KeyFormatType.TransparentRsaPublicKey
            && material.Child(Tag.Modulus) is not null
            && material.Child(Tag.PublicExponent) is not null)
        {
            return Local.RsaPublic(Kit.ChildBytes(material, Tag.Modulus)!, Kit.ChildBytes(material, Tag.PublicExponent)!);
        }
        if (material is not null && material.Type == ItemType.Structure
            && format == KeyFormatType.TransparentEcPublicKey && material.Child(Tag.QString) is not null)
        {
            Ec.Curve curve = CurveOf(Kit.ChildEnumeration(material, Tag.RecommendedCurve));
            return Local.EcPublic(curve, Kit.ChildBytes(material, Tag.QString)!);
        }
        throw Fail.Wrong($"the {FormatName(format)} key block does not hold a public key this suite can read");
    }

    private static void SameKey(Local.LocalKey found, Local.LocalKey expected) =>
        Session.Ensure(Local.PublicEquals(found, expected), "the key returned is not the key that was stored");

    private static Local.LocalKey KeyOf(Session s, Item block, bool isPrivate) =>
        isPrivate ? PrivateOf(s, block) : PublicOf(s, block);

    private static void GetIsKey(Session s, string id, uint asked, uint expected, bool isPrivate, Local.LocalKey key)
    {
        Item block = Kit.GetBlock(s, id, asked);
        if (expected != 0)
        {
            ExpectFormat(block, expected);
        }
        SameKey(KeyOf(s, block, isPrivate), key);
    }

    /// <summary>The public key <paramref name="id"/> of the server.</summary>
    private static Local.LocalPublicKey PublicKey(Session s, string id)
    {
        byte[] der = Kit.PublicKeyInfo(s, id);
        try
        {
            return Local.PublicKeyFromDer(der);
        }
        catch (Fail f)
        {
            throw Fail.Wrong($"OpenSSL cannot read the public key: {f.Message}");
        }
    }

    /// <summary>
    /// KMIP says of PKCS#8 that it is an encoded private key: a server that refuses to have a
    /// public key so does nothing wrong. The first time, the standard way, it may be refused
    /// for something else.
    /// </summary>
    private static void OfPrivateKeys(Session s, Action body)
    {
        try
        {
            body();
        }
        catch (Fail f) when (f.WasRefused && s.Way == Way.Flexible)
        {
            throw new Fail(Outcome.NotInVersion($"KMIP has PKCS#8 for private keys only ({f.Outcome})"));
        }
    }

    private static Kit.Pair RegisterPair(Session s, Local.LocalKeyPair key, uint algorithm, int bits)
    {
        Item privateObject = Kit.MakeKey(Tag.PrivateKey,
            Kit.MakeKeyBlock(KeyFormatType.Pkcs8, Local.PrivateKeyToPkcs8(key.Private), algorithm, bits));
        string privateId = Kit.Register(s, privateObject, Kit.KeyAttributes(algorithm, bits, PrivateUsage));
        Item publicObject = Kit.MakeKey(Tag.PublicKey,
            Kit.MakeKeyBlock(KeyFormatType.X509, Local.PublicKeyToDer(key.Public), algorithm, bits));
        string publicId = Kit.Register(s, publicObject, Kit.KeyAttributes(algorithm, bits, PublicUsage));
        Kit.Activate(s, privateId);
        Kit.Activate(s, publicId);
        return new Kit.Pair(privateId, publicId);
    }

    public static Kit.Pair RegisterRsa(Session s) =>
        RegisterPair(s, Local.Rsa(), CryptographicAlgorithm.Rsa, 2048);

    /// <summary>
    /// Registers and activates the RSA public key of the run as a wrapping key,
    /// with these Cryptographic Parameters as an attribute.
    /// </summary>
    public static string RegisterRsaPublic(Session s, Item parameters)
    {
        Item block = Kit.MakeKeyBlock(KeyFormatType.X509, Local.PublicKeyToDer(Local.Rsa().Public),
            CryptographicAlgorithm.Rsa, 2048);
        string id = Kit.Register(s, Kit.MakeKey(Tag.PublicKey, block),
            Kit.KeyAttributes(CryptographicAlgorithm.Rsa, 2048, PublicUsage).AddItem(parameters));
        Kit.Activate(s, id);
        return id;
    }

    public static Kit.Pair RegisterEc(Session s, Ec.Curve curve)
    {
        int bits = ReferenceEquals(curve, Ec.Curve.P384) ? 384
            : ReferenceEquals(curve, Ec.Curve.P521) ? 521
            : 256;
        return RegisterPair(s, Local.EcPair(curve), CryptographicAlgorithm.Ec, bits);
    }

    // ---- Managed objects

    private static void SymmetricCreateAndGet(Session s)
    {
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        ExpectObject(Kit.Get(s, id), Tag.SymmetricKey);
    }

    private static void SymmetricRegisterAndGet(Session s)
    {
        byte[] material = Kit.Bytes(20, 32);
        string id = Kit.RegisterSymmetric(s, CryptographicAlgorithm.Aes, material, Kit.CipherUsage);
        Session.Ensure(Kit.GetBytes(s, id).AsSpan().SequenceEqual(material), "Get returned other key material");
    }

    internal static Item PasswordObject(uint format, byte[] secret) =>
        Item.Structure(Tag.SecretData, Item.Enumeration(Tag.SecretDataType, SecretDataType.Password),
            Kit.MakeKeyBlock(format, secret, 0, 0));

    private static void SecretRegisterAndGet(Session s)
    {
        byte[] secret = Kit.Text("a secret that is not a key");
        KmipAttributes attributes = new KmipAttributes().AddMask(Tag.CryptographicUsageMask, CryptographicUsageMask.DeriveKey);
        string id = Kit.Register(s, PasswordObject(KeyFormatType.Raw, secret), attributes);
        Item? got = Kit.Get(s, id);
        ExpectObject(got, Tag.SecretData);
        uint type = Kit.ChildEnumeration(got, Tag.SecretDataType);
        Session.Ensure(type == SecretDataType.Password,
            () => $"the Secret Data Type is {Kit.EnumName(Tag.SecretDataType, type)}");
        Session.Ensure(Kit.BlockBytes(got!.Child(Tag.KeyBlock)!).AsSpan().SequenceEqual(secret),
            "Get returned another secret");
    }

    private static void SecretCreateAndGet(Session s)
    {
        KmipAttributes attributes = new KmipAttributes().AddInteger(Tag.CryptographicLength, 256)
            .AddMask(Tag.CryptographicUsageMask, CryptographicUsageMask.DeriveKey).AddName(s.Name());
        string id = Kit.TextOf(s.Go("Create",
            new CreateRequest().WithObjectType(ObjectType.SecretData).WithAttributes(attributes)).UniqueIdentifier)!;
        s.Track(id);
        Item? got = Kit.Get(s, id);
        ExpectObject(got, Tag.SecretData);
        byte[] bytes = Kit.BlockBytes(got!.Child(Tag.KeyBlock)!);
        Session.Ensure(bytes.Length == 32, () => $"the secret has {bytes.Length} bytes, expected 32");
    }

    private static void PrivateCreateAndGet(Session s)
    {
        Kit.Pair pair = Kit.CreateKeyPair(s, CryptographicAlgorithm.Rsa, 2048, 0, SignUsage, VerifyUsage);
        Item privateBlock = Kit.GetBlock(s, pair.PrivateId, 0);
        Local.LocalPrivateKey privateKey = PrivateOf(s, privateBlock);
        Item publicBlock = Kit.GetBlock(s, pair.PublicId, 0);
        SameKey(privateKey, PublicOf(s, publicBlock));
    }

    private static void PrivateRegisterAndGet(Session s)
    {
        Kit.Pair pair = RegisterRsa(s);
        Item? obj = Kit.Get(s, pair.PrivateId);
        ExpectObject(obj, Tag.PrivateKey);
        SameKey(PrivateOf(s, Kit.KeyBlock(obj)!), Local.Rsa().Private);
    }

    private static void PublicRegisterAndGet(Session s)
    {
        Kit.Pair pair = RegisterRsa(s);
        Item? obj = Kit.Get(s, pair.PublicId);
        ExpectObject(obj, Tag.PublicKey);
        SameKey(PublicOf(s, Kit.KeyBlock(obj)!), Local.Rsa().Private);
    }

    internal static Item CertificateObject(byte[] der) =>
        Item.Structure(Tag.Certificate, Item.Enumeration(Tag.CertificateType, CertificateType.X509),
            Item.Bytes(Tag.CertificateValue, der));

    private static void CertificateRegisterAndGet(Session s)
    {
        byte[] der = Local.Certificate(Local.Rsa(), "kmipkit-interop-certificate");
        string id = Kit.Register(s, CertificateObject(der), null);
        Item? got = Kit.Get(s, id);
        ExpectObject(got, Tag.Certificate);
        uint type = Kit.ChildEnumeration(got, Tag.CertificateType);
        Session.Ensure(type == CertificateType.X509,
            () => $"the Certificate Type is {Kit.EnumName(Tag.CertificateType, type)}");
        byte[]? value = Kit.ChildBytes(got, Tag.CertificateValue);
        Session.Ensure(value is not null && value.AsSpan().SequenceEqual(der),
            "Get returned another certificate");
    }

    private static void RequestRegisterAndGet(Session s)
    {
        byte[] der = Local.CertificateRequest(Local.Rsa(), "kmipkit-interop-request");
        Item obj = Item.Structure(Tag.CertificateRequest,
            Item.Enumeration(Tag.CertificateRequestType, CertificateRequestType.Pkcs10),
            Item.Bytes(Tag.CertificateRequestValue, der));
        string id = Kit.Register(s, obj, null);
        Item? got = Kit.Get(s, id);
        ExpectObject(got, Tag.CertificateRequest);
        uint type = Kit.ChildEnumeration(got, Tag.CertificateRequestType);
        Session.Ensure(type == CertificateRequestType.Pkcs10,
            () => $"the Certificate Request Type is {Kit.EnumName(Tag.CertificateRequestType, type)}");
        byte[]? value = Kit.ChildBytes(got, Tag.CertificateRequestValue);
        Session.Ensure(value is not null && value.AsSpan().SequenceEqual(der),
            "Get returned another certificate request");
    }

    private const uint VendorOpaqueDataType = 0x80000001u;

    internal static void OpaqueRegisterAndGet(Session s, uint opaqueDataType)
    {
        byte[] value = Kit.Bytes(21, 100);
        Item obj = Item.Structure(Tag.OpaqueObject, Item.Enumeration(Tag.OpaqueDataType, opaqueDataType),
            Item.Bytes(Tag.OpaqueDataValue, value));
        string id = Kit.Register(s, obj, null);
        Item? got = Kit.Get(s, id);
        ExpectObject(got, Tag.OpaqueObject);
        byte[]? gotBytes = Kit.ChildBytes(got, Tag.OpaqueDataValue);
        Session.Ensure(gotBytes is not null && gotBytes.AsSpan().SequenceEqual(value), "Get returned other data");
        uint type = Kit.ChildEnumeration(got, Tag.OpaqueDataType);
        Session.Ensure(type == opaqueDataType,
            () => string.Format(CultureInfo.InvariantCulture, "the Opaque Data Type is 0x{0:X8}", type));
    }

    private static void SplitRegisterAndGet(Session s)
    {
        byte[] material = Kit.Bytes(22, 32);
        Item obj = Item.Structure(Tag.SplitKey, Item.Integer(Tag.SplitKeyParts, 3),
            Item.Integer(Tag.KeyPartIdentifier, 1), Item.Integer(Tag.SplitKeyThreshold, 3),
            Item.Enumeration(Tag.SplitKeyMethod, SplitKeyMethod.Xor),
            Kit.MakeKeyBlock(KeyFormatType.Raw, material, CryptographicAlgorithm.Aes, 256));
        string id = Kit.Register(s, obj, Kit.KeyAttributes(CryptographicAlgorithm.Aes, 256, Kit.CipherUsage));
        Item? got = Kit.Get(s, id);
        ExpectObject(got, Tag.SplitKey);
        int parts = ChildInteger(got, Tag.SplitKeyParts);
        int part = ChildInteger(got, Tag.KeyPartIdentifier);
        int threshold = ChildInteger(got, Tag.SplitKeyThreshold);
        uint method = Kit.ChildEnumeration(got, Tag.SplitKeyMethod);
        Session.Ensure(parts == 3 && part == 1 && threshold == 3 && method == SplitKeyMethod.Xor,
            () => $"the split key came back with other values: Split Key Parts {parts}, Key Part Identifier "
                + $"{part}, Split Key Threshold {threshold}, Split Key Method "
                + Kit.EnumName(Tag.SplitKeyMethod, method));
        Session.Ensure(Kit.BlockBytes(got!.Child(Tag.KeyBlock)!).AsSpan().SequenceEqual(material),
            "Get returned other key material");
    }

    private static void PgpCreateGetRegister(Session s)
    {
        KmipAttributes attributes = new KmipAttributes()
            .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Rsa)
            .AddInteger(Tag.CryptographicLength, 2048).AddName(s.Name());
        string id = Kit.TextOf(s.Go("Create",
            new CreateRequest().WithObjectType(ObjectType.PgpKey).WithAttributes(attributes)).UniqueIdentifier)!;
        s.Track(id);
        Item? key = Kit.Get(s, id);
        ExpectObject(key, Tag.PgpKey);
        int version = ChildInteger(key, Tag.PgpKeyVersion);
        s.Note($"PGP Key Version {version}, key block format {FormatName(FormatOf(key!.Child(Tag.KeyBlock)))}");
        string copy = Kit.Register(s, key, null);
        Item? again = Kit.Get(s, copy);
        ExpectObject(again, Tag.PgpKey);
        int copied = ChildInteger(again, Tag.PgpKeyVersion);
        Session.Ensure(copied == version, () => $"the registered copy has PGP Key Version {copied}");
        Session.Ensure(Equals(Kit.KeyMaterial(again!.Child(Tag.KeyBlock)), Kit.KeyMaterial(key.Child(Tag.KeyBlock))),
            "the registered copy has other key material");
    }

    /// <summary>A public key of RFC 4880, with the name <c>kmipkit-interop</c>: a new one, of nobody.</summary>
    private static readonly byte[] OpenPgp = System.Text.Encoding.ASCII.GetBytes(string.Join('\n',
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

    /// <summary>
    /// The packets of an OpenPGP key, armored or not. A server may write the armor
    /// again: other lines, other headers, no checksum (RFC 9580, 6.1).
    /// </summary>
    private static byte[] OpenPgpPackets(byte[] key)
    {
        string armor = System.Text.Encoding.Latin1.GetString(key).Trim();
        if (!armor.StartsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----", StringComparison.Ordinal))
        {
            return key;
        }
        IEnumerable<string> body = armor.Split('\n').Select(line => line.Trim()).Where(line =>
            !line.StartsWith("-----", StringComparison.Ordinal) && !line.StartsWith('=') && !line.Contains(':'));
        try
        {
            return Convert.FromBase64String(string.Concat(body));
        }
        catch (FormatException)
        {
            return [];
        }
    }

    private static void PgpRegisterMadeHere(Session s)
    {
        uint rsa = CryptographicAlgorithm.Rsa;
        Item obj = Item.Structure(Tag.PgpKey, Item.Integer(Tag.PgpKeyVersion, 4),
            Kit.MakeKeyBlock(KeyFormatType.Raw, OpenPgp, rsa, 2048));
        string id = Kit.Register(s, obj, Kit.KeyAttributes(rsa, 2048, CryptographicUsageMask.Verify));
        Item? key = Kit.Get(s, id);
        ExpectObject(key, Tag.PgpKey);
        int version = ChildInteger(key, Tag.PgpKeyVersion);
        Session.Ensure(version == 4, () => $"the key returned has PGP Key Version {version}");
        Session.Ensure(OpenPgpPackets(Kit.KeyBytes(s, key!) ?? []).AsSpan().SequenceEqual(OpenPgpPackets(OpenPgp)),
            "the key returned is not the key that was stored");
    }

    private static void ObjectTypes(Session s)
    {
        const Area area = Area.ObjectType;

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
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.Check(area, "Symmetric Key", "Create and Get", "Create (Symmetric Key, AES-256); Get",
            SymmetricCreateAndGet);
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
        s.Check(area, "Symmetric Key", "Register and Get", "Register (Symmetric Key, Raw); Get",
            SymmetricRegisterAndGet);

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
        s.Check(area, "Secret Data", "Register and Get", "Register (Secret Data, Password, Raw); Get",
            SecretRegisterAndGet);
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
        s.Check(area, "Secret Data", "Create and Get", "Create (Secret Data, Cryptographic Length 256); Get",
            SecretCreateAndGet);
        s.Also(Area.KeyGeneration, "Secret Data (Create)");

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
        s.Check(area, "Private Key", "Create Key Pair and Get", "Create Key Pair (RSA 2048); Get the private key",
            PrivateCreateAndGet);
        s.Also(area, "Public Key");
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
        //           <KeyMaterial type="ByteString" value="(1216 bytes)"/>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //         <CryptographicLength type="Integer" value="2048"/>
        //       </KeyBlock>
        //     </PrivateKey>
        //   </RequestPayload>
        s.Check(area, "Private Key", "Register and Get", "Register (Private Key, RSA 2048, PKCS#8); Get",
            PrivateRegisterAndGet);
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
        s.Check(area, "Public Key", "Register and Get",
            "Register (Public Key, RSA 2048, SubjectPublicKeyInfo as X.509); Get", PublicRegisterAndGet);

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
        s.Check(area, "Certificate", "Register and Get", "Register (Certificate, X.509 DER); Get",
            CertificateRegisterAndGet);
        s.Also(Area.KeyFormat, "Certificate: X.509");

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
        s.Check(area, "Certificate Request", "Register and Get", "Register (Certificate Request, PKCS#10 DER); Get",
            RequestRegisterAndGet);
        s.Also(Area.KeyFormat, "Certificate Request: PKCS#10");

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
        s.Check(area, "Opaque Object", "Register and Get", "Register (Opaque Object, a vendor Opaque Data Type); Get",
            x => OpaqueRegisterAndGet(x, VendorOpaqueDataType));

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
        s.Check(area, "Split Key", "Register and Get",
            "Register (Split Key: part 1 of 3, threshold 3, XOR, Raw key block); Get", SplitRegisterAndGet);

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
        s.Check(area, "PGP Key", "Create, Get, and Register what Get returned",
            "Create (PGP Key, RSA 2048); Get; Register (PGP Key, the same key block); Get",
            PgpCreateGetRegister);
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
        s.Check(area, "PGP Key", "Register a key block made here",
            "Register (PGP Key, version 4, an ASCII-armored public key of RFC 4880); Get, which gives the same "
                + "key", PgpRegisterMadeHere);
    }

    // ---- Base objects

    private static void VendorAttribute(Session s)
    {
        Item vendor = Item.Structure(Tag.Attribute, Item.Text(Tag.VendorIdentification, "kmipkit"),
            Item.Text(Tag.AttributeName, "interop-note"), Item.Text(Tag.AttributeValue, "set by the client"));
        KmipAttributes attributes = new KmipAttributes()
            .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
            .AddInteger(Tag.CryptographicLength, 256).AddMask(Tag.CryptographicUsageMask, Kit.CipherUsage)
            .AddItem(vendor);
        string id = Kit.TextOf(s.Go("Create",
            new CreateRequest().WithObjectType(ObjectType.SymmetricKey).WithAttributes(attributes)).UniqueIdentifier)!;
        s.Track(id);

        Item reference = Item.Structure(Tag.AttributeReference, Item.Text(Tag.VendorIdentification, "kmipkit"),
            Item.Text(Tag.AttributeName, "interop-note"));
        GetAttributesResponse answer = s.Go("Get Attributes",
            new GetAttributesRequest().WithUniqueIdentifier(id).WithAttributeReferences([reference]));
        IReadOnlyList<Item> found = answer.Attributes?.Items ?? Array.Empty<Item>();
        Session.Ensure(Kit.ItemsContain(found, vendor), () => $"Get Attributes returned {Kit.ItemsLine(found)}");
    }

    private static void CredentialInHeader(Session s)
    {
        Item credential = Item.Structure(Tag.Credential,
            Item.Enumeration(Tag.CredentialType, CredentialType.UsernameAndPassword),
            Item.Structure(Tag.CredentialValue, Item.Text(Tag.Username, "kmipkit-interop-user"),
                Item.Text(Tag.Password, "not checked by a server that trusts the certificate")));
        try
        {
            s.WithCredential(credential);
            s.Go("Query", new QueryRequest().WithQueryFunctions([QueryFunction.QueryServerInformation]));
        }
        finally
        {
            s.Reconnect();
        }
    }

    private static void DeviceInHeader(Session s)
    {
        Item credential = Item.Structure(Tag.Credential,
            Item.Enumeration(Tag.CredentialType, CredentialType.Device),
            Item.Structure(Tag.CredentialValue,
                Item.Text(Tag.DeviceSerialNumber, "kmipkit-interop-serial"),
                Item.Text(Tag.Password, "not checked by a server that trusts the certificate"),
                Item.Text(Tag.DeviceIdentifier, "kmipkit-interop-device"),
                Item.Text(Tag.NetworkIdentifier, "kmipkit-interop-network"),
                Item.Text(Tag.MachineIdentifier, "kmipkit-interop-machine"),
                Item.Text(Tag.MediaIdentifier, "kmipkit-interop-media")));
        try
        {
            s.WithCredential(credential);
            s.Go("Query", new QueryRequest().WithQueryFunctions([QueryFunction.QueryServerInformation]));
        }
        finally
        {
            s.Reconnect();
        }
    }

    private static void NoCredential(Session s)
    {
        if (Options.Option("username") is null)
        {
            s.Note("no request of this run has a Credential (no --username)");
        }
        s.SetReach(new Reach(null, null, null, true, null));
        s.Go("Query", new QueryRequest().WithQueryFunctions([QueryFunction.QueryServerInformation]));
    }

    private static void NonceFromClient(Session s)
    {
        byte[] material = Kit.Bytes(24, 32);
        string id = Kit.RegisterSymmetric(s, CryptographicAlgorithm.Aes, material, Kit.CipherUsage);
        byte[] plaintext = Kit.Text("the nonce is the client's");
        byte[] iv = Kit.Bytes(25, 12);
        EncryptResponse encrypted = s.Go("Encrypt", new EncryptRequest().WithUniqueIdentifier(id).WithData(plaintext)
            .WithCryptographicParameters(Kit.Mode(CryptographicAlgorithm.Aes, BlockCipherMode.Gcm, 0))
            .WithIvCounterNonce(iv));
        Local.Sealed sealedData = Local.Seal(Local.AesGcmFor(material), material, iv, Array.Empty<byte>(), plaintext);
        Session.Ensure(encrypted.Data is not null && encrypted.Data.AsSpan().SequenceEqual(sealedData.Ciphertext),
            "the ciphertext is not AES-GCM under the IV the client gave");
        Session.Ensure(encrypted.AuthenticatedEncryptionTag is not null
            && encrypted.AuthenticatedEncryptionTag.AsSpan().SequenceEqual(sealedData.Tag),
            "the tag is not the one OpenSSL computes");
    }

    private static void AdditionalData(Session s)
    {
        byte[] material = Kit.Bytes(26, 32);
        string id = Kit.RegisterSymmetric(s, CryptographicAlgorithm.Aes, material, Kit.CipherUsage);
        byte[] plaintext = Kit.Text("bound to its header");
        byte[] aad = Kit.Text("header");
        EncryptResponse encrypted = s.Go("Encrypt", new EncryptRequest().WithUniqueIdentifier(id).WithData(plaintext)
            .WithCryptographicParameters(Kit.Gcm())
            .WithAuthenticatedEncryptionAdditionalData(aad));
        byte[]? ciphertext = encrypted.Data;
        byte[]? iv = encrypted.IvCounterNonce;
        byte[]? tag = encrypted.AuthenticatedEncryptionTag;
        Session.Ensure(ciphertext is not null, "no Data");
        Session.Ensure(iv is not null, "no IV/Counter/Nonce");
        Session.Ensure(tag is not null, "no Authenticated Encryption Tag");
        Kit.IsSealed(iv!, tag!);
        byte[]? opened;
        try
        {
            opened = Local.Open(Local.AesGcmFor(material), material, iv!, aad, ciphertext!, tag!);
        }
        catch (Fail)
        {
            opened = null;
        }
        Session.Ensure(opened is not null && opened.AsSpan().SequenceEqual(plaintext),
            "OpenSSL cannot open the ciphertext with the same additional data");
        DecryptRequest request = new DecryptRequest().WithUniqueIdentifier(id).WithData(ciphertext!)
            .WithCryptographicParameters(Kit.Mode(CryptographicAlgorithm.Aes, BlockCipherMode.Gcm, 0))
            .WithIvCounterNonce(iv).WithAuthenticatedEncryptionTag(tag);
        byte[]? same = s.Go("Decrypt with the same additional data",
            request.WithAuthenticatedEncryptionAdditionalData(aad)).Data;
        Session.Ensure(same is not null && same.AsSpan().SequenceEqual(plaintext), "Decrypt returned other data");
        try
        {
            s.Go("Decrypt with other additional data",
                request.WithAuthenticatedEncryptionAdditionalData(Kit.Text("another header")));
        }
        catch (Fail f)
        {
            if (!f.WasRefused)
            {
                throw;
            }
            s.Note("Decrypt with other additional data: " + f.RefusalReason);
            return;
        }
        throw Fail.Wrong("Decrypt accepted other additional data");
    }

    private static void HashInParts(Session s)
    {
        Item parameters = new Kit.Parameters().Hash(HashingAlgorithm.Sha256).ToItem();
        HashResponse first = s.Go("Hash (Init)",
            new HashRequest().WithCryptographicParameters(parameters).WithData(Kit.Text("a")).WithInitIndicator(true));
        byte[]? correlation = first.CorrelationValue;
        Session.Ensure(correlation is not null, "no Correlation Value after Init Indicator");
        byte[]? middle = s.Go("Hash (middle)",
            new HashRequest().WithCryptographicParameters(parameters).WithData(Kit.Text("b"))
                .WithCorrelationValue(correlation)).CorrelationValue;
        HashResponse last = s.Go("Hash (Final)", new HashRequest().WithCryptographicParameters(parameters)
            .WithData(Kit.Text("c")).WithCorrelationValue(middle ?? correlation).WithFinalIndicator(true));
        byte[] expected = Local.Hashed(HashingAlgorithm.Sha256, Kit.Text("abc"))!;
        Session.Ensure(last.Data is not null && last.Data.AsSpan().SequenceEqual(expected),
            "the digest of the parts is not SHA-256 of the whole");
    }

    private static void MacInParts(Session s)
    {
        byte[] material = Kit.Bytes(27, 32);
        string id = Kit.RegisterSymmetric(s, CryptographicAlgorithm.HmacSha256, material, Kit.MacUsage);
        Item parameters = Kit.Padded(CryptographicAlgorithm.HmacSha256, 0, 0);
        MacResponse first = s.Go("MAC (Init)", new MacRequest().WithUniqueIdentifier(id).WithData(Kit.Text("one "))
            .WithCryptographicParameters(parameters).WithInitIndicator(true));
        byte[]? correlation = first.CorrelationValue;
        Session.Ensure(correlation is not null, "no Correlation Value after Init Indicator");
        byte[]? middle = s.Go("MAC (middle)", new MacRequest().WithUniqueIdentifier(id).WithData(Kit.Text("two "))
            .WithCryptographicParameters(parameters).WithCorrelationValue(correlation)).CorrelationValue;
        MacResponse last = s.Go("MAC (Final)", new MacRequest().WithUniqueIdentifier(id).WithData(Kit.Text("three"))
            .WithCryptographicParameters(parameters).WithCorrelationValue(middle ?? correlation).WithFinalIndicator(true));
        byte[] expected = Local.Hmac(HashingAlgorithm.Sha256, material, Kit.Text("one two three"))!;
        Session.Ensure(last.MacData is not null && last.MacData.AsSpan().SequenceEqual(expected),
            "the MAC of the parts is not the MAC of the whole");
    }

    private static void CipherInParts(Session s)
    {
        byte[] material = Kit.Bytes(28, 32);
        string id = Kit.RegisterSymmetric(s, CryptographicAlgorithm.Aes, material, Kit.CipherUsage);
        byte[] iv = Kit.Bytes(29, 16);
        Item parameters = Kit.Mode(CryptographicAlgorithm.Aes, BlockCipherMode.Cbc, PaddingMethod.Pkcs5);
        byte[] head = Kit.Bytes(30, 32);
        byte[] tail = Kit.Bytes(31, 20);

        EncryptResponse first = s.Go("Encrypt (Init)", new EncryptRequest().WithUniqueIdentifier(id).WithData(head)
            .WithCryptographicParameters(parameters).WithIvCounterNonce(iv).WithInitIndicator(true));
        Session.Ensure(first.CorrelationValue is not null, "no Correlation Value after Init Indicator");
        EncryptResponse last = s.Go("Encrypt (Final)", new EncryptRequest().WithUniqueIdentifier(id).WithData(tail)
            .WithCryptographicParameters(parameters).WithCorrelationValue(first.CorrelationValue).WithFinalIndicator(true));
        byte[] ciphertext = Joined(OrEmpty(first.Data), OrEmpty(last.Data));
        byte[] whole = Joined(head, tail);
        byte[] expected = Local.Crypt(Local.Ciphers.Aes256Cbc, Local.Mode.Encrypt, material, iv, whole, true);
        Session.Ensure(ciphertext.AsSpan().SequenceEqual(expected),
            "the ciphertext of the parts is not the ciphertext of the whole");

        byte[] encryptedHead = ciphertext[..32];
        byte[] encryptedTail = ciphertext[32..];
        DecryptResponse firstPlain = s.Go("Decrypt (Init)", new DecryptRequest().WithUniqueIdentifier(id)
            .WithData(encryptedHead).WithCryptographicParameters(parameters).WithIvCounterNonce(iv).WithInitIndicator(true));
        Session.Ensure(firstPlain.CorrelationValue is not null, "no Correlation Value after Init Indicator");
        DecryptResponse lastPlain = s.Go("Decrypt (Final)", new DecryptRequest().WithUniqueIdentifier(id)
            .WithData(encryptedTail).WithCryptographicParameters(parameters)
            .WithCorrelationValue(firstPlain.CorrelationValue).WithFinalIndicator(true));
        byte[] plaintext = Joined(OrEmpty(firstPlain.Data), OrEmpty(lastPlain.Data));
        Session.Ensure(plaintext.AsSpan().SequenceEqual(whole),
            "the plaintext of the parts is not the plaintext of the whole");
    }

    private static void BaseObjects(Session s)
    {
        const Area area = Area.BaseObject;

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
        s.Check(area, "Attribute", "a vendor attribute, set with Create and read back",
            "Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String);"
                + " Get Attributes (Attribute Reference: vendor, name)",
            VendorAttribute);
        s.Also(Area.Attribute, "Vendor Attribute");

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
        s.Check(area, "Credential", "Username and Password in the request header",
            "Query with a Credential (Username and Password)", CredentialInHeader);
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
        s.Check(area, "Credential", "Device in the request header",
            "Query with a Credential (Device: serial number, password, device, network, machine and media identifiers)",
            DeviceInHeader);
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
        s.Check(area, "Credential", "none in the request header",
            "Query (Server Information) without a Credential, even if --username gives one", NoCredential);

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
        s.Check(area, "Nonce", "IV/Counter/Nonce given by the client",
            "Register (AES-256); Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes); compare with OpenSSL",
            NonceFromClient);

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
        s.Check(area, "Authenticated Encryption Additional Data", "AES-GCM with additional data",
            "Register (AES-256); Encrypt (AES, GCM, Random IV, Additional Data); open with OpenSSL; Decrypt with the same"
                + " Additional Data, then with other (must fail)",
            AdditionalData);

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
        s.Check(area, "Correlation Value", "Hash in three parts",
            "Hash (SHA-256, Init Indicator, \"a\"); Hash (Correlation Value, \"b\"); Hash (Correlation Value, Final"
                + " Indicator, \"c\"); compare with SHA-256 of \"abc\"",
            HashInParts);
        s.Also(area, "Init Indicator");
        s.Also(area, "Final Indicator");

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
        s.Check(area, "Correlation Value", "MAC in three parts",
            "Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final"
                + " Indicator); compare with OpenSSL",
            MacInParts);
        s.Also(area, "Init Indicator");
        s.Also(area, "Final Indicator");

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
        s.Check(area, "Correlation Value", "Encrypt and Decrypt in parts (AES-256-CBC)",
            "Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final"
                + " Indicator); the same with Decrypt; compare with OpenSSL",
            CipherInParts);
        s.Also(area, "Init Indicator");
        s.Also(area, "Final Indicator");
    }

    // ---- Transparent key structures

    private static string RegisterTransparent(Session s, uint tag, uint format, Item material, uint algorithm, int bits,
        uint usage)
    {
        Item obj = Kit.MakeKey(tag, Kit.MakeTransparentBlock(format, material, algorithm, bits));
        return Kit.Register(s, obj, Kit.KeyAttributes(algorithm, bits, usage));
    }

    private static void TransparentSymmetric(Session s)
    {
        byte[] material = Kit.Bytes(40, 32);
        Item structure = Item.Structure(Tag.KeyMaterial, Item.Bytes(Tag.Key, material));
        string id = RegisterTransparent(s, Tag.SymmetricKey, KeyFormatType.TransparentSymmetricKey, structure,
            CryptographicAlgorithm.Aes, 256, Kit.CipherUsage);
        Item block = Kit.GetBlock(s, id, KeyFormatType.Raw);
        ExpectFormat(block, KeyFormatType.Raw);
        Session.Ensure(Kit.BlockBytes(block).AsSpan().SequenceEqual(material), "Get returned other key material");
        Item transparent = Kit.GetBlock(s, id, KeyFormatType.TransparentSymmetricKey);
        ExpectFormat(transparent, KeyFormatType.TransparentSymmetricKey);
        Item? got = Kit.KeyMaterial(transparent);
        byte[]? gotKey = Kit.ChildBytes(got, Tag.Key);
        Session.Ensure(got is not null && got.Type == ItemType.Structure
            && gotKey is not null && gotKey.AsSpan().SequenceEqual(material),
            "the transparent structure holds other key material");
    }

    private static void TransparentRsaPrivate(Session s)
    {
        var key = (Local.RsaPrivateKey)Local.Rsa().Private;
        Item material = Item.Structure(Tag.KeyMaterial, BigInt(Tag.Modulus, key.Modulus),
            BigInt(Tag.PrivateExponent, key.PrivateExponent),
            BigInt(Tag.PublicExponent, key.PublicExponent), BigInt(Tag.P, key.PrimeP),
            BigInt(Tag.Q, key.PrimeQ), BigInt(Tag.PrimeExponentP, key.PrimeExponentP),
            BigInt(Tag.PrimeExponentQ, key.PrimeExponentQ),
            BigInt(Tag.CrtCoefficient, key.CrtCoefficient));
        string id = RegisterTransparent(s, Tag.PrivateKey, KeyFormatType.TransparentRsaPrivateKey, material,
            CryptographicAlgorithm.Rsa, 2048, SignUsage);
        GetIsKey(s, id, KeyFormatType.Pkcs8, 0, true, key);
        GetIsKey(s, id, KeyFormatType.TransparentRsaPrivateKey, KeyFormatType.TransparentRsaPrivateKey, true, key);
    }

    private static Session.Body TransparentGenerated(uint algorithm, int bits, uint curve, uint privateFormat,
        uint publicFormat) => s =>
    {
        Kit.Pair pair = Kit.CreateKeyPair(s, algorithm, bits, curve, SignUsage, VerifyUsage);
        Item privateBlock = Kit.GetBlock(s, pair.PrivateId, privateFormat);
        ExpectFormat(privateBlock, privateFormat);
        Item publicBlock = Kit.GetBlock(s, pair.PublicId, publicFormat);
        ExpectFormat(publicBlock, publicFormat);
        Local.LocalPrivateKey privateKey = PrivateOf(s, privateBlock);
        SameKey(privateKey, PublicOf(s, publicBlock));
    };

    private static void TransparentRsaPublic(Session s)
    {
        var key = (Local.RsaPublicKey)Local.Rsa().Public;
        Item material = Item.Structure(Tag.KeyMaterial, BigInt(Tag.Modulus, key.Modulus),
            BigInt(Tag.PublicExponent, key.PublicExponent));
        string id = RegisterTransparent(s, Tag.PublicKey, KeyFormatType.TransparentRsaPublicKey, material,
            CryptographicAlgorithm.Rsa, 2048, VerifyUsage);
        SameKey(PublicKey(s, id), key);
        GetIsKey(s, id, KeyFormatType.TransparentRsaPublicKey, KeyFormatType.TransparentRsaPublicKey, false, key);
    }

    private static void TransparentEcPrivate(Session s)
    {
        var key = (Ec.Private)Local.EcPair(Curve).Private;
        Item material = Item.Structure(Tag.KeyMaterial, Item.Enumeration(Tag.RecommendedCurve, RecommendedCurve.P256),
            BigInt(Tag.D, key.D));
        string id = RegisterTransparent(s, Tag.PrivateKey, KeyFormatType.TransparentEcPrivateKey, material,
            CryptographicAlgorithm.Ec, 256, SignUsage);
        GetIsKey(s, id, KeyFormatType.Pkcs8, 0, true, key);
        GetIsKey(s, id, KeyFormatType.TransparentEcPrivateKey, KeyFormatType.TransparentEcPrivateKey, true, key);
    }

    private static void TransparentEcPublic(Session s)
    {
        Local.LocalPublicKey key = Local.EcPair(Curve).Public;
        Item material = Item.Structure(Tag.KeyMaterial, Item.Enumeration(Tag.RecommendedCurve, RecommendedCurve.P256),
            Item.Bytes(Tag.QString, Local.EcPoint(key)));
        string id = RegisterTransparent(s, Tag.PublicKey, KeyFormatType.TransparentEcPublicKey, material,
            CryptographicAlgorithm.Ec, 256, VerifyUsage);
        GetIsKey(s, id, KeyFormatType.TransparentEcPublicKey, KeyFormatType.TransparentEcPublicKey, false, key);
    }

    private static readonly BigInteger DhP = BigInteger.Parse("0"
        + "87A8E61DB4B6663CFFBBD19C651959998CEEF608660DD0F25D2CEED4435E3B00E00DF8F1D61957D4FAF7DF4561B2AA30"
        + "16C3D91134096FAA3BF4296D830E9A7C209E0C6497517ABD5A8A9D306BCF67ED91F9E6725B4758C022E0B1EF4275BF7B"
        + "6C5BFC11D45F9088B941F54EB1E59BB8BC39A0BF12307F5C4FDB70C581B23F76B63ACAE1CAA6B7902D52526735488A0E"
        + "F13C6D9A51BFA4AB3AD8347796524D8EF6A167B5A41825D967E144E5140564251CCACB83E6B486F6B3CA3F7971506026"
        + "C0B857F689962856DED4010ABD0BE621C3A3960A54E710C375F26375D7014103A4B54330C198AF126116D2276E11715F"
        + "693877FAD7EF09CADB094AE91E1A1597", NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);

    private static readonly BigInteger DhQ = BigInteger.Parse("0"
        + "8CF83642A709A097B447997640129DA299B1A47D1EB3750BA308B0FE64F5FBD3",
        NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);

    private static readonly BigInteger DhG = BigInteger.Parse("0"
        + "3FB32C9B73134D0B2E77506660EDBD484CA7B18F21EF205407F4793A1A0BA12510DBC15077BE463FFF4FED4AAC0BB555"
        + "BE3A6C1B0C6B47B1BC3773BF7E8C6F62901228F8C28CBB18A55AE31341000A650196F931C77A57F2DDF463E5E9EC144B"
        + "777DE62AAAB8A8628AC376D282D6ED3864E67982428EBC831D14348F6F2F9193B5045AF2767164E1DFC967C1FB3F2E55"
        + "A4BD1BFFE83B9C80D052B985D182EA0ADB2A3B7313D3FE14C8484B1E052588B9B7D2BBD2DF016199ECD06E1557CD0915"
        + "B3353BBB64E0EC377FD028370DF92B52C7891428CDC67EB6184B523D1DB246C32F63078490F00EF8D647D148D4795451"
        + "5E2327CFEF98C582664B4C0F6CC41659", NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);

    /// <summary>
    /// Registers a key in a transparent structure made of numbers (DSA and
    /// DH): <paramref name="tags"/> and <paramref name="values"/> are the ones sent. Get must
    /// answer in the same format, with the same numbers; the Q of a DH key is
    /// optional, and not compared.
    /// </summary>
    private static void TransparentNumbers(Session s, uint tag, uint format, uint algorithm, uint usage,
        uint[] tags, BigInteger[] values)
    {
        var numbers = new List<Item>(tags.Length);
        for (int i = 0; i < tags.Length; i++)
        {
            numbers.Add(BigInt(tags[i], values[i]));
        }
        Item expected = Item.Structure(Tag.KeyMaterial, numbers);
        string id = RegisterTransparent(s, tag, format, expected, algorithm, 2048, usage);
        Item got = Kit.GetBlock(s, id, 0);
        ExpectFormat(got, format);
        bool dh = algorithm == CryptographicAlgorithm.Dh;
        Item? material = Kit.KeyMaterial(got);
        bool same = material is not null && material.Type == ItemType.Structure;
        for (int i = 0; same && i < tags.Length; i++)
        {
            if (dh && tags[i] == Tag.Q)
            {
                continue;
            }
            BigInteger? found = NumberOf(material!, tags[i]);
            same = found is not null && found.Value == values[i];
        }
        Session.Ensure(same, $"Get returned another {(dh ? "DH" : "DSA")} key");
    }

    private static void DsaPrivate(Session s)
    {
        var key = (Local.DsaPrivateKey)Local.Dsa().Private;
        TransparentNumbers(s, Tag.PrivateKey, KeyFormatType.TransparentDsaPrivateKey, CryptographicAlgorithm.Dsa,
            SignUsage, [Tag.P, Tag.Q, Tag.G, Tag.X], [key.P, key.Q, key.G, key.X]);
    }

    private static void DsaPublic(Session s)
    {
        var key = (Local.DsaPublicKey)Local.Dsa().Public;
        TransparentNumbers(s, Tag.PublicKey, KeyFormatType.TransparentDsaPublicKey, CryptographicAlgorithm.Dsa,
            VerifyUsage, [Tag.P, Tag.Q, Tag.G, Tag.Y], [key.P, key.Q, key.G, key.Y]);
    }

    private static BigInteger DhPrivate()
    {
        byte[] buf = new byte[(int)((DhQ.GetBitLength() + 64 + 7) / 8)];
        RandomNumberGenerator.Fill(buf);
        var x = new BigInteger(buf, isUnsigned: true, isBigEndian: true);
        return Ec.Mod(x, DhQ - BigInteger.One) + BigInteger.One;
    }

    private static void DhPrivateKey(Session s) =>
        TransparentNumbers(s, Tag.PrivateKey, KeyFormatType.TransparentDhPrivateKey, CryptographicAlgorithm.Dh,
            CryptographicUsageMask.KeyAgreement, [Tag.P, Tag.Q, Tag.G, Tag.X], [DhP, DhQ, DhG, DhPrivate()]);

    private static void DhPublicKey(Session s)
    {
        BigInteger y = BigInteger.ModPow(DhG, DhPrivate(), DhP);
        TransparentNumbers(s, Tag.PublicKey, KeyFormatType.TransparentDhPublicKey, CryptographicAlgorithm.Dh,
            CryptographicUsageMask.KeyAgreement, [Tag.P, Tag.Q, Tag.G, Tag.Y], [DhP, DhQ, DhG, y]);
    }

    private static void TransparentKeys(Session s)
    {
        const Area area = Area.TransparentKey;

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
        s.Check(area, "Symmetric Key", "Register in this structure, Get in it and in Raw",
            "Register (Symmetric Key, Transparent Symmetric Key); Get (Key Format Type Raw); Get (Key Format Type"
                + " Transparent Symmetric Key)",
            TransparentSymmetric);
        s.Also(Area.KeyFormat, "Symmetric Key: Transparent Symmetric Key");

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
        //             <PrimeExponentQ type="BigInteger" value="(136 bytes)"/>
        //             <CRTCoefficient type="BigInteger" value="(136 bytes)"/>
        //           </KeyMaterial>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //         <CryptographicLength type="Integer" value="2048"/>
        //       </KeyBlock>
        //     </PrivateKey>
        //   </RequestPayload>
        s.Check(area, "RSA Private Key", "Register in this structure and Get",
            "Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA"
                + " Private Key)",
            TransparentRsaPrivate);
        s.Also(Area.KeyFormat, "RSA Private Key: Transparent RSA Private Key");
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
        s.Check(area, "RSA Private Key", "Get a key the server generated",
            "Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public"
                + " Key); compare the moduli",
            TransparentGenerated(CryptographicAlgorithm.Rsa, 2048, 0, KeyFormatType.TransparentRsaPrivateKey,
                KeyFormatType.TransparentRsaPublicKey));
        s.Also(area, "RSA Public Key");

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
        s.Check(area, "RSA Public Key", "Register in this structure and Get",
            "Register (Public Key, Transparent RSA Public Key); Get (X.509); Get (Transparent RSA Public Key)",
            TransparentRsaPublic);
        s.Also(Area.KeyFormat, "RSA Public Key: Transparent RSA Public Key");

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
        s.Check(area, "EC Private Key", "Register in this structure and Get",
            "Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key)",
            TransparentEcPrivate);
        s.Also(Area.KeyFormat, "EC Private Key: Transparent EC Private Key");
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
        s.Check(area, "EC Private Key", "Get a key the server generated",
            "Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public"
                + " Key); compare",
            TransparentGenerated(CryptographicAlgorithm.Ec, 256, RecommendedCurve.P256,
                KeyFormatType.TransparentEcPrivateKey, KeyFormatType.TransparentEcPublicKey));
        s.Also(area, "EC Public Key");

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
        s.Check(area, "EC Public Key", "Register in this structure and Get",
            "Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get"
                + " (Transparent EC Public Key)",
            TransparentEcPublic);
        s.Also(Area.KeyFormat, "EC Public Key: Transparent EC Public Key");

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
        //             <G type="BigInteger" value="(264 bytes)"/>
        //             <X type="BigInteger" value="(32 bytes)"/>
        //           </KeyMaterial>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="DSA"/>
        //         <CryptographicLength type="Integer" value="2048"/>
        //       </KeyBlock>
        //     </PrivateKey>
        //   </RequestPayload>
        s.Check(area, "DSA Private Key", "Register in this structure and Get",
            "Register (Private Key, Transparent DSA Private Key, 2048 bits); Get", DsaPrivate);
        s.Also(Area.KeyFormat, "DSA Private Key: Transparent DSA Private Key");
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
        //             <G type="BigInteger" value="(264 bytes)"/>
        //             <Y type="BigInteger" value="(264 bytes)"/>
        //           </KeyMaterial>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="DSA"/>
        //         <CryptographicLength type="Integer" value="2048"/>
        //       </KeyBlock>
        //     </PublicKey>
        //   </RequestPayload>
        s.Check(area, "DSA Public Key", "Register in this structure and Get",
            "Register (Public Key, Transparent DSA Public Key, 2048 bits); Get", DsaPublic);
        s.Also(Area.KeyFormat, "DSA Public Key: Transparent DSA Public Key");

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
        s.Check(area, "DH Private Key", "Register in this structure and Get",
            "Register (Private Key, Transparent DH Private Key, RFC 5114 2048-bit group); Get", DhPrivateKey);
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
        s.Check(area, "DH Public Key", "Register in this structure and Get",
            "Register (Public Key, Transparent DH Public Key, RFC 5114 2048-bit group); Get", DhPublicKey);
    }

    // ---- Key format types: symmetric keys and secrets

    private static void RawByDefault(Session s)
    {
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        ExpectFormat(Kit.GetBlock(s, id, 0), KeyFormatType.Raw);
    }

    private static void RawAskedFor(Session s)
    {
        byte[] material = Kit.Bytes(41, 32);
        string id = Kit.RegisterSymmetric(s, CryptographicAlgorithm.Aes, material, Kit.CipherUsage);
        Item block = Kit.GetBlock(s, id, KeyFormatType.Raw);
        ExpectFormat(block, KeyFormatType.Raw);
        Session.Ensure(Kit.BlockBytes(block).AsSpan().SequenceEqual(material), "Get returned other key material");
        Kit.Exported exported = Kit.Export(s, new ExportRequest().WithUniqueIdentifier(id).WithKeyFormatType(KeyFormatType.Raw));
        byte[]? bytes = Kit.KeyBytes(s, exported.Object);
        Session.Ensure(bytes is not null && bytes.AsSpan().SequenceEqual(material),
            () => $"Export returned {Kit.Describe(exported.Object)}");
    }

    private static void TransparentSymmetricGenerated(Session s)
    {
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        byte[] raw = Kit.GetBytes(s, id);
        Item block = Kit.GetBlock(s, id, KeyFormatType.TransparentSymmetricKey);
        ExpectFormat(block, KeyFormatType.TransparentSymmetricKey);
        Session.Ensure(Kit.BlockBytes(block).AsSpan().SequenceEqual(raw),
            "the transparent structure holds other key material");
    }

    private static void OpaqueAskedFor(Session s)
    {
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        ExpectFormat(Kit.GetBlock(s, id, KeyFormatType.Opaque), KeyFormatType.Opaque);
    }

    private static void SecretRawByDefault(Session s)
    {
        string id = Operations.RegisterPassword(s, Kit.Text("a password"));
        Item? got = Kit.Get(s, id);
        ExpectObject(got, Tag.SecretData);
        ExpectFormat(got!.Child(Tag.KeyBlock), KeyFormatType.Raw);
    }

    private static void SecretOpaque(Session s)
    {
        byte[] secret = Kit.Bytes(42, 24);
        string id = Kit.Register(s, PasswordObject(KeyFormatType.Opaque, secret), null);
        Item? got = Kit.Get(s, id);
        ExpectObject(got, Tag.SecretData);
        Item block = got!.Child(Tag.KeyBlock)!;
        s.Note("returned as " + FormatName(FormatOf(block)));
        Session.Ensure(Kit.BlockBytes(block).AsSpan().SequenceEqual(secret), "Get returned another secret");
    }

    private static void SymmetricFormats(Session s)
    {
        const Area area = Area.KeyFormat;

        // [key-formats/symmetric-key-raw/the-default-format-of-get]
        // Get without a format gives a symmetric key as its bytes: Raw.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1,
        // 4.29 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.Check(area, "Symmetric Key: Raw", "the default format of Get", "Create (AES-256); Get without Key Format Type",
            RawByDefault);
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
        s.Check(area, "Symmetric Key: Raw", "Get and Export asking for the format",
            "Register (AES-256, Raw); Get (Key Format Type Raw); Export (Key Format Type Raw)", RawAskedFor);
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
        s.Check(area, "Symmetric Key: Transparent Symmetric Key", "Get a key the server generated",
            "Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key)",
            TransparentSymmetricGenerated);
        s.Also(Area.TransparentKey, "Symmetric Key");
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
        s.Check(area, "Symmetric Key: Opaque", "Get asking for the format", "Create (AES-256); Get (Key Format Type Opaque)",
            OpaqueAskedFor);

        // [key-formats/secret-data-raw]
        // Get without a format gives a secret as its bytes: Raw.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Secret Data (2.7 in 2.0 and 2.1, 2.2.7
        // in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.Check(area, "Secret Data: Raw", "the default format of Get",
            "Register (Secret Data, Raw); Get without Key Format Type", SecretRawByDefault);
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
        s.Check(area, "Secret Data: Opaque", "Register in the format and Get",
            "Register (Secret Data, Opaque key block); Get", SecretOpaque);
    }

    // ---- Key format types: RSA and EC keys

    private sealed record FormatCase(string Row, bool Ec, bool IsPrivate, uint Format)
    {
        public Local.LocalKeyPair Pair() => Ec ? Local.EcPair(Curve) : Local.Rsa();
        public Local.LocalKey Key() => IsPrivate ? Pair().Private : Pair().Public;

        public string Register(Session s)
        {
            Kit.Pair pair = Ec ? RegisterEc(s, Curve) : RegisterRsa(s);
            return IsPrivate ? pair.PrivateId : pair.PublicId;
        }
    }

    private static Session.Body DefaultFormat(FormatCase c) => s =>
    {
        string id = c.Register(s);
        GetIsKey(s, id, 0, c.Format, c.IsPrivate, c.Key());
    };

    private static Session.Body FetchInFormat(FormatCase c) => s =>
    {
        string id = c.Register(s);
        if (!c.IsPrivate && c.Format == KeyFormatType.Pkcs8)
        {
            OfPrivateKeys(s, () => Fetch(s, id, c));
            return;
        }
        Fetch(s, id, c);
    };

    private static void Fetch(Session s, string id, FormatCase c)
    {
        GetIsKey(s, id, c.Format, c.Format, c.IsPrivate, c.Key());
        Kit.Exported exported = Kit.Export(s, new ExportRequest().WithUniqueIdentifier(id).WithKeyFormatType(c.Format));
        Item? block = Kit.KeyBlock(exported.Object);
        if (block is null)
        {
            throw Fail.Wrong("Export returned no key block");
        }
        ExpectFormat(block, c.Format);
        SameKey(KeyOf(s, block, c.IsPrivate), c.Key());
    }

    private enum DerKind
    {
        Traditional,
        Pkcs8,
        Pkcs1Public,
        Spki,
    }

    private static Session.Body RegisterInFormat(FormatCase c, DerKind kind) => s =>
    {
        if (!c.IsPrivate && c.Format == KeyFormatType.Pkcs8)
        {
            OfPrivateKeys(s, () => RegisterAndGet(s, c, kind));
            return;
        }
        RegisterAndGet(s, c, kind);
    };

    /// <summary>
    /// Register a key in the format of the case and Get it: a private key in PKCS#8, a public
    /// one in X.509.
    /// </summary>
    private static void RegisterAndGet(Session s, FormatCase c, DerKind kind)
    {
        Local.LocalKeyPair pair = c.Pair();
        byte[] der = kind switch
        {
            DerKind.Traditional => Local.PrivateKeyToDer(pair.Private),
            DerKind.Pkcs8 => Local.PrivateKeyToPkcs8(pair.Private),
            DerKind.Pkcs1Public => Local.RsaPublicToPkcs1(pair.Public),
            DerKind.Spki => Local.PublicKeyToDer(pair.Public),
            _ => throw new InvalidOperationException(kind.ToString()),
        };
        uint algorithm = c.Ec ? CryptographicAlgorithm.Ec : CryptographicAlgorithm.Rsa;
        int bits = c.Ec ? 256 : 2048;
        Item obj = Kit.MakeKey(c.IsPrivate ? Tag.PrivateKey : Tag.PublicKey,
            Kit.MakeKeyBlock(c.Format, der, algorithm, bits));
        string id = Kit.Register(s, obj, Kit.KeyAttributes(algorithm, bits, c.IsPrivate ? SignUsage : VerifyUsage));
        if (!c.IsPrivate)
        {
            SameKey(PublicKey(s, id), c.Key());
            return;
        }
        GetIsKey(s, id, KeyFormatType.Pkcs8, KeyFormatType.Pkcs8, true, c.Key());
    }

    private static void FetchChecks(Session s, IReadOnlyList<FormatCase> cases, string registered)
    {
        foreach (FormatCase c in cases)
        {
            FormatCase item = c;
            string format = Kit.EnumName(Tag.KeyFormatType, item.Format);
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
            s.Check(Area.KeyFormat, item.Row, "Get and Export asking for the format",
                $"Register ({registered}); Get (Key Format Type {format}); Export (the same)",
                FetchInFormat(item));
        }
    }

    private static void RegisterCheck(Session s, FormatCase c, string sent, DerKind kind) =>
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
        //           <KeyMaterial type="ByteString" value="(1190 bytes)"/>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //         <CryptographicLength type="Integer" value="2048"/>
        //       </KeyBlock>
        //     </PrivateKey>
        //   </RequestPayload>
        s.Check(Area.KeyFormat, c.Row, "Register in the format and Get", sent, RegisterInFormat(c, kind));

    private static void RsaFormats(Session s)
    {
        const Area area = Area.KeyFormat;

        var privateDefault = new FormatCase("RSA Private Key: PKCS#1", false, true, KeyFormatType.Pkcs1);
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
        s.Check(area, privateDefault.Row, "the default format of Get",
            "Register (RSA private key, PKCS#8); Get without Key Format Type", DefaultFormat(privateDefault));
        var publicDefault = new FormatCase("RSA Public Key: PKCS#1", false, false, KeyFormatType.Pkcs1);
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
        s.Check(area, publicDefault.Row, "the default format of Get",
            "Register (RSA public key, SubjectPublicKeyInfo); Get without Key Format Type",
            DefaultFormat(publicDefault));

        FetchChecks(s, [
            new FormatCase("RSA Private Key: PKCS#1", false, true, KeyFormatType.Pkcs1),
            new FormatCase("RSA Private Key: PKCS#8", false, true, KeyFormatType.Pkcs8),
            new FormatCase("RSA Private Key: Transparent RSA Private Key", false, true,
                KeyFormatType.TransparentRsaPrivateKey),
        ], "RSA private key, PKCS#8");
        FetchChecks(s, [
            new FormatCase("RSA Public Key: PKCS#1", false, false, KeyFormatType.Pkcs1),
            new FormatCase("RSA Public Key: PKCS#8", false, false, KeyFormatType.Pkcs8),
            new FormatCase("RSA Public Key: Transparent RSA Public Key", false, false,
                KeyFormatType.TransparentRsaPublicKey),
            new FormatCase("RSA Public Key: X.509", false, false, KeyFormatType.X509),
        ], "RSA public key, SubjectPublicKeyInfo");

        RegisterCheck(s, new FormatCase("RSA Private Key: PKCS#1", false, true, KeyFormatType.Pkcs1),
            "Register (RSA private key, PKCS#1 RSAPrivateKey); Get (PKCS#8)", DerKind.Traditional);
        RegisterCheck(s, new FormatCase("RSA Private Key: PKCS#8", false, true, KeyFormatType.Pkcs8),
            "Register (RSA private key, PKCS#8 PrivateKeyInfo); Get (PKCS#8)", DerKind.Pkcs8);
        RegisterCheck(s, new FormatCase("RSA Public Key: PKCS#1", false, false, KeyFormatType.Pkcs1),
            "Register (RSA public key, PKCS#1 RSAPublicKey); Get (X.509)", DerKind.Pkcs1Public);
        RegisterCheck(s, new FormatCase("RSA Public Key: PKCS#8", false, false, KeyFormatType.Pkcs8),
            "Register (RSA public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509)", DerKind.Spki);
        RegisterCheck(s, new FormatCase("RSA Public Key: X.509", false, false, KeyFormatType.X509),
            "Register (RSA public key, SubjectPublicKeyInfo as X.509); Get (the same)", DerKind.Spki);
    }

    private static Session.Body CompressedPoint(uint compression, int length, byte firstA, byte firstB, string wrong) => s =>
    {
        Kit.Pair pair = RegisterEc(s, Curve);
        GetResponse got = s.Go("Get", new GetRequest().WithUniqueIdentifier(pair.PublicId)
            .WithKeyFormatType(KeyFormatType.TransparentEcPublicKey).WithKeyCompressionType(compression));
        Item? block = Kit.KeyBlock(got.Object);
        if (block is null)
        {
            throw Fail.Wrong("no key block");
        }
        Item? material = Kit.KeyMaterial(block);
        byte[]? point = null;
        if (material is not null && material.Type == ItemType.Structure
            && FormatOf(block) == KeyFormatType.TransparentEcPublicKey)
        {
            point = Kit.ChildBytes(material, Tag.QString);
        }
        Session.Ensure(point is not null && point.Length == length && (point[0] == firstA || point[0] == firstB),
            wrong);
        SameKey(PublicOf(s, block), Local.EcPair(Curve).Public);
    };

    private static void EcFormats(Session s)
    {
        const Area area = Area.KeyFormat;

        var privateDefault = new FormatCase("EC Private Key: Transparent EC Private Key", true, true,
            KeyFormatType.TransparentEcPrivateKey);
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
        s.Check(area, privateDefault.Row, "the default format of Get",
            "Register (EC P-256 private key, PKCS#8); Get without Key Format Type", DefaultFormat(privateDefault));
        var publicDefault = new FormatCase("EC Public Key: Transparent EC Public Key", true, false,
            KeyFormatType.TransparentEcPublicKey);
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
        s.Check(area, publicDefault.Row, "the default format of Get",
            "Register (EC P-256 public key, SubjectPublicKeyInfo); Get without Key Format Type",
            DefaultFormat(publicDefault));

        FetchChecks(s, [
            new FormatCase("EC Private Key: Transparent EC Private Key", true, true,
                KeyFormatType.TransparentEcPrivateKey),
            new FormatCase("EC Private Key: PKCS#8", true, true, KeyFormatType.Pkcs8),
            new FormatCase("EC Private Key: ECPrivateKey", true, true, KeyFormatType.ECPrivateKey),
        ], "EC P-256 private key, PKCS#8");
        FetchChecks(s, [
            new FormatCase("EC Public Key: Transparent EC Public Key", true, false,
                KeyFormatType.TransparentEcPublicKey),
            new FormatCase("EC Public Key: PKCS#8", true, false, KeyFormatType.Pkcs8),
            new FormatCase("EC Public Key: X.509", true, false, KeyFormatType.X509),
        ], "EC P-256 public key, SubjectPublicKeyInfo");

        RegisterCheck(s, new FormatCase("EC Private Key: PKCS#8", true, true, KeyFormatType.Pkcs8),
            "Register (EC P-256 private key, PKCS#8); Get (PKCS#8)", DerKind.Pkcs8);
        RegisterCheck(s, new FormatCase("EC Private Key: ECPrivateKey", true, true, KeyFormatType.ECPrivateKey),
            "Register (EC P-256 private key, SEC 1 ECPrivateKey); Get (PKCS#8)", DerKind.Traditional);
        RegisterCheck(s, new FormatCase("EC Public Key: PKCS#8", true, false, KeyFormatType.Pkcs8),
            "Register (EC P-256 public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509)", DerKind.Spki);
        RegisterCheck(s, new FormatCase("EC Public Key: X.509", true, false, KeyFormatType.X509),
            "Register (EC P-256 public key, SubjectPublicKeyInfo as X.509); Get (the same)", DerKind.Spki);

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
        s.Check(area, "Key Compression Type: EC Public Key Type Uncompressed", "Get asking for it",
            "Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type"
                + " Uncompressed)",
            CompressedPoint(KeyCompressionType.EcPublicKeyTypeUncompressed, 65, 4, 4,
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
        s.Check(area, "Key Compression Type: EC Public Key Type X9.62 Compressed Prime", "Get asking for it",
            "Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type"
                + " X9.62 Compressed Prime)",
            CompressedPoint(KeyCompressionType.EcPublicKeyTypeX9_62CompressedPrime, 33, 2, 3,
                "the point is not a compressed P-256 point"));
    }

    // ---- Key format types: PKCS#12 and certificates

    private const string Pkcs12Password = "kmipkit-interop-password";

    private sealed record Imported(string Asked, string ImportedId);

    /// <summary>
    /// Import: a PKCS#12 archive with the EC key of the run, as a Private Key
    /// with the PKCS#12 Password Link <paramref name="link"/>.
    /// </summary>
    private static Imported ImportPkcs12(Session s, byte[] archive, Item link)
    {
        Item obj = Kit.MakeKey(Tag.PrivateKey,
            Kit.MakeKeyBlock(KeyFormatType.Pkcs12, archive, CryptographicAlgorithm.Ec, 256));
        KmipAttributes attributes = new KmipAttributes().AddItem(link);
        string asked = s.Name();
        ImportResponse answer = s.Go("Import", new ImportRequest().WithUniqueIdentifier(asked)
            .WithObjectType(ObjectType.PrivateKey).WithAttributes(attributes).WithObject(obj));
        string imported = Kit.TextOf(answer.UniqueIdentifier)!;
        s.Track(imported);
        return new Imported(asked, imported);
    }

    private static string? LinkedObject(Item link) =>
        link.Tag == Tag.Link ? Kit.ChildText(link, Tag.LinkedObjectIdentifier) : null;

    private static void Pkcs12Import(Session s)
    {
        byte[] archive = Local.Pkcs12(Local.EcPair(Curve), Pkcs12Password);
        string secret = Operations.RegisterPassword(s, Kit.Text(Pkcs12Password));
        Imported ids = ImportPkcs12(s, archive,
            Kit.MakeLinkAttribute(s, LinkType.Pkcs12PasswordLink, secret));
        if (s.ServerIs("cosmian"))
        {
            TrackLinked(s, ids.Asked + "_pk", archive);
        }
        GetIsKey(s, ids.ImportedId, KeyFormatType.Pkcs8, 0, true, Local.EcPair(Curve).Private);
        uint special = Kit.LinkTag(s, LinkType.Pkcs12CertificateLink);
        uint plain = Kit.LinkTag(s, LinkType.CertificateLink);
        // In 2.x both are in Link.
        IReadOnlyList<Item> links = special == plain ? Kit.GetAttributes(s, ids.ImportedId, plain)
            : Kit.GetAttributes(s, ids.ImportedId, special, plain);
        s.Note("links of the private key: " + Kit.ItemsLine(links));
        string? certificate = null;
        foreach (Item item in links)
        {
            if (item.AsLink() is not { } link || link.LinkedObject == secret)
            {
                continue;
            }
            TrackLinked(s, link.LinkedObject, archive);
            if (link.LinkType is LinkType.Pkcs12CertificateLink or LinkType.CertificateLink)
            {
                certificate = link.LinkedObject;
            }
        }
        Session.Ensure(certificate is not null,
            () => $"the private key has no link to its certificate: {Kit.ItemsLine(links)}");
        Session.Ensure(Operations.GetCertificate(s, certificate!).Der.AsSpan()
            .SequenceEqual(Local.Pkcs12Certificate(archive, Pkcs12Password)),
            "the certificate it links to is not the one of the archive");
    }

    /// <summary>
    /// Tracks an object that a Link of the imported key names, or that the server
    /// may have made by another name, if it is of the archive, its certificate or its public key: the server made it. Another is
    /// told, and never destroyed.
    /// </summary>
    private static void TrackLinked(Session s, string id, byte[] archive)
    {
        bool its = false;
        try
        {
            Item? found = Kit.Get(s, id);
            if (found?.Tag == Tag.Certificate)
            {
                its = Kit.ChildBytes(found, Tag.CertificateValue).AsSpan()
                    .SequenceEqual(Local.Pkcs12Certificate(archive, Pkcs12Password));
            }
            else if (found?.Tag == Tag.PublicKey)
            {
                SameKey(PublicOf(s, Kit.KeyBlock(found)!), Local.EcPair(Curve).Public);
                its = true;
            }
        }
        catch (Fail f) when (Kit.IsGone(f))
        {
            return;
        }
        catch (Fail)
        {
            // It cannot be known, so it is not of the archive.
        }
        if (its)
        {
            s.Track(id);
        }
        else
        {
            s.Note($"the server has {id}, which is not of the archive: it is left as it was");
        }
    }

    private static void Pkcs12ImportCosmian(Session s)
    {
        byte[] archive = Local.Pkcs12(Local.EcPair(Curve), Pkcs12Password);
        Imported ids = ImportPkcs12(s, archive,
            Kit.MakeLink(s, LinkType.Pkcs12PasswordLink, Pkcs12Password));
        TrackLinked(s, ids.Asked + "_pk", archive);
        foreach (Item link in Kit.GetAttributes(s, ids.ImportedId, Tag.Link))
        {
            string? linked = LinkedObject(link);
            if (linked is not null)
            {
                TrackLinked(s, linked, archive);
            }
        }
        GetIsKey(s, ids.ImportedId, KeyFormatType.Pkcs8, 0, true, Local.EcPair(Curve).Private);
    }

    private static void VerifyWithCertificate(Session s)
    {
        Local.LocalKeyPair key = Local.Rsa();
        byte[] der = Local.Certificate(key, "kmipkit-interop-verify");
        string id = Kit.Register(s, CertificateObject(der),
            new KmipAttributes().AddMask(Tag.CryptographicUsageMask, CryptographicUsageMask.Verify));
        try
        {
            Kit.Activate(s, id);
        }
        catch (Fail)
        {
            // Forgiven.
        }
        byte[] data = Kit.Text("verified with a certificate");
        byte[] signature = Local.Sign(key.Private, HashingAlgorithm.Sha256, Local.RsaScheme.Pkcs1, data);
        SignatureVerifyRequest request = new SignatureVerifyRequest().WithUniqueIdentifier(id).WithSignatureData(signature)
            .WithCryptographicParameters(Kit.Padded(CryptographicAlgorithm.Rsa, PaddingMethod.Pkcs1V1_5,
                HashingAlgorithm.Sha256));
        uint validity = s.Go("Signature Verify", request.WithData(data)).ValidityIndicator;
        Session.Ensure(validity == ValidityIndicator.Valid,
            () => $"a valid signature gives {Operations.MaybeEnum(Tag.ValidityIndicator, validity)}");
        const string what = "Signature Verify of altered data";
        Operations.ExpectInvalid(s, what,
            () => s.Go(what, request.WithData(Kit.Text("something else"))).ValidityIndicator);
    }

    private static void OtherFormats(Session s)
    {
        const Area area = Area.KeyFormat;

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
        s.Check(area, "Private Key: PKCS#12", "Import an archive with a key and its certificate",
            "Register (Secret Data: the password); Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link"
                + " to the secret); Get; Get Attributes (Link); Get of the certificate it links to, which must be the"
                + " one of the archive",
            Pkcs12Import);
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
        s.Check(Area.VendorCosmian, "Import: a PKCS#12 with its password in the link", "an EC P-256 key",
            "Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link whose Linked Object Identifier is"
                + " the password itself); Get",
            Pkcs12ImportCosmian);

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
        s.Check(area, "Certificate: X.509", "Signature Verify with a registered certificate",
            "Register (Certificate, X.509, RSA, Cryptographic Usage Mask Verify); Activate; Signature Verify (PKCS#1 "
                + "v1.5, SHA-256) with the"
                + " certificate's identifier (valid, then altered data)",
            VerifyWithCertificate);
    }
}
