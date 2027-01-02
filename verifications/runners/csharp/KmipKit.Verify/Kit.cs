#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Verify;

/// <summary>
/// Small steps most checks share: making keys on the server, reading
/// attributes, building parameters. The counterpart of
/// verifications/runners/rust/src/kit.rs and verifications/runners/c/kit.c.
/// </summary>
public static class Kit
{
    /// <summary>Encrypt and Decrypt.</summary>
    public const uint CipherUsage = CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt;

    /// <summary>MAC Generate and MAC Verify.</summary>
    public const uint MacUsage = CryptographicUsageMask.MacGenerate | CryptographicUsageMask.MacVerify;

    /// <summary>Wrap Key and Unwrap Key, and Encrypt and Decrypt (the server wraps by encrypting).</summary>
    public const uint WrapUsage = CryptographicUsageMask.WrapKey | CryptographicUsageMask.UnwrapKey | CipherUsage;

    // ---- Bytes

    /// <summary>Bytes that are different for every <paramref name="seed"/>, to use as keys and data.</summary>
    public static byte[] Bytes(int seed, int length)
    {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++)
        {
            bytes[i] = unchecked((byte)((i & 0xFF) * 31 + seed));
        }
        return bytes;
    }

    /// <summary>The bytes of a text, in UTF-8.</summary>
    public static byte[] Text(string text) => System.Text.Encoding.UTF8.GetBytes(text);

    /// <summary>Lower-case hexadecimal, shortened in the middle when long.</summary>
    public static string Hex(byte[] bytes)
    {
        string all = Convert.ToHexString(bytes).ToLowerInvariant();
        if (all.Length > 48)
        {
            return $"{all[..16]}\u2026{all[^16..]} ({bytes.Length} bytes)";
        }
        return all;
    }

    // ---- Names

    /// <summary>
    /// The name the specification gives to <paramref name="value"/> of the enumeration
    /// that tag <paramref name="tag"/> holds ("Operation Not Supported"), or the number as
    /// 0x00000000 when the value has no name.
    /// </summary>
    public static string EnumName(uint tag, uint value) =>
        Kmip.ValueName(tag, value) ?? string.Format(CultureInfo.InvariantCulture, "0x{0:X8}", value);

    /// <summary>The name of a tag, or its number as 0x000000.</summary>
    public static string TagLabel(uint tag) =>
        Kmip.TagName(tag) ?? string.Format(CultureInfo.InvariantCulture, "0x{0:X6}", tag);

    // ---- Reading items

    /// <summary>The first item with this tag, or null.</summary>
    public static Item? ItemsGet(IReadOnlyList<Item> items, uint tag)
    {
        foreach (Item item in items)
        {
            if (item.Tag == tag)
            {
                return item;
            }
        }
        return null;
    }

    /// <summary>
    /// The text of a Name, as a structure or as the Text String of 3.0; null
    /// if the item is not an uninterpreted one.
    /// </summary>
    public static string? NameText(Item item)
    {
        if (item.Tag != Tag.Name)
        {
            return null;
        }
        if (item.Type == ItemType.TextString)
        {
            return item.TextValue;
        }
        if (ChildEnumeration(item, Tag.NameType) != NameType.UninterpretedTextString)
        {
            return null;
        }
        Item? value = item.Child(Tag.NameValue);
        return value?.TextValue;
    }

    /// <summary>
    /// Whether two items are the same: tag, type and value, all the way down,
    /// or the same Name in the form of two versions.
    /// </summary>
    public static bool ItemEqual(Item? a, Item? b)
    {
        if (a is null || b is null)
        {
            return ReferenceEquals(a, b);
        }
        string? name = NameText(a);
        return (name is not null && name == NameText(b)) || a.Equals(b);
    }

    /// <summary>Whether one of the items is equal to <paramref name="item"/>.</summary>
    public static bool ItemsContain(IReadOnlyList<Item> items, Item item) =>
        items.Any(each => ItemEqual(each, item));

    /// <summary>
    /// The value of the Enumeration <paramref name="tag"/> directly inside <paramref name="parent"/>;
    /// 0 if there is none.
    /// </summary>
    public static uint ChildEnumeration(Item? parent, uint tag)
    {
        Item? child = parent?.Child(tag);
        return child?.EnumerationValue ?? 0u;
    }

    /// <summary>The bytes of the Byte String or Big Integer <paramref name="tag"/> directly inside <paramref name="parent"/>; null if none.</summary>
    public static byte[]? ChildBytes(Item? parent, uint tag) => parent?.Child(tag)?.BytesValue;

    /// <summary>The text of the item <paramref name="tag"/> directly inside <paramref name="parent"/>, or null.</summary>
    public static string? ChildText(Item? parent, uint tag) => parent?.Child(tag)?.TextValue;

    /// <summary>
    /// An item in one line, for messages: what the library's Describe() says,
    /// with its lines joined by commas and without the indentation. "nothing"
    /// for null.
    /// </summary>
    public static string ItemLine(Item? item)
    {
        if (item is null)
        {
            return "nothing";
        }
        string? described = item.Describe();
        if (described is null)
        {
            return "nothing";
        }
        var line = new StringBuilder();
        foreach (string part in described.Split('\n'))
        {
            int start = 0;
            while (start < part.Length && part[start] == ' ')
            {
                start++;
            }
            string kept = part[start..];
            if (kept.Length == 0)
            {
                continue;
            }
            if (line.Length > 0)
            {
                line.Append(", ");
            }
            line.Append(kept);
        }
        return line.ToString();
    }

    /// <summary>The same for several items: "[a; b]".</summary>
    public static string ItemsLine(IReadOnlyList<Item> items)
    {
        var lines = new List<string>(items.Count);
        foreach (Item item in items)
        {
            lines.Add(ItemLine(item));
        }
        return "[" + string.Join("; ", lines) + "]";
    }

    // ---- Building items

    /// <summary>The attribute Name, of type Uninterpreted Text String.</summary>
    public static Item MakeName(string name) =>
        Item.Structure(Tag.Name, Item.Text(Tag.NameValue, name),
            Item.Enumeration(Tag.NameType, NameType.UninterpretedTextString));

    /// <summary>A Link attribute of <paramref name="linkType"/> to the object <paramref name="linked"/>.</summary>
    public static Item MakeLink(Session s, uint linkType, string linked) =>
        Item.Structure(Tag.Link, Item.Enumeration(Tag.LinkType, linkType),
            Item.UniqueIdentifier(Tag.LinkedObjectIdentifier, linked, s.Version));

    /// <summary>
    /// The tag of the attribute that holds a link of this type: 2.x has one
    /// Link with its type inside; 3.0, an attribute for each type.
    /// </summary>
    public static uint LinkTag(Session s, uint linkType)
    {
        if (s.Version != KmipVersion.V3_0)
        {
            return Tag.Link;
        }
        return linkType switch
        {
            LinkType.CertificateLink => Tag.CertificateLink,
            LinkType.PrivateKeyLink => Tag.PrivateKeyLink,
            LinkType.PublicKeyLink => Tag.PublicKeyLink,
            LinkType.Pkcs12CertificateLink => Tag.Pkcs12CertificateLink,
            LinkType.Pkcs12PasswordLink => Tag.Pkcs12PasswordLink,
            LinkType.ReplacedObjectLink => Tag.ReplacedObjectLink,
            LinkType.ReplacementObjectLink => Tag.ReplacementObjectLink,
            _ => Tag.Link,
        };
    }

    /// <summary>The attribute that says <paramref name="linked"/> is linked so, as the version has it.</summary>
    public static Item MakeLinkAttribute(Session s, uint linkType, string linked)
    {
        uint tag = LinkTag(s, linkType);
        return tag == Tag.Link ? MakeLink(s, linkType, linked) : Item.Reference(tag, linked);
    }

    /// <summary>An Attribute Reference to a standard attribute.</summary>
    public static Item MakeReference(uint attributeTag) =>
        Item.Enumeration(Tag.AttributeReference, attributeTag);

    private static Item FinishBlock(Item block, uint algorithm, int bits)
    {
        if (algorithm != 0)
        {
            block = block.With(Item.Enumeration(Tag.CryptographicAlgorithm, algorithm));
        }
        if (bits != 0)
        {
            block = block.With(Item.Integer(Tag.CryptographicLength, bits));
        }
        return block;
    }

    /// <summary>
    /// A key block whose key material is a byte string in <paramref name="format"/>.
    /// <paramref name="algorithm"/> 0 and <paramref name="bits"/> 0 leave those fields out.
    /// </summary>
    public static Item MakeKeyBlock(uint format, byte[] material, uint algorithm, int bits) =>
        MakeTransparentBlock(format, Item.Bytes(Tag.KeyMaterial, material), algorithm, bits);

    /// <summary>A key block with a transparent key structure: <paramref name="material"/> is the Key Material item.</summary>
    public static Item MakeTransparentBlock(uint format, Item material, uint algorithm, int bits)
    {
        Item block = Item.Structure(Tag.KeyBlock, Item.Enumeration(Tag.KeyFormatType, format),
            Item.Structure(Tag.KeyValue, material));
        return FinishBlock(block, algorithm, bits);
    }

    /// <summary>A managed object that is a key block and nothing else: Tag.SymmetricKey, PublicKey or PrivateKey.</summary>
    public static Item MakeKey(uint tag, Item block) => Item.Structure(tag, block);

    /// <summary>A Symmetric Key with <paramref name="material"/> in the Raw format.</summary>
    public static Item SymmetricKey(byte[] material, uint algorithm, int bits) =>
        MakeKey(Tag.SymmetricKey, MakeKeyBlock(KeyFormatType.Raw, material, algorithm, bits));

    /// <summary>The Object Type of a managed object item, from its tag; 0 if it is not one.</summary>
    public static uint ObjectTypeOf(Item? obj)
    {
        if (obj is null)
        {
            return 0;
        }
        return obj.Tag switch
        {
            Tag.Certificate => ObjectType.Certificate,
            Tag.SymmetricKey => ObjectType.SymmetricKey,
            Tag.PublicKey => ObjectType.PublicKey,
            Tag.PrivateKey => ObjectType.PrivateKey,
            Tag.SplitKey => ObjectType.SplitKey,
            Tag.SecretData => ObjectType.SecretData,
            Tag.OpaqueObject => ObjectType.OpaqueObject,
            Tag.PgpKey => ObjectType.PgpKey,
            Tag.CertificateRequest => ObjectType.CertificateRequest,
            _ => 0u,
        };
    }

    /// <summary>
    /// Cryptographic Parameters, built field by field: 0 and null mean "not given".
    /// </summary>
    public sealed class Parameters
    {
        private uint _blockCipherMode;
        private uint _paddingMethod;
        private uint _hashingAlgorithm;
        private uint _keyRoleType;
        private uint _digitalSignatureAlgorithm;
        private uint _cryptographicAlgorithm;
        private bool? _randomIv;
        private int? _ivLength;
        private int? _tagLength;
        private int? _fixedFieldLength;
        private int? _invocationFieldLength;
        private int? _counterLength;
        private int? _initialCounterValue;
        private int? _saltLength;
        private uint _maskGenerator;
        private uint _maskGeneratorHashingAlgorithm;
        private byte[]? _pSource;
        private int? _trailerField;
        private uint _kemAlgorithm;
        private byte[]? _contextString;

        public Parameters Mode(uint value) { _blockCipherMode = value; return this; }
        public Parameters Padding(uint value) { _paddingMethod = value; return this; }
        public Parameters Hash(uint value) { _hashingAlgorithm = value; return this; }
        public Parameters KeyRole(uint value) { _keyRoleType = value; return this; }
        public Parameters Signature(uint value) { _digitalSignatureAlgorithm = value; return this; }
        public Parameters Algorithm(uint value) { _cryptographicAlgorithm = value; return this; }
        public Parameters RandomIv(bool value) { _randomIv = value; return this; }
        public Parameters IvLength(int value) { _ivLength = value; return this; }
        public Parameters TagLength(int value) { _tagLength = value; return this; }
        public Parameters FixedFieldLength(int value) { _fixedFieldLength = value; return this; }
        public Parameters InvocationFieldLength(int value) { _invocationFieldLength = value; return this; }
        public Parameters CounterLength(int value) { _counterLength = value; return this; }
        public Parameters InitialCounterValue(int value) { _initialCounterValue = value; return this; }
        public Parameters SaltLength(int value) { _saltLength = value; return this; }
        public Parameters MaskGenerator(uint value) { _maskGenerator = value; return this; }
        public Parameters MaskGeneratorHash(uint value) { _maskGeneratorHashingAlgorithm = value; return this; }
        public Parameters PSource(byte[] value) { _pSource = (byte[])value.Clone(); return this; }
        public Parameters TrailerField(int value) { _trailerField = value; return this; }
        public Parameters Kem(uint value) { _kemAlgorithm = value; return this; }
        public Parameters ContextString(byte[] value) { _contextString = (byte[])value.Clone(); return this; }

        /// <summary>The Cryptographic Parameters structure.</summary>
        public Item ToItem()
        {
            var fields = new List<Item>();
            AddEnumeration(fields, Tag.BlockCipherMode, _blockCipherMode);
            AddEnumeration(fields, Tag.PaddingMethod, _paddingMethod);
            AddEnumeration(fields, Tag.HashingAlgorithm, _hashingAlgorithm);
            AddEnumeration(fields, Tag.KeyRoleType, _keyRoleType);
            AddEnumeration(fields, Tag.DigitalSignatureAlgorithm, _digitalSignatureAlgorithm);
            AddEnumeration(fields, Tag.CryptographicAlgorithm, _cryptographicAlgorithm);
            if (_randomIv is not null)
            {
                fields.Add(Item.Bool(Tag.RandomIv, _randomIv.Value));
            }
            AddInteger(fields, Tag.IvLength, _ivLength);
            AddInteger(fields, Tag.TagLength, _tagLength);
            AddInteger(fields, Tag.FixedFieldLength, _fixedFieldLength);
            AddInteger(fields, Tag.InvocationFieldLength, _invocationFieldLength);
            AddInteger(fields, Tag.CounterLength, _counterLength);
            AddInteger(fields, Tag.InitialCounterValue, _initialCounterValue);
            AddInteger(fields, Tag.SaltLength, _saltLength);
            AddEnumeration(fields, Tag.MaskGenerator, _maskGenerator);
            AddEnumeration(fields, Tag.MaskGeneratorHashingAlgorithm, _maskGeneratorHashingAlgorithm);
            if (_pSource is not null)
            {
                fields.Add(Item.Bytes(Tag.PSource, _pSource));
            }
            AddInteger(fields, Tag.TrailerField, _trailerField);
            AddEnumeration(fields, Tag.KemAlgorithm, _kemAlgorithm);
            if (_contextString is not null)
            {
                fields.Add(Item.Bytes(Tag.ContextString, _contextString));
            }
            return Item.Structure(Tag.CryptographicParameters, fields);
        }

        private static void AddEnumeration(List<Item> fields, uint tag, uint value)
        {
            if (value != 0)
            {
                fields.Add(Item.Enumeration(tag, value));
            }
        }

        private static void AddInteger(List<Item> fields, uint tag, int? value)
        {
            if (value is not null)
            {
                fields.Add(Item.Integer(tag, value.Value));
            }
        }
    }

    /// <summary>
    /// Cryptographic parameters for a block cipher mode (<paramref name="padding"/> 0: none).
    /// GCM has its Tag Length, which KMIP 2.1 (4.16) says SHALL be provided.
    /// </summary>
    public static Item Mode(uint algorithm, uint mode, uint padding) => ModeOf(algorithm, mode, padding).ToItem();

    /// <summary>AES-GCM with an IV the server chooses: some servers refuse to choose it without being asked.</summary>
    public static Item Gcm() => ModeOf(CryptographicAlgorithm.Aes, BlockCipherMode.Gcm, 0).RandomIv(true).ToItem();

    private static Parameters ModeOf(uint algorithm, uint mode, uint padding)
    {
        Parameters parameters = new Parameters().Mode(mode).Padding(padding).Algorithm(algorithm);
        return mode == BlockCipherMode.Gcm ? parameters.TagLength(16) : parameters;
    }

    /// <summary>
    /// Cryptographic parameters naming an algorithm, a padding and a hash (0: not given). The
    /// paddings with a mask, OAEP and PSS, name its hash too, the same one: KMIP 2.1 (4.16)
    /// says SHA-1 for one that is left out, whatever the other is. PSS has its Salt Length
    /// too, that of the digest: one left out is the block size.
    /// </summary>
    public static Item Padded(uint algorithm, uint padding, uint hash)
    {
        Parameters parameters = new Parameters().Padding(padding).Hash(hash).Algorithm(algorithm);
        if (padding == PaddingMethod.Pss && hash != 0)
        {
            parameters.SaltLength(SaltOf(hash));
        }
        return padding is PaddingMethod.Oaep or PaddingMethod.Pss && hash != 0
            ? parameters.MaskGenerator(MaskGenerator.Mgf1).MaskGeneratorHash(hash).ToItem()
            : parameters.ToItem();
    }

    /// <summary>The bytes of a digest, for the Salt Length of PSS.</summary>
    public static int SaltOf(uint hash) =>
        hash == HashingAlgorithm.Sha512 ? 64 : hash == HashingAlgorithm.Sha384 ? 48 : 32;

    /// <summary>The attributes for registering a key: Cryptographic Algorithm, Length and Usage Mask.</summary>
    public static Attributes KeyAttributes(uint algorithm, int bits, uint usage) =>
        new Attributes().AddEnumeration(Tag.CryptographicAlgorithm, algorithm)
            .AddInteger(Tag.CryptographicLength, bits).AddMask(Tag.CryptographicUsageMask, usage);

    // ---- Steps

    /// <summary>Create: an AES key, named, in the Pre-Active state. Returns its identifier.</summary>
    public static string CreateAes(Session s, int bits, uint usage)
    {
        Attributes attributes = new Attributes()
            .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
            .AddInteger(Tag.CryptographicLength, bits)
            .AddName(s.Name())
            .AddMask(Tag.CryptographicUsageMask, usage);
        string id = TextOf(s.Go("Create",
            new CreateRequest().WithObjectType(ObjectType.SymmetricKey).WithAttributes(attributes)).UniqueIdentifier)!;
        s.Track(id);
        return id;
    }

    /// <summary>Activate.</summary>
    public static void Activate(Session s, string id) =>
        s.Go("Activate", new ActivateRequest().WithUniqueIdentifier(id));

    /// <summary>Create and Activate: an AES key ready to use.</summary>
    public static string ActiveAes(Session s, int bits, uint usage)
    {
        string id = CreateAes(s, bits, usage);
        Activate(s, id);
        return id;
    }

    /// <summary>Register: stores <paramref name="obj"/> with <paramref name="attributes"/> (may be null) and a name.</summary>
    public static string Register(Session s, Item obj, Attributes? attributes)
    {
        Attributes all = attributes ?? new Attributes();
        all.AddName(s.Name());
        string id = TextOf(s.Go("Register",
            new RegisterRequest().WithObjectType(ObjectTypeOf(obj)).WithAttributes(all).WithObject(obj)).UniqueIdentifier)!;
        s.Track(id);
        return id;
    }

    /// <summary>
    /// The Cryptographic Length of a key of this many bytes: that of a 3DES key
    /// does not count the parity bit every byte has.
    /// </summary>
    public static int KeyBits(uint algorithm, int bytes) =>
        bytes * (algorithm == CryptographicAlgorithm.TripleDes ? 7 : 8);

    /// <summary>Register and Activate: a symmetric key the check knows the bytes of.</summary>
    public static string RegisterSymmetric(Session s, uint algorithm, byte[] material, uint usage,
        Item? parameters = null)
    {
        int bits = KeyBits(algorithm, material.Length);
        Attributes attributes = KeyAttributes(algorithm, bits, usage);
        if (parameters is not null)
        {
            // Cryptographic Parameters, as an attribute of the key.
            attributes.AddItem(parameters);
        }
        string id = Register(s, SymmetricKey(material, algorithm, bits), attributes);
        Activate(s, id);
        return id;
    }

    /// <summary>The identifiers of a key pair.</summary>
    public sealed record Pair(string PrivateId, string PublicId);

    private static Pair CreateKeyPair(Session s, uint algorithm, bool byValue, int bits, uint curve,
        uint privateUsage, uint publicUsage)
    {
        string name = s.Name();
        var common = new Attributes();
        if (byValue)
        {
            common.AddRaw(Item.Enumeration(Tag.CryptographicAlgorithm, algorithm));
        }
        else
        {
            common.AddEnumeration(Tag.CryptographicAlgorithm, algorithm);
        }
        if (bits != 0)
        {
            common.AddInteger(Tag.CryptographicLength, bits);
        }
        if (curve != 0)
        {
            common.AddItem(Item.Structure(Tag.CryptographicDomainParameters,
                Item.Enumeration(Tag.RecommendedCurve, curve)));
        }
        Attributes privateAttributes = new Attributes().AddName(name + "-private")
            .AddMask(Tag.CryptographicUsageMask, privateUsage);
        Attributes publicAttributes = new Attributes().AddName(name + "-public")
            .AddMask(Tag.CryptographicUsageMask, publicUsage);
        CreateKeyPairResponse pair = s.Go("Create Key Pair", new CreateKeyPairRequest()
            .WithCommonAttributes(common)
            .WithPrivateKeyAttributes(privateAttributes)
            .WithPublicKeyAttributes(publicAttributes));
        s.Track(pair.PublicKeyUniqueIdentifier);
        s.Track(pair.PrivateKeyUniqueIdentifier);
        return new Pair(TextOf(pair.PrivateKeyUniqueIdentifier)!, TextOf(pair.PublicKeyUniqueIdentifier)!);
    }

    /// <summary>Create Key Pair, leaving both keys Pre-Active.</summary>
    public static Pair CreateKeyPair(Session s, uint algorithm, int bits, uint curve, uint privateUsage,
        uint publicUsage) =>
        CreateKeyPair(s, algorithm, false, bits, curve, privateUsage, publicUsage);

    /// <summary>Create Key Pair and Activate both keys.</summary>
    public static Pair KeyPair(Session s, uint algorithm, int bits, uint curve, uint privateUsage, uint publicUsage)
    {
        Pair pair = CreateKeyPair(s, algorithm, bits, curve, privateUsage, publicUsage);
        Activate(s, pair.PrivateId);
        Activate(s, pair.PublicId);
        return pair;
    }

    /// <summary><see cref="CreateKeyPair(Session, uint, int, uint, uint, uint)"/> with the algorithm sent as its number, unchecked.</summary>
    public static Pair CreateKeyPairByValue(Session s, uint algorithm, int bits, uint curve, uint privateUsage,
        uint publicUsage) =>
        CreateKeyPair(s, algorithm, true, bits, curve, privateUsage, publicUsage);

    /// <summary><see cref="KeyPair"/> with the algorithm sent as its number, unchecked.</summary>
    public static Pair KeyPairByValue(Session s, uint algorithm, int bits, uint curve, uint privateUsage,
        uint publicUsage)
    {
        Pair pair = CreateKeyPairByValue(s, algorithm, bits, curve, privateUsage, publicUsage);
        Activate(s, pair.PrivateId);
        Activate(s, pair.PublicId);
        return pair;
    }

    /// <summary>Get Attributes: the attributes with these tags (all, if none is given).</summary>
    public static IReadOnlyList<Item> GetAttributes(Session s, string id, params uint[] tags)
    {
        GetAttributesRequest request = new GetAttributesRequest().WithUniqueIdentifier(id);
        if (tags.Length > 0)
        {
            var references = new List<Item>(tags.Length);
            foreach (uint tag in tags)
            {
                references.Add(MakeReference(tag));
            }
            request.WithAttributeReferences(references);
        }
        GetAttributesResponse answer = s.Go("Get Attributes", request);
        return answer.Attributes?.Items ?? Array.Empty<Item>();
    }

    /// <summary>Get Attributes: the one attribute with this tag; null if the object does not have it.</summary>
    public static Item? GetAttribute(Session s, string id, uint tag) =>
        ItemsGet(GetAttributes(s, id, tag), tag);

    /// <summary>
    /// Whether it failed because the server says that it does not have the object,
    /// and not that this client may not see it.
    /// </summary>
    public static bool IsGone(Fail f) =>
        f.RefusalReason is "Item Not Found" or "Object Not Found" or "Object Destroyed";

    /// <summary>What AES-GCM gave is as it was asked for: a tag of 16 bytes, and an IV.</summary>
    public static void IsSealed(byte[] iv, byte[] tag)
    {
        Session.Ensure(tag.Length == 16, () => $"the tag has {tag.Length} bytes, and 16 were asked for");
        Session.Ensure(iv.Length > 0, "the IV/Counter/Nonce is empty");
    }

    /// <summary>
    /// Tracks those of <paramref name="found"/>, what Locate gives by a Name that
    /// only this check uses, that have it, and gives them. A server may give others
    /// too, which are not of the check: they are told, and never destroyed.
    /// </summary>
    public static List<string> TrackNamed(Session s, IReadOnlyList<Id> found, string name)
    {
        var own = new List<string>();
        foreach (Id id in found)
        {
            bool its;
            try
            {
                its = id.Text is { } text && GetAttributes(s, text, Tag.Name).Any(each => NameText(each) == name);
            }
            catch (Fail)
            {
                its = false;
            }
            if (its)
            {
                s.Track(id);
                own.Add(id.Text!);
            }
            else
            {
                s.Note($"Locate gives {id.Text} too, which is not of this check: it is left as it was");
            }
        }
        return own;
    }

    /// <summary>Get Attributes: the State of an object.</summary>
    public static uint GetState(Session s, string id)
    {
        Item? found = GetAttribute(s, id, Tag.State);
        if (found?.EnumerationValue is null)
        {
            throw Fail.Wrong($"Get Attributes(State) returned {ItemLine(found)}");
        }
        return found.EnumerationValue.Value;
    }

    /// <summary>Fails unless the object is in <paramref name="expected"/> state.</summary>
    public static void ExpectState(Session s, string id, uint expected)
    {
        uint found = GetState(s, id);
        Session.Ensure(found == expected,
            () => $"the State is {EnumName(Tag.State, found)}, expected {EnumName(Tag.State, expected)}");
    }

    /// <summary>Revoke with this reason.</summary>
    public static void Revoke(Session s, string id, uint revocationReasonCode)
    {
        Item reason = Item.Structure(Tag.RevocationReason,
            Item.Enumeration(Tag.RevocationReasonCode, revocationReasonCode),
            Item.Text(Tag.RevocationMessage, "kmipkit interoperability test"));
        s.Go("Revoke", new RevokeRequest().WithUniqueIdentifier(id).WithRevocationReason(reason));
    }

    /// <summary>Get: the object.</summary>
    public static Item? Get(Session s, string id) =>
        s.Go("Get", new GetRequest().WithUniqueIdentifier(id)).Object;

    /// <summary>The key block of an object, or null if it is one that has none.</summary>
    public static Item? KeyBlock(Item? obj)
    {
        if (obj is null)
        {
            return null;
        }
        return obj.Tag switch
        {
            Tag.PrivateKey or Tag.PublicKey or Tag.SymmetricKey or Tag.PgpKey or Tag.SecretData or Tag.SplitKey =>
                obj.Child(Tag.KeyBlock),
            _ => null,
        };
    }

    /// <summary>The Key Material of a key block that is not wrapped, or null.</summary>
    public static Item? KeyMaterial(Item? block)
    {
        if (block is null || block.Child(Tag.KeyWrappingData) is not null)
        {
            return null;
        }
        Item? value = block.Child(Tag.KeyValue);
        return value?.Child(Tag.KeyMaterial);
    }

    /// <summary>
    /// The key (or secret) of an object as bytes, if its key material is a
    /// byte string that is not wrapped; null if it is not.
    /// </summary>
    public static byte[]? KeyBytes(Session s, Item? obj)
    {
        if (obj is null)
        {
            return null;
        }
        try
        {
            return Kmip.ObjectKeyBytes(obj, s.Version);
        }
        catch (KmipException)
        {
            return null;
        }
    }

    /// <summary>Get: the bytes of a Symmetric Key.</summary>
    public static byte[] GetBytes(Session s, string id) => BytesOf(s, id, ObjectType.SymmetricKey);

    /// <summary>Get: the bytes of an object, which must be of this type.</summary>
    public static byte[] BytesOf(Session s, string id, uint expected)
    {
        Item? obj = Get(s, id);
        Session.Ensure(ObjectTypeOf(obj) == expected,
            () => $"Get returned a {Describe(obj)}, not a {EnumName(Tag.ObjectType, expected)}");
        return BlockBytes(KeyBlock(obj) ?? throw Fail.Wrong("Get returned no key block"));
    }

    /// <summary>
    /// Re-key, with what <paramref name="request"/> adds to it: the new key,
    /// which must be another object.
    /// </summary>
    public static string ReKey(Session s, string old, ReKeyRequest? request = null)
    {
        string id = TextOf(s.Go("Re-key", (request ?? new ReKeyRequest()).WithUniqueIdentifier(old)).UniqueIdentifier)
            ?? string.Empty;
        s.Track(id);
        Session.Ensure(id != old, "Re-key returned the same Unique Identifier");
        return id;
    }

    /// <summary>Get in a format (0: the server's choice): the key block.</summary>
    public static Item GetBlock(Session s, string id, uint format)
    {
        GetResponse got = s.Go("Get", new GetRequest().WithUniqueIdentifier(id).WithKeyFormatType(format));
        Item? block = KeyBlock(got.Object);
        if (block is null)
        {
            throw Fail.Wrong($"Get returned no key block: {Describe(got.Object)}");
        }
        return block;
    }

    /// <summary>
    /// The SubjectPublicKeyInfo of a public key, by whatever name this server gives it: a check
    /// that tries something else does not fail for a format.
    /// </summary>
    /// <remarks>
    /// It is the format X.509 of KMIP, whose PKCS#8 is of private keys only. A server that
    /// refuses it is asked as Cosmian KMS calls it, and then for the key as it gives it when
    /// nobody says a format.
    /// </remarks>
    public static byte[] PublicKeyInfo(Session s, string id)
    {
        Fail refused;
        try
        {
            return BlockBytes(GetBlock(s, id, KeyFormatType.X509));
        }
        catch (Fail f) when (f.WasRefused)
        {
            refused = f;
        }
        try
        {
            byte[] bytes = BlockBytes(GetBlock(s, id, KeyFormatType.Pkcs8));
            s.Note("the server refuses the public key in X.509 and gives it as PKCS#8, a name KMIP "
                + "has for private keys only");
            return bytes;
        }
        catch (Fail f) when (f.WasRefused)
        {
            // As it gives it, then.
        }
        Item block;
        try
        {
            block = GetBlock(s, id, 0);
        }
        catch (Fail)
        {
            throw refused;
        }
        uint format = ChildEnumeration(block, Tag.KeyFormatType);
        s.Note($"the server refuses the public key in X.509: read as it gives it, {EnumName(Tag.KeyFormatType, format)}");
        return format == KeyFormatType.Raw ? Checks.Algorithms.PublicKeyInfo(
                ChildEnumeration(block, Tag.CryptographicAlgorithm), BlockBytes(block))
            : Local.PublicKeyToDer(Checks.Objects.PublicOf(s, block));
    }

    /// <summary>The byte-string key material of a key block; fails the check if it has none.</summary>
    public static byte[] BlockBytes(Item block)
    {
        Item? material = KeyMaterial(block);
        uint format = ChildEnumeration(block, Tag.KeyFormatType);
        if (material is not null && material.Type == ItemType.ByteString && material.BytesValue is not null)
        {
            return material.BytesValue;
        }
        if (material is not null && format == KeyFormatType.TransparentSymmetricKey && material.Child(Tag.Key) is not null)
        {
            return ChildBytes(material, Tag.Key)!;
        }
        throw Fail.Wrong($"the key block ({EnumName(Tag.KeyFormatType, format)}) has no byte-string key material: "
            + (material is null ? "nothing" : "another structure"));
    }

    /// <summary>What an object is, without its secrets, for messages.</summary>
    public static string Describe(Item? obj)
    {
        string type = EnumName(Tag.ObjectType, ObjectTypeOf(obj));
        Item? block = KeyBlock(obj);
        if (block is null)
        {
            return type;
        }
        return $"{type} with a {EnumName(Tag.KeyFormatType, ChildEnumeration(block, Tag.KeyFormatType))} key block"
            + (block.Child(Tag.KeyWrappingData) is not null ? " (wrapped)" : string.Empty);
    }

    /// <summary>The text of an identifier of a response, or null.</summary>
    public static string? TextOf(Id? id) => id?.Text;

    // ---- Reading what the library rejects

    private static Item Tolerable(Item item, KmipVersion version)
    {
        uint tag = item.Tag;
        uint type = item.Type;
        if (type == ItemType.Structure)
        {
            var children = new List<Item>();
            foreach (Item child in item.Children)
            {
                uint childTag = child.Tag;
                if (tag == Tag.Attributes && Kmip.TagName(childTag) is not null && !Kmip.TagInVersion(childTag, version))
                {
                    continue;
                }
                children.Add(Tolerable(child, version));
            }
            return Item.Structure(tag, children);
        }
        if (type == ItemType.TextString && tag == Tag.ShortUniqueIdentifier)
        {
            return Item.Bytes(tag, System.Text.Encoding.UTF8.GetBytes(item.TextValue ?? string.Empty));
        }
        if (type == ItemType.LongInteger
            && (tag == Tag.ProtectionPeriod || tag == Tag.RotateInterval || tag == Tag.RotateOffset))
        {
            long seconds = item.LongValue ?? 0L;
            uint interval = seconds < 0 || seconds > 0xFFFFFFFFL ? 0xFFFFFFFFu : (uint)seconds;
            return Item.Interval(tag, interval);
        }
        return item;
    }

    /// <summary>
    /// Sends a request and gives the payload of the response as the server sent
    /// it (Client.SendRaw), after tolerating what Cosmian KMS 5.30.0 sends in a
    /// way the library rejects.
    /// </summary>
    public static Item SendTolerant(Session s, string step, Request request)
    {
        Item payload = Tolerable(s.GoRaw(step, request, null), s.Version);
        // The items are not read as attributes: State, which the checks look
        // for, must be what the library would read.
        Item? state = payload.Child(Tag.Attributes)?.Child(Tag.State);
        if (state is not null && state.Type != ItemType.Enumeration)
        {
            throw new Fail(Outcome.Library(step, "the response cannot be read, even accepting the encodings of "
                + "`kit::tolerable`: State is not an Enumeration"));
        }
        return payload;
    }

    /// <summary>What Export answered, read by <see cref="Export"/>.</summary>
    public sealed record Exported(uint ObjectType, string? UniqueIdentifier, Item Object, IReadOnlyList<Item> Attributes);

    /// <summary>Export, read tolerantly.</summary>
    public static Exported Export(Session s, ExportRequest request)
    {
        Item payload = SendTolerant(s, "Export", request);
        Item? attributes = payload.Child(Tag.Attributes);
        Item? obj = null;
        foreach (Item field in payload.Children)
        {
            if (ObjectTypeOf(field) != 0)
            {
                obj = field;
            }
        }
        if (obj is null)
        {
            throw Fail.Wrong("Export: the response has no object");
        }
        return new Exported(ChildEnumeration(payload, Tag.ObjectType), ChildText(payload, Tag.UniqueIdentifier),
            obj, attributes?.Children ?? Array.Empty<Item>());
    }

    /// <summary>Get Attributes for every attribute, read tolerantly.</summary>
    public static IReadOnlyList<Item> AllAttributes(Session s, string id)
    {
        Item payload = SendTolerant(s, "Get Attributes", new GetAttributesRequest().WithUniqueIdentifier(id));
        Item? attributes = payload.Child(Tag.Attributes);
        return attributes?.Children ?? Array.Empty<Item>();
    }
}
