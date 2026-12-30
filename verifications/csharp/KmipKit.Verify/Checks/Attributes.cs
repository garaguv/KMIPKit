#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using KmipKit;
using KmipKit.Spec;
using KmipAttributes = KmipKit.Attributes;

namespace KmipKit.Verify.Checks;

/// <summary>
/// Attributes: for each one the server says it supports, whether a client can
/// set it, read it back and find objects by it, or, for the ones only the
/// server sets, whether the server sets it.
/// </summary>
public static class Attributes
{
    private const Area TableArea = Area.Attribute;
    private const long Later = 4_102_444_800L;
    private const long Earlier = 1_700_000_000L;
    private const string CertificateName = "kmipkit-interop-attributes";
    internal const uint OpaqueDataType = 0x80000001u;

    public static void Run(Session s)
    {
        SetByTheClient(s);
        SetByTheServer(s);
        SpecialCases(s);
        Digests(s);
    }

    /// <summary>
    /// The Digest of the keys the server makes: it is calculated on the Key Material (2.1 section
    /// 4.21, 3.0 section 4.24), and says that two copies are one key.
    /// </summary>
    private static void Digests(Session s)
    {
        foreach ((string variant, uint algorithm, bool isPrivate) in new[]
        {
            ("AES-256", CryptographicAlgorithm.Aes, false),
            ("RSA-2048, the private key", CryptographicAlgorithm.Rsa, true),
            ("RSA-2048, the public key", CryptographicAlgorithm.Rsa, false),
            ("EC P-256, the private key", CryptographicAlgorithm.Ec, true),
            ("EC P-256, the public key", CryptographicAlgorithm.Ec, false),
        })
        {
            // [attributes/digest-of-the-key-material]
            // The Digest that the server says of a key is the hash of its Key Material in the
            // format that the Digest names.
            // It makes 5 checks: AES-256 | RSA-2048, the private key | RSA-2048, the public key |
            // EC P-256, the private key | and more.
            // KMIP: Digest (4.21 in 2.0 and 2.1, 4.24 in 3.0).
            // It sends, in KMIP 2.1, for AES-256:
            //   <Operation type="Enumeration" value="GetAttributes"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <AttributeReference type="Enumeration" value="Digest"/>
            //   </RequestPayload>
            s.Check(TableArea, "Digest: of the Key Material", variant,
                (algorithm == CryptographicAlgorithm.Aes ? "Create" : "Create Key Pair")
                    + "; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with "
                    + "OpenSSL",
                s1 => DigestOfTheMaterial(s1, algorithm, isPrivate));
        }
    }

    private static void DigestOfTheMaterial(Session s, uint algorithm, bool isPrivate)
    {
        string id;
        if (algorithm == CryptographicAlgorithm.Aes)
        {
            id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        }
        else
        {
            bool ec = algorithm == CryptographicAlgorithm.Ec;
            Kit.Pair made = Kit.CreateKeyPair(s, algorithm, ec ? 256 : 2048, ec ? RecommendedCurve.P256 : 0,
                CryptographicUsageMask.Sign, CryptographicUsageMask.Verify);
            id = isPrivate ? made.PrivateId : made.PublicId;
        }
        static string Name(uint format) => format == 0 ? "no format" : Kit.EnumName(Tag.KeyFormatType, format);
        int compared = 0;
        foreach (Item digest in Kit.GetAttributes(s, id, Tag.Digest).Where(one => one.Tag == Tag.Digest))
        {
            if (Kit.ChildBytes(digest, Tag.DigestValue) is not byte[] value)
            {
                continue;
            }
            uint said = Kit.ChildEnumeration(digest, Tag.KeyFormatType);
            (uint format, byte[] bytes) = KeyMaterial(
                s.GoRaw("Get", new GetRequest().WithUniqueIdentifier(id).WithKeyFormatType(said)));
            uint hash = Kit.ChildEnumeration(digest, Tag.HashingAlgorithm);
            if (Local.Hashed(hash, bytes) is not byte[] right)
            {
                continue;
            }
            Session.Ensure(value.AsSpan().SequenceEqual(right),
                () => $"the Digest is not the {Kit.EnumName(Tag.HashingAlgorithm, hash)} of the Key Material in "
                    + $"{Name(format)}, and says that it is of {Name(said)}");
            compared++;
        }
        if (compared == 0)
        {
            throw Fail.NotRun("the server gives no Digest that can be compared");
        }
    }

    /// <summary>
    /// The Key Format Type and what a Digest is made of, in what a Get gives: the bytes of the
    /// Key Material, or its TTLV if it is a structure.
    /// </summary>
    private static (uint Format, byte[] Bytes) KeyMaterial(Item payload)
    {
        Item? block = payload.Children.Select(item => item.Child(Tag.KeyBlock)).FirstOrDefault(found => found is not null);
        Item material = block?.Child(Tag.KeyValue)?.Child(Tag.KeyMaterial)
            ?? throw Fail.Wrong("Get returned no Key Material");
        return (Kit.ChildEnumeration(block, Tag.KeyFormatType),
            material.Type == ItemType.ByteString ? material.BytesValue! : material.Encode(KmipKit.Encoding.Ttlv));
    }

    // ---- Reading attributes

    private static Item ReferenceTo(Item attribute)
    {
        if (attribute.Tag != Tag.Attribute)
        {
            return Kit.MakeReference(attribute.Tag);
        }
        return Item.Structure(Tag.AttributeReference, attribute.Child(Tag.VendorIdentification)!,
            attribute.Child(Tag.AttributeName)!);
    }

    private static GetAttributesRequest RequestFor(string id, Item reference) =>
        new GetAttributesRequest().WithUniqueIdentifier(id).WithAttributeReferences([reference]);

    private static IReadOnlyList<Item> ReadAttribute(Session s, string id, Item reference)
    {
        GetAttributesResponse answer = s.Go("Get Attributes", RequestFor(id, reference));
        return answer.Attributes?.Items ?? Array.Empty<Item>();
    }

    private static bool Has(IReadOnlyList<Item> found, Item expected)
    {
        if (expected.Tag == Tag.ProtectionStorageMask)
        {
            // KMIP 3.0, 4.50: the attribute records which of the requested
            // values were used, so any of them, and only them.
            return found.Any(mask => mask.Tag == Tag.ProtectionStorageMask
                && mask.IntegerValue is int value && value != 0 && (value & expected.IntegerValue) == value);
        }
        if (expected.Tag != Tag.UsageLimits)
        {
            return Kit.ItemsContain(found, expected);
        }
        foreach (Item limits in found)
        {
            if (limits.Tag == Tag.UsageLimits
                && Equals(limits.Child(Tag.UsageLimitsTotal), expected.Child(Tag.UsageLimitsTotal))
                && Equals(limits.Child(Tag.UsageLimitsUnit), expected.Child(Tag.UsageLimitsUnit)))
            {
                return true;
            }
        }
        return false;
    }

    private static void ExpectAttribute(Session s, string id, Item expected)
    {
        Item reference = ReferenceTo(expected);
        IReadOnlyList<Item> found;
        try
        {
            found = ReadAttribute(s, id, reference);
        }
        catch (Fail failure)
        {
            if (failure.WasLibraryError)
            {
                try
                {
                    Item payload = Kit.SendTolerant(s, "Get Attributes", RequestFor(id, reference));
                    Item? attributes = payload.Child(Tag.Attributes);
                    IReadOnlyList<Item> byHand = attributes?.Children ?? Array.Empty<Item>();
                    s.Note("read by hand, accepting the server's encoding, the value is "
                        + (Has(byHand, expected) ? "the one that was set" : "another"));
                }
                catch (Fail)
                {
                    // The failure that counts is the first one.
                }
            }
            throw;
        }
        if (found.Count == 0)
        {
            throw Fail.Wrong("Get Attributes does not return the attribute");
        }
        Session.Ensure(Has(found, expected), () => $"Get Attributes returns {Kit.ItemsLine(found)}");
    }

    private static string CreateWith(Session s, Item attribute)
    {
        KmipAttributes attributes = new KmipAttributes()
            .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
            .AddInteger(Tag.CryptographicLength, 256);
        CreateRequest request = new CreateRequest().WithObjectType(ObjectType.SymmetricKey).WithAttributes(attributes);
        // The server sets the Protection Storage Mask (KMIP 2.1, 4.44): the
        // client says in Protection Storage Masks which it takes, here each one
        // of these.
        if (attribute.Tag == Tag.ProtectionStorageMask)
        {
            request.WithProtectionStorageMasks([ProtectionStorageMask.Software, ProtectionStorageMask.Hardware]);
        }
        else
        {
            attributes.AddItem(attribute);
        }
        if (attribute.Tag != Tag.CryptographicUsageMask)
        {
            attributes.AddMask(Tag.CryptographicUsageMask, Kit.CipherUsage);
        }
        string id = Kit.TextOf(s.Go("Create", request).UniqueIdentifier)!;
        s.Track(id);
        return id;
    }

    private static string OptionalLine(Item? attribute) =>
        attribute is null ? "None" : $"Some({Kit.ItemLine(attribute)})";

    // ---- Attributes a client sets

    private enum Settable
    {
        Always,
        AtCreation,
    }

    private sealed record ClientAttribute(string Row, string Printed, Func<Session, Item> Build, Settable Settable);

    private static ClientAttribute Fixed(string row, string printed, Item item, Settable settable) =>
        new(row, printed, _ => item, settable);

    private static Item RotateName(Session s) => RotateName(s, "kmipkit-interop-rotated");

    internal static Item RotateName(Session s, string value)
    {
        if (s.Version == KmipVersion.V3_0)
        {
            return Item.Text(Tag.RotateName, value);
        }
        return Item.Structure(Tag.RotateName, Item.Text(Tag.RotateNameValue, value),
            Item.Enumeration(Tag.RotateNameType, RotateNameType.UninterpretedTextString));
    }

    private static bool Ruled(Session s, ClientAttribute attribute) =>
        attribute.Row == "Rotate Name" && s.Way == Way.Flexible;

    private static Item ByTheRuleOfTheServer(Session s, ClientAttribute attribute, Item item, string id)
    {
        if (!Ruled(s, attribute))
        {
            return item;
        }
        s.Note("the Rotate Name is the Unique Identifier of the object: a rule of the server");
        return RotateName(s, id);
    }

    private static Item UsageLimits(long total) =>
        Item.Structure(Tag.UsageLimits, Item.LongInteger(Tag.UsageLimitsTotal, total),
            Item.Enumeration(Tag.UsageLimitsUnit, UsageLimitsUnit.Object));

    private static List<ClientAttribute> ClientAttributes() => [
        Fixed("Activation Date", "ActivationDate(4102444800)",
            Item.DateTime(Tag.ActivationDate, Later), Settable.Always),
        Fixed("Alternative Name",
            "AlternativeName(AlternativeName { value: \"kmipkit-interop-alternative\", "
                + "name_type: UninterpretedTextString })",
            Item.Structure(Tag.AlternativeName, Item.Text(Tag.AlternativeNameValue, "kmipkit-interop-alternative"),
                Item.Enumeration(Tag.AlternativeNameType, AlternativeNameType.UninterpretedTextString)),
            Settable.Always),
        Fixed("Application Specific Information",
            "ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: "
                + "\"kmipkit-interop\", data: Some(\"application data\") })",
            Item.Structure(Tag.ApplicationSpecificInformation, Item.Text(Tag.ApplicationNamespace, "kmipkit-interop"),
                Item.Text(Tag.ApplicationData, "application data")),
            Settable.Always),
        Fixed("Comment", "Comment(\"a comment by kmipkit-interop\")",
            Item.Text(Tag.Comment, "a comment by kmipkit-interop"), Settable.Always),
        Fixed("Contact Information", "ContactInformation(\"kmipkit-interop@example.com\")",
            Item.Text(Tag.ContactInformation, "kmipkit-interop@example.com"), Settable.Always),
        Fixed("Cryptographic Parameters",
            "CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), "
                + "padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, "
                + "digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, "
                + "iv_length: None, tag_length: None, fixed_field_length: None, "
                + "invocation_field_length: None, counter_length: None, initial_counter_value: None, "
                + "salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, "
                + "p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, "
                + "context_string: None, input_key_material: None, internal: None, external_mu: None, "
                + "random: None })",
            new Kit.Parameters().Mode(BlockCipherMode.Cbc).Padding(PaddingMethod.Pkcs5).ToItem(), Settable.Always),
        Fixed("Cryptographic Usage Mask", "CryptographicUsageMask(CryptographicUsageMask(20))",
            Item.Mask(Tag.CryptographicUsageMask, CryptographicUsageMask.Encrypt | CryptographicUsageMask.WrapKey),
            Settable.AtCreation),
        Fixed("Deactivation Date", "DeactivationDate(4102531200)",
            Item.DateTime(Tag.DeactivationDate, Later + 86_400), Settable.Always),
        Fixed("Description", "Description(\"a description by kmipkit-interop\")",
            Item.Text(Tag.Description, "a description by kmipkit-interop"), Settable.Always),
        Fixed("Extractable", "Extractable(false)", Item.Bool(Tag.Extractable, false), Settable.AtCreation),
        new ClientAttribute("Link",
            "Link(Link { link_type: ParentLink, linked_object: Id(\"kmipkit-interop-parent\") })",
            s => Kit.MakeLink(s, LinkType.ParentLink, "kmipkit-interop-parent"), Settable.Always),
        Fixed("Name",
            "Name(Name { value: \"kmipkit-interop-named\", name_type: UninterpretedTextString })",
            Kit.MakeName("kmipkit-interop-named"), Settable.Always),
        Fixed("NIST Key Type", "NistKeyType(SymmetricDataEncryptionKey)",
            Item.Enumeration(Tag.NistKeyType, NistKeyType.SymmetricDataEncryptionKey), Settable.AtCreation),
        Fixed("Object Group", "ObjectGroup(\"kmipkit-interop-group\")",
            Item.Text(Tag.ObjectGroup, "kmipkit-interop-group"), Settable.Always),
        Fixed("PKCS#12 Friendly Name", "Pkcs12FriendlyName(\"kmipkit-interop-friendly\")",
            Item.Text(Tag.Pkcs12FriendlyName, "kmipkit-interop-friendly"), Settable.Always),
        Fixed("Process Start Date", "ProcessStartDate(4102448400)",
            Item.DateTime(Tag.ProcessStartDate, Later + 3_600), Settable.Always),
        Fixed("Protect Stop Date", "ProtectStopDate(4102452000)",
            Item.DateTime(Tag.ProtectStopDate, Later + 7_200), Settable.Always),
        Fixed("Protection Level", "ProtectionLevel(High)",
            Item.Enumeration(Tag.ProtectionLevel, ProtectionLevel.High), Settable.Always),
        Fixed("Protection Period", "ProtectionPeriod(86400)",
            Item.Interval(Tag.ProtectionPeriod, 86_400), Settable.Always),
        Fixed("Protection Storage Mask", "ProtectionStorageMask(ProtectionStorageMask(3))",
            Item.Mask(Tag.ProtectionStorageMask, ProtectionStorageMask.Software | ProtectionStorageMask.Hardware),
            Settable.AtCreation),
        Fixed("Quantum Safe", "QuantumSafe(true)", Item.Bool(Tag.QuantumSafe, true), Settable.Always),
        Fixed("Rotate Automatic", "RotateAutomatic(true)", Item.Bool(Tag.RotateAutomatic, true),
            Settable.AtCreation),
        Fixed("Rotate Interval", "RotateInterval(86400)", Item.Interval(Tag.RotateInterval, 86_400), Settable.Always),
        new ClientAttribute("Rotate Name",
            "RotateName(RotateName { value: \"kmipkit-interop-rotated\", name_type: UninterpretedTextString })",
            RotateName, Settable.Always),
        Fixed("Rotate Offset", "RotateOffset(3600)", Item.Interval(Tag.RotateOffset, 3_600), Settable.Always),
        Fixed("Sensitive", "Sensitive(true)", Item.Bool(Tag.Sensitive, true), Settable.Always),
        Fixed("Usage Limits", "UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })",
            UsageLimits(1000), Settable.AtCreation),
        Fixed("Vendor Attribute",
            "Vendor(VendorAttribute { vendor_identification: \"kmipkit\", attribute_name: \"interop\", "
                + "attribute_value: Some(TextString(\"a vendor value\")) })",
            Item.Structure(Tag.Attribute, Item.Text(Tag.VendorIdentification, "kmipkit"),
                Item.Text(Tag.AttributeName, "interop"), Item.Text(Tag.AttributeValue, "a vendor value")),
            Settable.Always),
    ];

    private static void SetByTheClient(Session s)
    {
        foreach (ClientAttribute attribute in ClientAttributes())
        {
            ClientAttribute a = attribute;
            bool storage = a.Row == "Protection Storage Mask";
            string given = storage ? "Protection Storage Masks: Software, Hardware" : $"the attribute {a.Printed}";
            string then = storage
                ? "Get Attributes (the attribute); Locate (the attribute); Locate (the other mask, which must not find it)"
                : "Create another without it; Locate (the attribute)";
            // [attributes/set-with-create]
            // The server keeps the attribute that the Create gives, and Get Attributes gives it
            // back with the same value.
            // It makes 28 checks: Activation Date | Alternative Name | Application Specific
            // Information | Comment | and more.
            // KMIP: Create (6.1.8); Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
            // It sends, in KMIP 2.1, for Activation Date (in the others change ActivationDate,
            // AlternativeName, AlternativeNameType, AlternativeNameValue, ApplicationData and
            // more):
            //   <Operation type="Enumeration" value="Create"/>
            //   <RequestPayload>
            //     <ObjectType type="Enumeration" value="SymmetricKey"/>
            //     <Attributes>
            //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
            //       <CryptographicLength type="Integer" value="256"/>
            //       <ActivationDate type="DateTime" value="2100-01-01T00:00:00+00:00"/>
            //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
            //     </Attributes>
            //   </RequestPayload>
            s.Check(TableArea, a.Row, "set with Create and read back",
                $"Create (AES-256, {given}); Get Attributes (the attribute)",
                x =>
                {
                    Item item = a.Build(x);
                    string id = CreateWith(x, item);
                    ExpectAttribute(x, id, item);
                });
            if (a.Settable == Settable.Always)
            {
                // [attributes/set-on-an-object]
                // An object that exists takes the attribute, or another value of it if it has one,
                // and Get Attributes gives it back.
                // It makes 22 checks: Activation Date | Alternative Name | Application Specific
                // Information | Comment | and more.
                // KMIP: Add Attribute (6.1.2); Modify Attribute (6.1.33 in 2.0, 6.1.34 in 2.1,
                // 6.1.40 in 3.0).
                // It sends, in KMIP 2.1, for Activation Date (in the others change ActivationDate,
                // AlternativeName, AlternativeNameType, AlternativeNameValue, ApplicationData and
                // more):
                //   <Operation type="Enumeration" value="AddAttribute"/>
                //   <RequestPayload>
                //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
                //     <NewAttribute>
                //       <ActivationDate type="DateTime" value="2100-01-01T00:00:00+00:00"/>
                //     </NewAttribute>
                //   </RequestPayload>
                s.Check(TableArea, a.Row, "set on an existing object and read back",
                    $"Create (AES-256); Add Attribute ({a.Printed}), or Modify Attribute if the object has it already; "
                        + "Get Attributes (the attribute)",
                    x =>
                    {
                        string id = Kit.CreateAes(x, 256, Kit.CipherUsage);
                        Item item = ByTheRuleOfTheServer(x, a, a.Build(x), id);
                        try
                        {
                            x.Go("Add Attribute", new AddAttributeRequest().WithUniqueIdentifier(id).WithNewAttribute(item));
                        }
                        catch (Fail f)
                        {
                            if (f.RefusalReason != "Attribute Single Valued")
                            {
                                throw;
                            }
                            x.Note("the object had the attribute: set with Modify Attribute");
                            x.Go("Modify Attribute",
                                new ModifyAttributeRequest().WithUniqueIdentifier(id).WithNewAttribute(item));
                        }
                        ExpectAttribute(x, id, item);
                    });
            }
            // [operations/locate/by-attribute]
            // Of two keys, Locate finds the one that has the attribute, and not the other.
            // It makes 28 checks: by Activation Date | by Alternative Name | by Application
            // Specific Information | by Comment | and more.
            // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
            // It sends, in KMIP 2.1, for by Activation Date (in the others change ActivationDate,
            // AlternativeName, AlternativeNameType, AlternativeNameValue, ApplicationData and
            // more):
            //   <Operation type="Enumeration" value="Locate"/>
            //   <RequestPayload>
            //     <Attributes>
            //       <ActivationDate type="DateTime" value="2100-01-01T00:00:00+00:00"/>
            //     </Attributes>
            //   </RequestPayload>
            s.Check(Area.Operation, "Locate", // Another check looks for a key by its name alone.
                "by " + a.Row + (a.Row == "Name" ? ", beside a key without it" : string.Empty),
                $"Create (AES-256, {given}); {then}",
                x => LocateBy(x, a));
        }
    }

    /// <summary>
    /// Every object has a Protection Storage Mask, so that there is none without
    /// it: a key is found by the mask it has, and not by the other one.
    /// </summary>
    private static void LocateByStorage(Session s, Item attribute)
    {
        string id = CreateWith(s, attribute);
        IReadOnlyList<Item> found = ReadAttribute(s, id, ReferenceTo(attribute));
        Item its = Kit.ItemsGet(found, Tag.ProtectionStorageMask)
            ?? throw Fail.Wrong("Get Attributes does not return the attribute");
        Session.Ensure(Has(new[] { its }, attribute), () => $"it has {Kit.ItemLine(its)}");
        int has = its.IntegerValue ?? 0;
        int other = (attribute.IntegerValue ?? 0) & ~has;
        if (other == 0)
        {
            // One that has both is not found by a third.
            other = (int)ProtectionStorageMask.OnProcessor;
        }
        foreach ((int mask, bool finds) in new[] { (has, true), (other, false) })
        {
            LocateResponse located = s.Go("Locate", new LocateRequest().WithAttributes(
                new KmipAttributes().AddMask(Tag.ProtectionStorageMask, (uint)mask)));
            bool there = (located.UniqueIdentifiers ?? Array.Empty<Id>()).Any(each => each.Text == id);
            Session.Ensure(there == finds, () => $"Locate by the Protection Storage Mask {mask} "
                + $"{(finds ? "does not find" : "finds")} the key, which has {has}");
        }
    }

    private static void LocateBy(Session s, ClientAttribute wanted)
    {
        Item attribute = wanted.Build(s);
        if (attribute.Tag == Tag.ProtectionStorageMask)
        {
            LocateByStorage(s, attribute);
            return;
        }
        string with;
        if (Ruled(s, wanted))
        {
            with = Kit.CreateAes(s, 256, Kit.CipherUsage);
            attribute = ByTheRuleOfTheServer(s, wanted, attribute, with);
            s.Go("Add Attribute", new AddAttributeRequest().WithUniqueIdentifier(with).WithNewAttribute(attribute));
        }
        else
        {
            with = CreateWith(s, attribute);
        }
        string without = Kit.CreateAes(s, 256, Kit.CipherUsage);
        LocateResponse located = s.Go("Locate",
            new LocateRequest().WithAttributes(new KmipAttributes().AddItem(attribute)));
        IReadOnlyList<Id> found = located.UniqueIdentifiers ?? Array.Empty<Id>();
        bool findsWith = false;
        bool findsWithout = false;
        foreach (Id id in found)
        {
            if (id.Text == with)
            {
                findsWith = true;
            }
            if (id.Text == without)
            {
                findsWithout = true;
            }
        }
        int count = found.Count;
        Session.Ensure(findsWith, () => $"Locate does not find the object ({count} others found)");
        Session.Ensure(!findsWithout, "Locate also finds the object that does not have the attribute");
    }

    // ---- Attributes the server sets

    private enum Fixture
    {
        NewKey,
        ActiveKey,
        CompromisedKey,
        DestroyedKey,
        ReplacementKey,
        EcPrivateKey,
        Certificate,
        IssuedCertificate,
        KeyCertificate,
        OpaqueObject,
        KeyWithoutValue,
    }

    private static string FixtureSent(Fixture fixture) => fixture switch
    {
        Fixture.NewKey => "Create (AES-256)",
        Fixture.ActiveKey => "Create (AES-256); Activate",
        Fixture.CompromisedKey => "Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)",
        Fixture.DestroyedKey => "Create (AES-256); Activate; Revoke; Destroy",
        Fixture.ReplacementKey => "Create (AES-256); Activate; Re-key",
        Fixture.EcPrivateKey => "Create Key Pair (EC, P-256)",
        Fixture.Certificate => "Register (Certificate, X.509, self-signed here)",
        Fixture.IssuedCertificate => "Certify (a certificate the server issues)",
        Fixture.KeyCertificate => "Certify (of a public key the server holds)",
        Fixture.OpaqueObject => "Register (Opaque Object)",
        Fixture.KeyWithoutValue => "Register (AES-256 key without its Key Value, with a Key Value Location)",
        _ => throw new InvalidOperationException(fixture.ToString()),
    };

    /// <summary>Makes the object, and the public key it must link to; null if it is not made with one.</summary>
    private static (string Id, string? PublicKey) MakeFixture(Fixture fixture, Session s)
    {
        switch (fixture)
        {
            case Fixture.EcPrivateKey:
            {
                Kit.Pair pair = Kit.CreateKeyPair(s, CryptographicAlgorithm.Ec, 256, RecommendedCurve.P256,
                    CryptographicUsageMask.Sign, CryptographicUsageMask.Verify);
                return (pair.PrivateId, pair.PublicId);
            }
            case Fixture.KeyCertificate:
            {
                // KMIP links the certificate to the public key it certifies
                // (2.1, 6.1.7): only if the server holds that key. A PKCS#10
                // request has its key in it, which is no object of the server.
                Operations.Certified made = Operations.SelfSigned(s, CertificateName);
                return (made.Certificate, made.PublicId);
            }
            default:
                return (MakeAlone(fixture, s), null);
        }
    }

    private static string MakeAlone(Fixture fixture, Session s)
    {
        switch (fixture)
        {
            case Fixture.NewKey:
                return Kit.CreateAes(s, 256, Kit.CipherUsage);
            case Fixture.ActiveKey:
                return Kit.ActiveAes(s, 256, Kit.CipherUsage);
            case Fixture.CompromisedKey:
            {
                string id = Kit.ActiveAes(s, 256, Kit.CipherUsage);
                RevokeAsCompromised(s, id);
                return id;
            }
            case Fixture.DestroyedKey:
            {
                string id = Kit.ActiveAes(s, 256, Kit.CipherUsage);
                Kit.Revoke(s, id, RevocationReasonCode.CessationOfOperation);
                s.Go("Destroy", new DestroyRequest().WithUniqueIdentifier(id));
                return id;
            }
            case Fixture.ReplacementKey:
                return Kit.ReKey(s, Kit.ActiveAes(s, 256, Kit.CipherUsage));
            case Fixture.Certificate:
            {
                byte[] der = Local.Certificate(Local.Rsa(), CertificateName);
                Item certificate = Item.Structure(Tag.Certificate,
                    Item.Enumeration(Tag.CertificateType, CertificateType.X509),
                    Item.Bytes(Tag.CertificateValue, der));
                return Kit.Register(s, certificate, null);
            }
            case Fixture.IssuedCertificate:
                return Operations.Issued(s, CertificateName);
            case Fixture.OpaqueObject:
            {
                Item opaque = Item.Structure(Tag.OpaqueObject,
                    Item.Enumeration(Tag.OpaqueDataType, OpaqueDataType),
                    Item.Bytes(Tag.OpaqueDataValue, Kit.Bytes(95, 64)));
                return Kit.Register(s, opaque, null);
            }
            case Fixture.KeyWithoutValue:
            {
                Item block = Item.Structure(Tag.KeyBlock,
                    Item.Enumeration(Tag.KeyFormatType, KeyFormatType.Raw),
                    Item.Enumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes),
                    Item.Integer(Tag.CryptographicLength, 256));
                return Kit.Register(s, Kit.MakeKey(Tag.SymmetricKey, block),
                    Kit.KeyAttributes(CryptographicAlgorithm.Aes, 256, Kit.CipherUsage)
                        .AddItem(KeyValueLocation()));
            }
            default:
                throw new InvalidOperationException(fixture.ToString());
        }
    }

    private static Item KeyValueLocation() =>
        Item.Structure(Tag.KeyValueLocation,
            Item.Text(Tag.KeyValueLocationValue, "kmipkit-interop-elsewhere"),
            Item.Enumeration(Tag.KeyValueLocationType, KeyValueLocationType.UninterpretedTextString));

    private static void RevokeAsCompromised(Session s, string id)
    {
        Item reason = Item.Structure(Tag.RevocationReason,
            Item.Enumeration(Tag.RevocationReasonCode, RevocationReasonCode.KeyCompromise),
            Item.Text(Tag.RevocationMessage, "kmipkit interoperability test"));
        s.Go("Revoke", new RevokeRequest().WithUniqueIdentifier(id).WithRevocationReason(reason)
            .WithCompromiseOccurrenceDate(Earlier));
    }

    private static bool IsBoolean(Item attribute, bool expected) => attribute.BooleanValue == expected;

    private static bool IsEnumeration(Item attribute, uint expected) => attribute.EnumerationValue == expected;

    private static bool IsTrue(Item? attribute) => attribute is not null && IsBoolean(attribute, true);

    private static bool IsFalse(Item? attribute) => attribute is not null && IsBoolean(attribute, false);

    private static bool IsTheCertificateName(Item attribute) =>
        attribute.Type == ItemType.TextString && attribute.TextValue == CertificateName;

    private static bool IsOver500(Item attribute) => attribute.IntegerValue > 500;

    private static bool IsX509(Item attribute) => IsEnumeration(attribute, CertificateType.X509);

    private static bool IsTheDateGiven(Item attribute) => attribute.DateTimeValue == Earlier;

    private static bool HasADigestValue(Item attribute)
    {
        byte[]? value = Kit.ChildBytes(attribute, Tag.DigestValue);
        return value is not null && value.Length > 0;
    }

    private static bool IsASymmetricKeyFormat(Item attribute) =>
        IsEnumeration(attribute, KeyFormatType.Raw)
        || IsEnumeration(attribute, KeyFormatType.TransparentSymmetricKey);

    private static bool IsAtLeastOne(Item attribute) => attribute.IntegerValue >= 1;

    private sealed record ServerAttribute(string Row, uint Tag, Fixture Fixture, Func<Item, bool>? Expected);

    private static List<ServerAttribute> ServerAttributes() => [
        new ServerAttribute("Activation Date", Tag.ActivationDate, Fixture.ActiveKey, null),
        new ServerAttribute("Always Sensitive", Tag.AlwaysSensitive, Fixture.NewKey, IsFalse),
        new ServerAttribute("Certificate Attributes", Tag.CertificateSubjectCn, Fixture.Certificate, IsTheCertificateName),
        new ServerAttribute("Certificate Attributes", Tag.CertificateIssuerCn, Fixture.Certificate, IsTheCertificateName),
        new ServerAttribute("Certificate Attributes", Tag.CertificateSubjectCn, Fixture.IssuedCertificate, IsTheCertificateName),
        new ServerAttribute("Certificate Length", Tag.CertificateLength, Fixture.Certificate, IsOver500),
        new ServerAttribute("Certificate Length", Tag.CertificateLength, Fixture.IssuedCertificate, null),
        new ServerAttribute("Certificate Type", Tag.CertificateType, Fixture.IssuedCertificate, IsX509),
        new ServerAttribute("Digital Signature Algorithm", Tag.DigitalSignatureAlgorithm, Fixture.IssuedCertificate, null),
        new ServerAttribute("X.509 Certificate Identifier", Tag.X509CertificateIdentifier, Fixture.IssuedCertificate, null),
        new ServerAttribute("X.509 Certificate Issuer", Tag.X509CertificateIssuer, Fixture.IssuedCertificate, null),
        new ServerAttribute("X.509 Certificate Subject", Tag.X509CertificateSubject, Fixture.IssuedCertificate, null),
        new ServerAttribute("Link", Tag.Link, Fixture.KeyCertificate, null),
        new ServerAttribute("Certificate Type", Tag.CertificateType, Fixture.Certificate, IsX509),
        new ServerAttribute("Compromise Date", Tag.CompromiseDate, Fixture.CompromisedKey, null),
        new ServerAttribute("Compromise Occurrence Date", Tag.CompromiseOccurrenceDate, Fixture.CompromisedKey, IsTheDateGiven),
        new ServerAttribute("Cryptographic Algorithm", Tag.CryptographicAlgorithm, Fixture.NewKey,
            a => IsEnumeration(a, CryptographicAlgorithm.Aes)),
        new ServerAttribute("Cryptographic Domain Parameters", Tag.CryptographicDomainParameters, Fixture.EcPrivateKey,
            a => Kit.ChildEnumeration(a, Tag.RecommendedCurve) == RecommendedCurve.P256),
        new ServerAttribute("Cryptographic Length", Tag.CryptographicLength, Fixture.NewKey,
            a => a.IntegerValue == 256),
        new ServerAttribute("Deactivation Date", Tag.DeactivationDate, Fixture.DestroyedKey, null),
        new ServerAttribute("Destroy Date", Tag.DestroyDate, Fixture.DestroyedKey, null),
        new ServerAttribute("Digest", Tag.Digest, Fixture.NewKey, HasADigestValue),
        new ServerAttribute("Digital Signature Algorithm", Tag.DigitalSignatureAlgorithm, Fixture.Certificate, null),
        new ServerAttribute("Extractable", Tag.Extractable, Fixture.NewKey, IsTrue),
        new ServerAttribute("Fresh", Tag.Fresh, Fixture.NewKey, IsTrue),
        new ServerAttribute("Initial Date", Tag.InitialDate, Fixture.NewKey, null),
        new ServerAttribute("Key Format Type", Tag.KeyFormatType, Fixture.NewKey, IsASymmetricKeyFormat),
        new ServerAttribute("Key Value Location", Tag.KeyValueLocation, Fixture.KeyWithoutValue,
            a => Kit.ItemEqual(a, KeyValueLocation())),
        new ServerAttribute("Key Value Present", Tag.KeyValuePresent, Fixture.KeyWithoutValue, IsFalse),
        new ServerAttribute("Last Change Date", Tag.LastChangeDate, Fixture.NewKey, null),
        new ServerAttribute("Lease Time", Tag.LeaseTime, Fixture.NewKey, null),
        new ServerAttribute("Link", Tag.Link, Fixture.EcPrivateKey, null),
        new ServerAttribute("Never Extractable", Tag.NeverExtractable, Fixture.NewKey, IsFalse),
        new ServerAttribute("Object Type", Tag.ObjectType, Fixture.NewKey,
            a => IsEnumeration(a, ObjectType.SymmetricKey)),
        new ServerAttribute("Opaque Data Type", Tag.OpaqueDataType, Fixture.OpaqueObject,
            a => IsEnumeration(a, OpaqueDataType)),
        new ServerAttribute("Original Creation Date", Tag.OriginalCreationDate, Fixture.NewKey, null),
        new ServerAttribute("Random Number Generator", Tag.RandomNumberGenerator, Fixture.NewKey, null),
        new ServerAttribute("Revocation Reason", Tag.RevocationReason, Fixture.CompromisedKey,
            a => Kit.ChildEnumeration(a, Tag.RevocationReasonCode) == RevocationReasonCode.KeyCompromise),
        new ServerAttribute("Rotate Date", Tag.RotateDate, Fixture.ReplacementKey, null),
        new ServerAttribute("Rotate Generation", Tag.RotateGeneration, Fixture.ReplacementKey, IsAtLeastOne),
        new ServerAttribute("Rotate Latest", Tag.RotateLatest, Fixture.ReplacementKey, IsTrue),
        new ServerAttribute("Sensitive", Tag.Sensitive, Fixture.NewKey, IsFalse),
        new ServerAttribute("State", Tag.State, Fixture.ActiveKey, a => IsEnumeration(a, State.Active)),
        new ServerAttribute("State", Tag.State, Fixture.DestroyedKey,
            a => IsEnumeration(a, State.Destroyed) || IsEnumeration(a, State.DestroyedCompromised)),
        new ServerAttribute("Unique Identifier", Tag.UniqueIdentifier, Fixture.NewKey, null),
        new ServerAttribute("X.509 Certificate Identifier", Tag.X509CertificateIdentifier, Fixture.Certificate, null),
        new ServerAttribute("X.509 Certificate Issuer", Tag.X509CertificateIssuer, Fixture.Certificate, null),
        new ServerAttribute("X.509 Certificate Subject", Tag.X509CertificateSubject, Fixture.Certificate, null),
    ];

    private static void SetByTheServer(Session s)
    {
        foreach (ServerAttribute wanted in ServerAttributes())
        {
            ServerAttribute w = wanted;
            string name = Kmip.TagName(w.Tag)!;
            string made = FixtureSent(w.Fixture);
            // [attributes/set-by-the-server]
            // The server sets the attribute by itself after that operation, with the value that
            // KMIP says it has then.
            // It makes 48 checks: Activation Date: set by the server: Activation Date after Create
            // (AES-256); Activate | Always Sensitive: set by the server: Always Sensitive after
            // Create (AES-256) | Certificate Attributes: set by the server: Certificate Subject CN
            // after Register (Certificate, X.509, self-signed here) | Certificate Attributes: set
            // by the server: Certificate Issuer CN after Register (Certificate, X.509, self-signed
            // here) | and more.
            // KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
            // It sends, in KMIP 2.1, for Activation Date: set by the server: Activation Date after
            // Create (AES-256); Activate (in the others change AttributeReference):
            //   <Operation type="Enumeration" value="GetAttributes"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <AttributeReference type="Enumeration" value="ActivationDate"/>
            //   </RequestPayload>
            s.Check(TableArea, w.Row, $"set by the server: {name} after {made}",
                $"{made}; Get Attributes ({name})", x => SetByTheServerCheck(x, w));
        }
    }

    private static void SetByTheServerCheck(Session s, ServerAttribute wanted)
    {
        // Before making an object a server may refuse to make.
        if (!Kmip.TagInVersion(wanted.Tag, s.Version))
        {
            throw new Fail(Outcome.NotInVersion($"{Kmip.TagName(wanted.Tag)} does not exist in KMIP {s.Version.Label()}"));
        }
        var (id, publicKey) = MakeFixture(wanted.Fixture, s);
        IReadOnlyList<Item> found = ReadAttribute(s, id, Kit.MakeReference(wanted.Tag));
        Item? attribute = Kit.ItemsGet(found, wanted.Tag);
        if (attribute is null)
        {
            if (wanted.Tag == Tag.LeaseTime)
            {
                s.Go("Obtain Lease", new ObtainLeaseRequest().WithUniqueIdentifier(id));
            }
            throw Fail.Wrong("Get Attributes does not return the attribute");
        }
        s.Note("the server's value: " + Kit.ItemLine(attribute));
        if (wanted.Tag == Tag.Link && publicKey is not null)
        {
            Session.Ensure(Kit.ItemsContain(found, Kit.MakeLink(s, LinkType.PublicKeyLink, publicKey)),
                () => $"no Public Key Link to the public key: {Kit.ItemsLine(found)}");
        }
        if (wanted.Tag == Tag.UniqueIdentifier)
        {
            Session.Ensure(attribute.TextValue == id, () => $"the attribute is {Kit.ItemLine(attribute)}");
        }
        if (wanted.Expected is not null)
        {
            // In KMIP 3.0 Revoke leaves the object Compromised whatever the
            // reason (6.1.51), and State only for a compromise (4.67).
            bool compromised = wanted.Tag == Tag.State && IsEnumeration(attribute, State.DestroyedCompromised);
            Session.Ensure(wanted.Expected(attribute) && (!compromised || s.Version == KmipVersion.V3_0), () => $"the attribute is {Kit.ItemLine(attribute)}");
        }
    }

    // ---- Special cases

    private static void RotateNameAsText(Session s)
    {
        const string value = "kmipkit-interop-rotated";
        if (s.Version == KmipVersion.V2_0)
        {
            throw new Fail(Outcome.NotInVersion("Rotate Name does not exist in KMIP 2.0"));
        }
        KmipAttributes attributes = new KmipAttributes()
            .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
            .AddInteger(Tag.CryptographicLength, 256)
            .AddRaw(Item.Text(Tag.RotateName, value))
            .AddMask(Tag.CryptographicUsageMask, Kit.CipherUsage);
        string id = Kit.TextOf(s.Go("Create",
            new CreateRequest().WithObjectType(ObjectType.SymmetricKey).WithAttributes(attributes)).UniqueIdentifier)!;
        s.Track(id);
        Item payload = Kit.SendTolerant(s, "Get Attributes", RequestFor(id, Kit.MakeReference(Tag.RotateName)));
        bool found = false;
        foreach (Item field in payload.Children)
        {
            Item? name = field.Child(Tag.RotateName);
            if (name is not null && name.Type == ItemType.TextString && name.TextValue == value)
            {
                found = true;
            }
        }
        Session.Ensure(found, () => $"Get Attributes returns {Kit.ItemLine(payload)}");
    }

    private static void ArchiveDate(Session s)
    {
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        s.Go("Archive", new ArchiveRequest().WithUniqueIdentifier(id));
        Item? found = Kit.GetAttribute(s, id, Tag.ArchiveDate);
        Session.Ensure(found is not null, "Get Attributes does not return the attribute");
    }

    private static void ShortIdentifierAsRead(Session s)
    {
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        Item? found = Kit.GetAttribute(s, id, Tag.ShortUniqueIdentifier);
        Session.Ensure(found is not null && found.Type == ItemType.ByteString && found.BytesValue is { Length: > 0 },
            () => $"Get Attributes returns {OptionalLine(found)}");
    }

    private static string Quoted(byte[] bytes)
    {
        var output = new StringBuilder("\"");
        foreach (byte b in bytes)
        {
            if (b == '"' || b == '\\')
            {
                output.Append('\\').Append((char)b);
            }
            else if (b >= 0x20 && b < 0x7F)
            {
                output.Append((char)b);
            }
            else
            {
                output.Append(string.Format(CultureInfo.InvariantCulture, "\\x{0:x2}", b));
            }
        }
        return output.Append('"').ToString();
    }

    private static void ShortIdentifierByHand(Session s)
    {
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        Item payload = Kit.SendTolerant(s, "Get Attributes",
            RequestFor(id, Kit.MakeReference(Tag.ShortUniqueIdentifier)));
        Item? attributes = payload.Child(Tag.Attributes);
        Item? first = attributes is not null && attributes.Count > 0 ? attributes.At(0) : null;
        if (first is null || first.Tag != Tag.ShortUniqueIdentifier || first.Type != ItemType.ByteString)
        {
            throw Fail.Wrong($"Get Attributes returns {Kit.ItemLine(attributes)}");
        }
        byte[] identifier = first.BytesValue!;
        s.Note($"{identifier.Length} bytes: {Quoted(identifier)}");
        Session.Ensure(identifier.Length > 0, "the Short Unique Identifier is empty");
    }

    /// <summary>Get must not return the key value in the clear, where it returns that of an ordinary key.</summary>
    private static void RefusedInTheClear(Session s, string id)
    {
        Kit.GetBytes(s, Kit.CreateAes(s, 256, Kit.CipherUsage));
        GetResponse got;
        try
        {
            got = s.Go("Get", new GetRequest().WithUniqueIdentifier(id));
        }
        catch (Fail failure)
        {
            if (!failure.WasRefused)
            {
                throw;
            }
            s.Note("Get is refused with " + failure.RefusalReason);
            return;
        }
        throw Fail.Wrong($"Get returns {Kit.Describe(got.Object)}");
    }

    private static void ProtectedKey(Session s, uint createdWith, bool value, uint thenRead)
    {
        string id = CreateWith(s, Item.Bool(createdWith, value));
        if (thenRead == 0)
        {
            RefusedInTheClear(s, id);
            return;
        }
        Item? found = Kit.GetAttribute(s, id, thenRead);
        Session.Ensure(IsTrue(found), () => $"Get Attributes returns {OptionalLine(found)}");
    }

    private static void FreshAfterGet(Session s)
    {
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        Kit.Get(s, id);
        Item? found = Kit.GetAttribute(s, id, Tag.Fresh);
        Session.Ensure(IsFalse(found), () => $"Get Attributes returns {OptionalLine(found)}");
    }

    private static void EncryptOnce(Session s, string id, int nonce) =>
        s.Go("Encrypt", new EncryptRequest().WithUniqueIdentifier(id).WithData(Kit.Bytes(96, 16))
            .WithCryptographicParameters(Operations.Gcm()).WithIvCounterNonce(Kit.Bytes(nonce, 12)));

    private static void UsageLimitsCount(Session s)
    {
        string id = CreateWith(s, UsageLimits(2));
        Kit.Activate(s, id);
        EncryptOnce(s, id, 97);
        EncryptOnce(s, id, 98);
        Fail? third = null;
        try
        {
            EncryptOnce(s, id, 99);
        }
        catch (Fail failure)
        {
            third = failure;
        }
        Item? found = Kit.GetAttribute(s, id, Tag.UsageLimits);
        s.Note("after three uses: " + OptionalLine(found));
        if (third is null)
        {
            throw Fail.Wrong("a key limited to two uses encrypted three times");
        }
        if (!third.WasRefused)
        {
            throw third;
        }
        s.Note("the third Encrypt is refused with " + third.RefusalReason);
        // 2.1 §4.59: the count is of the uses that remain.
        Session.Ensure(found?.Child(Tag.UsageLimitsCount)?.LongValue == 0,
            "the Usage Limits Count is not 0 after the two uses");
    }

    private static void ActivationDateInThePast(Session s)
    {
        string id = CreateWith(s, Item.DateTime(Tag.ActivationDate, Earlier));
        Kit.ExpectState(s, id, State.Active);
    }

    private static void SpecialCases(Session s)
    {
        // [attributes/rotate-name]
        // The server takes a Rotate Name written as a text, and gives it back.
        // KMIP: Rotate Name (4.53 in 2.1, 4.59 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <RotateName type="TextString" value="kmipkit-interop-rotated"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.Check(TableArea, "Rotate Name", "written as a Text String, as KMIP 3.0 writes it",
            "Create (AES-256, Rotate Name as a Text String); Get Attributes (Rotate Name), read by hand",
            RotateNameAsText);

        // [attributes/archive-date]
        // A key that was archived has the date of it.
        // KMIP: Archive (6.1.4); Archive Date (4.5).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Archive"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.Check(TableArea, "Archive Date", "set by the server: Archive Date after Archive",
            "Create (AES-256); Archive; Get Attributes (Archive Date)", ArchiveDate);

        // [attributes/short-unique-identifier/set-by-the-server-as-the-library]
        // The key has a Short Unique Identifier, as bytes, which the library reads.
        // KMIP: Short Unique Identifier (4.49 in 2.0, 4.56 in 2.1, 4.62 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="ShortUniqueIdentifier"/>
        //   </RequestPayload>
        s.Check(TableArea, "Short Unique Identifier", "set by the server, as the library reads it",
            "Create (AES-256); Get Attributes (Short Unique Identifier)", ShortIdentifierAsRead);
        // [attributes/short-unique-identifier/set-by-the-server-accepting-a-text]
        // The key has a Short Unique Identifier, and it is not empty, though it comes as text where
        // KMIP has bytes.
        // KMIP: Short Unique Identifier (4.49 in 2.0, 4.56 in 2.1, 4.62 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="ShortUniqueIdentifier"/>
        //   </RequestPayload>
        s.Check(TableArea, "Short Unique Identifier",
            "set by the server, accepting a Text String where the standard has a Byte String",
            "Create (AES-256); Get Attributes (Short Unique Identifier); the response is read by hand",
            ShortIdentifierByHand);

        // [attributes/sensitive]
        // Get refuses a key that was made Sensitive, when it is not asked for wrapped, and gives
        // one that was not.
        // KMIP: Sensitive (4.48 in 2.0, 4.55 in 2.1, 4.61 in 3.0); Get (6.1.19 in 2.0 and 2.1,
        // 6.1.25 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <Sensitive type="Boolean" value="true"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.Check(TableArea, "Sensitive", "a sensitive key is not returned in the clear",
            "Create (AES-256, Sensitive true); Create (AES-256); Get of the second, which must work; Get of the first, "
                + "which must fail",
            x => ProtectedKey(x, Tag.Sensitive, true, 0));
        // [attributes/always-sensitive]
        // A key that was made Sensitive is Always Sensitive.
        // KMIP: Always Sensitive (4.3).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="AlwaysSensitive"/>
        //   </RequestPayload>
        s.Check(TableArea, "Always Sensitive", "true for a key created sensitive",
            "Create (AES-256, Sensitive true); Get Attributes (Always Sensitive)",
            x => ProtectedKey(x, Tag.Sensitive, true, Tag.AlwaysSensitive));
        // [attributes/extractable]
        // Get refuses a key that was made not Extractable, and gives one that was not.
        // KMIP: Extractable (4.23 in 2.0 and 2.1, 4.26 in 3.0); Get (6.1.19 in 2.0 and 2.1, 6.1.25
        // in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <Extractable type="Boolean" value="false"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.Check(TableArea, "Extractable", "a key that is not extractable is not returned",
            "Create (AES-256, Extractable false); Create (AES-256); Get of the second, which must work; Get of the "
                + "first, which must fail",
            x => ProtectedKey(x, Tag.Extractable, false, 0));
        // [attributes/never-extractable]
        // A key that was made not Extractable is Never Extractable.
        // KMIP: Never Extractable (4.33 in 2.0 and 2.1, 4.37 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="NeverExtractable"/>
        //   </RequestPayload>
        s.Check(TableArea, "Never Extractable", "true for a key created not extractable",
            "Create (AES-256, Extractable false); Get Attributes (Never Extractable)",
            x => ProtectedKey(x, Tag.Extractable, false, Tag.NeverExtractable));

        // [attributes/fresh]
        // Fresh is false once a Get has given the key.
        // KMIP: Fresh (4.24 in 2.0 and 2.1, 4.27 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <AttributeReference type="Enumeration" value="Fresh"/>
        //   </RequestPayload>
        s.Check(TableArea, "Fresh", "false once the key has been returned",
            "Create (AES-256); Get; Get Attributes (Fresh)", FreshAfterGet);
        // [attributes/usage-limits]
        // A key for two objects encrypts two and refuses the third, and its count goes down.
        // KMIP: Usage Limits (4.52 in 2.0, 4.59 in 2.1, 4.69 in 3.0); Encrypt (6.1.17 in 2.0 and
        // 2.1, 6.1.23 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <UsageLimits>
        //         <UsageLimitsTotal type="LongInteger" value="2"/>
        //         <UsageLimitsUnit type="Enumeration" value="Object"/>
        //       </UsageLimits>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.Check(TableArea, "Usage Limits", "the count goes down with use",
            "Create (AES-256, Usage Limits: 2 objects); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) "
                + "three times; Get Attributes (Usage Limits)",
            UsageLimitsCount);
        // [attributes/activation-date]
        // A key made with an Activation Date that is past is Active at once.
        // KMIP: Activation Date (4.1); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <ActivationDate type="DateTime" value="2023-11-14T22:13:20+00:00"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.Check(TableArea, "Activation Date", "a date in the past at Create makes the key Active",
            "Create (AES-256, Activation Date in the past); Get Attributes (State)",
            ActivationDateInThePast);
    }
}
