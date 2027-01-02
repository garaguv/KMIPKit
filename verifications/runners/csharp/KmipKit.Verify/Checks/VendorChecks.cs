#nullable enable

using System;
using System.Collections.Generic;
using KmipKit;
using KmipKit.Spec;
using KmipKit.Vendors;

namespace KmipKit.Verify.Checks;

/// <summary>
/// What a product adds to KMIP, the one that --vendor names: here what no other check is near
/// to. The rows of its algorithms are where those of KMIP are, in Algorithms, Objects and
/// Operations. The cases in files (docs/vendor-cases.md) are only in the program of Rust.
/// </summary>
internal static class VendorChecks
{
    public static void Run(Session s)
    {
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
        s.Check(Area.VendorCosmian, "Vendor Attribute: tag", "set, read and located by",
            "Create (AES-256); Add Attribute (the Vendor Attribute); Get Attributes, by its name; "
                + "Locate, by its value, which must find the key and nothing else",
            TagSet);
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
        s.Check(Area.VendorCosmian, "Vendor Attribute: tag", "deleted",
            "Create (AES-256); Add Attribute (the Vendor Attribute); Delete Attribute, by its name; "
                + "Get Attributes, by its name, and Locate, by its value, which must find nothing",
            TagDeleted);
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
        s.Check(Area.VendorCosmian, "Opaque Data Type: Vendor", "100 bytes",
            "Register (Opaque Object, Opaque Data Type 0x80123456); Get",
            x => Objects.OpaqueRegisterAndGet(x, Cosmian.OpaqueDataType.Vendor));
        foreach ((uint algorithm, int bits, uint curve) in new[]
        {
            (CryptographicAlgorithm.Ed25519, 256, Cosmian.RecommendedCurve.CurveEd25519),
            (CryptographicAlgorithm.Ed448, 456, Cosmian.RecommendedCurve.CurveEd448),
        })
        {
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
            s.Check(Area.VendorCosmian, "Recommended Curve: Curve Ed25519 and Curve Ed448",
                Kit.EnumName(Tag.CryptographicAlgorithm, algorithm),
                "Create Key Pair; Get Attributes (Cryptographic Domain Parameters) of the public key",
                x => CurveOf(x, algorithm, bits, curve));
        }
        foreach (string row in new[] { "Those of the product", "Those of --vendor-cases" })
        {
            s.NotRun(Area.VendorCases, row, "every case", "the requests of the cases", "only the program in Rust");
        }
    }

    // Its value is a JSON array of texts.
    private static string Json(string tag) => $"[\"{tag}\"]";

    /// <summary>A new key with a tag that no other object has.</summary>
    private static (string Id, string Tag) Tagged(Session s)
    {
        string tag = s.Name();
        string id = Kit.CreateAes(s, 256, Kit.CipherUsage);
        Envelopes.Step(s, "Add Attribute", c =>
            c.AddAttribute(id, Item.VendorAttribute(Cosmian.Attribute.Tag, Json(tag))).Send());
        return (id, tag);
    }

    /// <summary>The tag of an object as the server gives it; empty if it has none.</summary>
    private static string TagOf(Session s, string id) =>
        Envelopes.Step(s, "Get Attributes", c => c.GetAttributes(id).WithAttribute(Cosmian.Attribute.Tag).Send())
            .Attributes?.VendorAttribute(Cosmian.Attribute.Tag)?.TextValue ?? string.Empty;

    private static IReadOnlyList<Id> WithTheTag(Session s, string tag) =>
        Operations.Locate(s, new KmipKit.Attributes().AddVendorAttribute(Cosmian.Attribute.Tag, Json(tag)));

    private static void TagSet(Session s)
    {
        (string id, string tag) = Tagged(s);
        string read = TagOf(s, id);
        Session.Ensure(read.Contains(tag, StringComparison.Ordinal),
            () => $"Get Attributes returned {read}, without the tag {tag}");
        IReadOnlyList<Id> found = WithTheTag(s, tag);
        Session.Ensure(found.Count == 1 && found[0].Text == id,
            () => $"Locate by the tag found {found.Count} objects, and not the key alone");
    }

    private static void TagDeleted(Session s)
    {
        (string id, string tag) = Tagged(s);
        Envelopes.Step(s, "Delete Attribute", c => c.DeleteAttribute(id, Cosmian.Attribute.Tag).Send());
        string read = TagOf(s, id);
        Session.Ensure(!read.Contains(tag, StringComparison.Ordinal),
            () => $"Get Attributes returned {read} after Delete Attribute");
        Session.Ensure(WithTheTag(s, tag).Count == 0, "Locate by the tag finds the key after Delete Attribute");
    }

    private static void CurveOf(Session s, uint algorithm, int bits, uint curve)
    {
        Kit.Pair pair = Kit.KeyPair(s, algorithm, bits, 0, CryptographicUsageMask.Sign, CryptographicUsageMask.Verify);
        uint found = Kit.ChildEnumeration(Kit.GetAttribute(s, pair.PublicId, Tag.CryptographicDomainParameters),
            Tag.RecommendedCurve);
        Session.Ensure(found != 0, "the public key has no Recommended Curve");
        Session.Ensure(found == curve, () => $"the Recommended Curve is {Kit.EnumName(Tag.RecommendedCurve, found)}");
    }
}
