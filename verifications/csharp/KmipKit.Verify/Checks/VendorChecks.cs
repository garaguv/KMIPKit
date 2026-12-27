#nullable enable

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
        s.Check(Area.VendorCosmian, "Opaque Data Type: Vendor", "100 bytes",
            "Register (Opaque Object, Opaque Data Type 0x80123456); Get",
            x => Objects.OpaqueRegisterAndGet(x, Cosmian.OpaqueDataType.Vendor));
        foreach ((uint algorithm, int bits, uint curve) in new[]
        {
            (CryptographicAlgorithm.Ed25519, 256, Cosmian.RecommendedCurve.CurveEd25519),
            (CryptographicAlgorithm.Ed448, 456, Cosmian.RecommendedCurve.CurveEd448),
        })
        {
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

    private static void CurveOf(Session s, uint algorithm, int bits, uint curve)
    {
        Kit.Pair pair = Kit.KeyPair(s, algorithm, bits, 0, CryptographicUsageMask.Sign, CryptographicUsageMask.Verify);
        uint found = Kit.ChildEnumeration(Kit.GetAttribute(s, pair.PublicId, Tag.CryptographicDomainParameters),
            Tag.RecommendedCurve);
        Session.Ensure(found != 0, "the public key has no Recommended Curve");
        Session.Ensure(found == curve, () => $"the Recommended Curve is {Kit.EnumName(Tag.RecommendedCurve, found)}");
    }
}
