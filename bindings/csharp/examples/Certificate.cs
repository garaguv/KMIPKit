#nullable enable

using System;
using KmipKit;
using KmipKit.Spec;
using KmipKit.Vendors;

namespace KmipKit.Examples;

/// <summary>Have the server issue an X.509 certificate for a key pair it holds, and write it as PEM.</summary>
/// <remarks>
/// <code>
/// dotnet run --project bindings/csharp/examples -- Certificate
/// KMIP_PROFILE="Cosmian KMS 5.30.0" dotnet run --project bindings/csharp/examples -- Certificate
/// </code>
/// <para>The first form is KMIP and nothing else. With the profile of Cosmian KMS, which reads the subject only from a
/// structure of its own, the example sends that structure instead: it shows how a vendor's extension is used
/// (<c>KmipKit.Vendors</c>) with the same methods as everything else. Common.cs says which variables name the server.</para>
/// </remarks>
internal static class Certificate
{
    internal static int Run() => Common.Run(client =>
    {
        // The private key signs the certificate (CertificateSign); the public key is the one certified.
        CreateKeyPairResponse pair = client.CreateKeyPair(CryptographicAlgorithm.Rsa, 2048, KeyPurpose.Sign)
            .WithUsage(CryptographicUsageMask.Sign | CryptographicUsageMask.CertificateSign, CryptographicUsageMask.Verify)
            .Send();
        Id privateKey = pair.PrivateKeyUniqueIdentifier!;
        Id publicKey = pair.PublicKeyUniqueIdentifier!;
        Id? certificate = null;
        try
        {
            certificate = Example(client, privateKey, publicKey);
            Show(client, certificate);
        }
        finally
        {
            Common.Remove(client, certificate);
            Common.Remove(client, privateKey);
            Common.Remove(client, publicKey);
        }
    });

    /// <summary>Whether the profile the environment names (KMIP_PROFILE) is Cosmian KMS's.</summary>
    private static bool ForCosmian() =>
        string.Equals(Common.SelectedProfile()?.Product, "Cosmian KMS", StringComparison.OrdinalIgnoreCase);

    /// <summary>The subject as Cosmian KMS 5.30.0 reads it: its own Certificate Attributes structure, which
    /// <c>KmipKit.Vendors</c> builds with every field, the empty ones too.</summary>
    private static Item CosmianSubject(string commonName) => new Cosmian.CertificateAttributes()
        .WithSubjectCn(commonName)
        .WithSubjectO("Example")
        .WithSubjectC("ES")
        .ToItem();

    /// <summary>Writes DER bytes as a PEM certificate.</summary>
    private static void PrintPem(byte[] der) =>
        Console.WriteLine(System.Security.Cryptography.PemEncoding.WriteString("CERTIFICATE", der));

    /// <summary>Gives the identifier of what was issued.</summary>
    private static Id Example(Client client, Id privateKey, Id publicKey)
    {
        client.Activate(privateKey).Send();
        client.Activate(publicKey).Send();
        string commonName = Common.UniqueName("certificate");

        // Certify the public key. Without an issuer, the certificate is signed with the private key of the same pair:
        // self-signed.
        CertifyCall<CertifyResponse> certify = client.Certify(publicKey);
        if (ForCosmian())
        {
            // A vendor's attribute is added as the item it is.
            certify.WithAttribute(CosmianSubject(commonName));
        }
        else
        {
            // KMIP 2.x: the subject is one attribute per field.
            certify.WithAttribute(Item.Enumeration(Tag.CertificateType, CertificateType.X509))
                .WithAttribute(Item.Text(Tag.CertificateSubjectCn, commonName))
                .WithAttribute(Item.Text(Tag.CertificateSubjectO, "Example"))
                .WithAttribute(Item.Text(Tag.CertificateSubjectC, "ES"));
        }
        Id certificate = certify.Send().UniqueIdentifier!;
        Console.WriteLine($"issued certificate {certificate}");
        return certificate;
    }

    private static void Show(Client client, Id certificate)
    {
        // A certificate is a managed object like a key: Get returns it, in DER.
        GetResponse got = client.Get(certificate).Send();
        if (got.ObjectType != ObjectType.Certificate)
        {
            throw new InvalidOperationException($"{certificate} is not a certificate");
        }
        PrintPem(got.Object?.Child(Tag.CertificateValue)?.BytesValue
            ?? throw new InvalidOperationException("the certificate has no value"));
    }
}
