#nullable enable

using System;
using KmipKit;
using KmipKit.Spec;
using KmipKit.Vendors;

namespace KmipKit.Examples;

internal static class Certificate
{
    internal static int Run() => Common.Run(client =>
    {
        Id? privId = null;
        Id? pubId = null;
        Id? certId = null;
        try
        {
            CreateKeyPairResponse pair = client.CreateKeyPair(CryptographicAlgorithm.Rsa, 2048)
                .WithPrivateKeyAttribute(Structures.Name("kmipkit-csharp-cert-key"))
                .WithPublicKeyAttribute(Structures.Name("kmipkit-csharp-cert-key-public"))
                .WithUsage(CryptographicUsageMask.Sign, CryptographicUsageMask.Verify)
                .Send();
            privId = pair.PrivateKeyUniqueIdentifier;
            pubId = pair.PublicKeyUniqueIdentifier;

            // Certify the public key. The request names no authority, and KMIP
            // leaves to the server which one signs then. Cosmian KMS 5.30.0
            // signs with the private key of the same pair (self-signed).
            CertifyCall<CertifyResponse> certify = client.Certify(pubId!).WithName("kmipkit-csharp-cert");
            Profile? profile = Common.SelectedProfile();
            if (profile?.Vendor()?.Product == Cosmian.Product)
            {
                certify.WithAttribute(new CosmianCertificateAttributes()
                    .WithSubjectCn("app.example.com")
                    .WithSubjectO("Example Corp")
                    .ToItem());
            }

            certId = certify.Send().UniqueIdentifier;
            GetResponse got = client.Get(certId!).Send();
            byte[]? der = got.Object?.Child(Tag.CertificateValue)?.BytesValue;
            if (der is not null)
            {
                Console.WriteLine("-----BEGIN CERTIFICATE-----");
                Console.WriteLine(Convert.ToBase64String(der, Base64FormattingOptions.InsertLineBreaks));
                Console.WriteLine("-----END CERTIFICATE-----");
            }
        }
        finally
        {
            Common.Remove(client, certId);
            Common.Remove(client, privId);
            Common.Remove(client, pubId);
        }
    });
}
