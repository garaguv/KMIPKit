#nullable enable

using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using KmipKit.Spec;

namespace KmipKit.Examples;

/// <summary>
/// A certificate request and a certificate, each signed with a private key that never leaves the KMS, through the
/// classes .NET has for that: <see cref="KmipECDsa"/> is an <see cref="ECDsa"/>.
/// </summary>
/// <remarks>
/// A TLS server is not here because <c>SslStream</c> does not take such a key: docs/csharp/platform-keys.md says what
/// to use. From 1.3.0 on.
/// </remarks>
internal static class SigningKeyExample
{
    internal static int Run() => Common.Run(client =>
    {
        // A real program has the identifiers of its keys in its settings.
        CreateKeyPairResponse web = Pair(client), authority = Pair(client);
        try
        {
            using var pool = Pool.Open(Common.Options(), 2);
            Example(pool, web, authority);
        }
        finally
        {
            foreach (CreateKeyPairResponse pair in new[] { web, authority })
            {
                Common.Remove(client, pair.PrivateKeyUniqueIdentifier);
                Common.Remove(client, pair.PublicKeyUniqueIdentifier);
            }
        }
    });

    private static CreateKeyPairResponse Pair(Client client)
    {
        CreateKeyPairResponse pair = client.CreateKeyPair(CryptographicAlgorithm.Ec, 256)
            .WithAttribute(Structures.CryptographicDomainParameters(RecommendedCurve.P256))
            .WithUsage(CryptographicUsageMask.Sign, CryptographicUsageMask.Verify).Send();
        client.Activate(pair.PrivateKeyUniqueIdentifier!).Send();
        return pair;
    }

    private static KmipECDsa Key(Pool pool, CreateKeyPairResponse pair) =>
        KmipECDsa.Read(pool, pair.PrivateKeyUniqueIdentifier!.Text!, pair.PublicKeyUniqueIdentifier!.Text!);

    private static void Example(Pool pool, CreateKeyPairResponse web, CreateKeyPairResponse authority)
    {
        using KmipECDsa webKey = Key(pool, web);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("web.example.com");
        var wanted = new CertificateRequest("CN=web.example.com", webKey, HashAlgorithmName.SHA256);
        wanted.CertificateExtensions.Add(names.Build());
        // What is sent to an authority.
        byte[] request = wanted.CreateSigningRequest();
        Console.WriteLine($"a request for {wanted.SubjectName.Name}");

        // The authority: its key is in the KMS too. Reading the request checks its signature.
        using KmipECDsa authorityKey = Key(pool, authority);
        CertificateRequest read = CertificateRequest.LoadSigningRequest(request, HashAlgorithmName.SHA256);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 certificate = read.Create(new X500DistinguishedName("CN=Example CA"),
            X509SignatureGenerator.CreateForECDsa(authorityKey), now, now.AddDays(90), RandomNumberGenerator.GetBytes(16));
        Console.WriteLine($"a certificate of {certificate.Subject}, issued by {certificate.Issuer}");
    }
}
