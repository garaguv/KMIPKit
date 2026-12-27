#nullable enable

using System;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

/// <summary>Sign with a private key that never leaves the server, and verify the signature.</summary>
/// <remarks>
/// <para>Common.cs says which variables name the server.</para>
/// <code>dotnet run --project bindings/csharp/examples -- Sign</code>
/// </remarks>
internal static class Sign
{
    internal static int Run() => Common.Run(client =>
    {
        // A key pair is two objects: the private key signs, the public key verifies. The algorithm and the length are for
        // both; each key gets its own usage mask.
        CreateKeyPairResponse pair = client.CreateKeyPair(CryptographicAlgorithm.Rsa, 2048)
            .WithUsage(CryptographicUsageMask.Sign, CryptographicUsageMask.Verify)
            .Send();
        Id privateKey = pair.PrivateKeyUniqueIdentifier!;
        Id publicKey = pair.PublicKeyUniqueIdentifier!;
        try
        {
            Example(client, privateKey, publicKey);
        }
        finally
        {
            Common.Remove(client, privateKey);
            Common.Remove(client, publicKey);
        }
    });

    /// <summary>RSASSA-PSS with SHA-256. Saying it in every request, instead of relying on what the server does by default,
    /// gives the same signature scheme on every server.</summary>
    private static CryptographicParameters Pss() => new CryptographicParameters()
        .WithPaddingMethod(PaddingMethod.Pss)
        .WithHashingAlgorithm(HashingAlgorithm.Sha256)
        .WithSaltLength(32) // that of the digest
        .WithMaskGenerator(MaskGenerator.Mgf1)
        .WithMaskGeneratorHashingAlgorithm(HashingAlgorithm.Sha256)
        .WithCryptographicAlgorithm(CryptographicAlgorithm.Rsa);

    /// <summary>Whether <paramref name="signature"/> is the signature of <paramref name="data"/>, as the server
    /// says.</summary>
    private static bool Verify(Client client, Id publicKey, byte[] data, byte[] signature) =>
        client.SignatureVerify(publicKey, data, signature).WithParameters(Pss()).Send().ValidityIndicator
            == ValidityIndicator.Valid;

    private static void Example(Client client, Id privateKey, Id publicKey)
    {
        client.Activate(privateKey).Send();
        client.Activate(publicKey).Send();
        byte[] document = "pay 100 to Ana"u8.ToArray();

        SignResponse signed = client.Sign(privateKey, document).WithParameters(Pss()).Send();
        byte[] signature = signed.SignatureData
            ?? throw new InvalidOperationException("the server did not return the signature");
        Console.WriteLine($"signature of {signature.Length} bytes");

        // Anyone with the public key can verify: here the server does. (The public key can also be fetched with Get and used
        // locally.)
        Console.WriteLine("the document: valid = " + Text(Verify(client, publicKey, document, signature)));
        Console.WriteLine("another document: valid = "
            + Text(Verify(client, publicKey, "pay 900 to Ana"u8.ToArray(), signature)));
    }

    private static string Text(bool valid) => valid ? "true" : "false";
}
