#nullable enable

using System;
using System.IO;
using KmipKit.Spec;

namespace KmipKit.Examples;

/// <summary>
/// Take a key of the KMS to AWS KMS without having it in clear: the KMS wraps it with the public key AWS gives, and the
/// program writes the file that <c>aws kms import-key-material</c> takes. For Azure and Google it is the same call with
/// another <see cref="Cloud"/> (docs/byok.md has the commands of each).
/// </summary>
/// <remarks>
/// <c>WRAPPING_KEY</c> names the file with the public key; the result is written beside it. From 1.3.0 on.
/// </remarks>
internal static class ByokExample
{
    internal static int Run()
    {
        if (Common.Variable("WRAPPING_KEY") is not { } file)
        {
            Console.Error.WriteLine("WRAPPING_KEY is not set: the file with the public key the cloud gave");
            return 1;
        }
        return Common.Run(client =>
        {
            // The key to take to the cloud; yours is there already.
            Id? key = client.CreateAesKey(256).WithName($"kmipkit-example-byok-{Environment.ProcessId}")
                .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt).Send().UniqueIdentifier;
            try
            {
                Example(client, key!.Text!, file);
            }
            finally
            {
                Common.Remove(client, key);
            }
        });
    }

    private static void Example(Client client, string key, string file)
    {
        byte[] wrappingKey = File.ReadAllBytes(file);

        byte[] wrapped = Byok.Wrap(client, key, Cloud.Aws, wrappingKey);

        File.WriteAllBytes(Path.Combine(Path.GetDirectoryName(file) ?? "", "EncryptedKeyMaterial.bin"), wrapped);
        Console.WriteLine($"wrote {wrapped.Length} bytes for AWS KMS");
    }
}
