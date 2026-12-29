#nullable enable

using System;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

/// <summary>Encrypt and decrypt with a key that never leaves the server.</summary>
/// <remarks>
/// <para>The program sends the data and gets the ciphertext back; it never sees the key. This is what a KMS is for: nothing
/// that runs the program can leak the key, and the server decides who may use it. Common.cs says which variables name the
/// server.</para>
/// <code>dotnet run --project bindings/csharp/examples -- Encrypt</code>
/// </remarks>
internal static class Encrypt
{
    internal static int Run() => Common.Run(client =>
    {
        Id key = Common.CreateAesKey(client, Common.UniqueName("encrypt"),
            CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt);
        try
        {
            client.Activate(key).Send();
            Example(client, key);
        }
        finally
        {
            Common.Remove(client, key);
        }
    });

    /// <summary>How to encrypt: AES in GCM mode, which also authenticates the data.</summary>
    private static CryptographicParameters Gcm() => new CryptographicParameters()
        .WithBlockCipherMode(BlockCipherMode.Gcm)
        .WithIvLength(96) // in bits
        .WithTagLength(16) // in bytes: GCM needs both
        .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes)
        .WithRandomIv(true); // the server makes the IV

    private static void Example(Client client, Id key)
    {
        CryptographicParameters parameters = Gcm();
        byte[] plaintext = "the invoice of March"u8.ToArray();
        // Data that is authenticated but not encrypted: decrypting with other additional data fails.
        byte[] context = "customer 42"u8.ToArray();

        EncryptResponse encrypted = client.Encrypt(key, plaintext)
            .WithParameters(parameters)
            .WithAdditionalData(context)
            .Send();
        // Three things come back, and all three are needed to decrypt: store them together. None of them is secret.
        if (encrypted is not { Data: { } ciphertext, IvCounterNonce: { } iv, AuthenticatedEncryptionTag: { } tag })
        {
            throw new InvalidOperationException("the server did not return the ciphertext, an IV and a tag");
        }
        Console.WriteLine($"{plaintext.Length} bytes encrypted to {ciphertext.Length} (IV {iv.Length} bytes, tag {tag.Length} bytes)");

        DecryptResponse decrypted = client.Decrypt(key, ciphertext)
            .WithParameters(parameters)
            .WithIv(iv)
            .WithTag(tag)
            .WithAdditionalData(context)
            .Send();
        // The plaintext is a secret: a response does not print it.
        if (decrypted.Data is null || !decrypted.Data.AsSpan().SequenceEqual(plaintext))
        {
            throw new InvalidOperationException("the server did not return the plaintext");
        }
        Console.WriteLine("decrypted: " + System.Text.Encoding.UTF8.GetString(decrypted.Data));

        // With another context the server refuses: the data was tampered with.
        try
        {
            client.Decrypt(key, ciphertext)
                .WithParameters(parameters)
                .WithIv(iv)
                .WithTag(tag)
                .WithAdditionalData("customer 43"u8.ToArray())
                .Send();
        }
        catch (KmipException refusal)
        {
            Console.WriteLine($"with another context: refused ({refusal.Message})");
            return;
        }
        throw new InvalidOperationException("with another context: accepted");
    }
}
