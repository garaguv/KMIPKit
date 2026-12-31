#nullable enable

using System;
using System.Linq;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

/// <summary>
/// Change the key under encrypted data without the plaintext reaching the program: one batch that decrypts with
/// the old key and encrypts with the new one, on the server. The Decrypt is marked Ephemeral, so the server keeps
/// its output instead of returning it, and the Encrypt after it names that output instead of bytes.
/// </summary>
internal static class ReencryptExample
{
    internal static int Run() => Common.Run(client =>
    {
        Id? oldKey = null;
        Id? newKey = null;
        try
        {
            oldKey = client.CreateAesKey(256, KeyPurpose.Encrypt).WithName("kmipkit-csharp-reencrypt-old").Send().UniqueIdentifier!;
            client.Activate(oldKey).Send();
            newKey = client.CreateAesKey(256, KeyPurpose.Encrypt).WithName("kmipkit-csharp-reencrypt-new").Send().UniqueIdentifier!;
            client.Activate(newKey).Send();
            Reencrypt(client, oldKey, newKey);
        }
        finally
        {
            Common.Remove(client, oldKey);
            Common.Remove(client, newKey);
        }
    });

    private static void Reencrypt(Client client, Id oldKey, Id newKey)
    {
        // 1. Data encrypted some time ago with the old key: what a program has stored.
        byte[] plaintext = System.Text.Encoding.UTF8.GetBytes("the payroll of December");
        CryptographicParameters gcm = new CryptographicParameters()
            .WithBlockCipherMode(BlockCipherMode.Gcm)
            .WithIvLength(96) // in bits
            .WithTagLength(16) // in bytes: GCM needs both
            .WithRandomIv(true); // the server makes the IV
        EncryptResponse stored = client.Encrypt(oldKey, plaintext).WithParameters(gcm).Send();

        // 2. One message: decrypt with the old key, and encrypt with the new one what that decrypt produced.
        //    The IV and the tag the server chose (AES-GCM has both) go back with the ciphertext.
        using var batch = client.Batch();
        Receipt<DecryptResponse> decrypted = batch.Add(new DecryptRequest
        {
            UniqueIdentifier = oldKey,
            CryptographicParameters = gcm.ToItem(),
            Data = stored.Data,
            IvCounterNonce = stored.IvCounterNonce,
            AuthenticatedEncryptionTag = stored.AuthenticatedEncryptionTag,
        });
        Receipt<EncryptResponse> encrypted = batch.Add(new EncryptRequest
        {
            UniqueIdentifier = newKey,
            CryptographicParameters = gcm.ToItem(),
            Data = OperationData.OutputOf(Data.Decrypt),
        });
        // The plaintext stays on the server: the answer to the decrypt has no data.
        batch.Ephemeral(decrypted);
        BatchResults results = batch.Send();

        Console.WriteLine($"the plaintext came back: {(results.Get(decrypted).Data is null ? "no" : "yes")}");
        // What decrypting it needs is kept: the ciphertext, its IV and its tag.
        EncryptResponse rewrapped = results.Get(encrypted);
        Console.WriteLine($"encrypted again with the new key: {rewrapped.Data!.Length} bytes");

        // 3. The new ciphertext opens with the new key; the old key can now be retired.
        byte[] opened = client.Decrypt(newKey, rewrapped.Data)
            .WithParameters(gcm)
            .With(request =>
            {
                request.IvCounterNonce = rewrapped.IvCounterNonce;
                request.AuthenticatedEncryptionTag = rewrapped.AuthenticatedEncryptionTag;
            })
            .Send().Data!;
        if (!opened.SequenceEqual(plaintext))
        {
            throw new InvalidOperationException("the new key did not open it");
        }
        Console.WriteLine("the new key opens it: " + System.Text.Encoding.UTF8.GetString(opened));
    }
}
