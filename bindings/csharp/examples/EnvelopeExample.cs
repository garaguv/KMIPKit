#nullable enable

using System;
using System.IO;

using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

/// <summary>
/// Envelope encryption: seal data here with a key of its own, used once, that a key of the KMS protects. The KMS sees
/// 32 bytes per message, never the data, and its key never leaves it. The context is not stored: data opens only with
/// the context it was sealed with. Then the KMS key is rotated: a folder of sealed files moves to a new KMS key with
/// <c>RewrapFiles</c>, which a journal lets resume. docs/envelope.md says when to use this, and how.
/// </summary>
internal static class EnvelopeExample
{
    internal static int Run() => Common.Run(client =>
    {
        Id? keyId = null;
        Id? newKeyId = null;
        try
        {
            keyId = KmsKey(client, "kmipkit-csharp-envelope");
            string key = keyId.Text!;

            byte[] iban = System.Text.Encoding.UTF8.GetBytes("ES91 2100 0418 4502 0005 1332");
            using var envelope = new Envelope(key);
            // One Encrypt of the KMS: it encrypts the data key, not the data.
            byte[] sealedData = envelope.Seal(client, iban, "table=users;column=iban"u8);
            // What the sealed data says of itself, without the KMS.
            SealedInfo info = Envelope.Info(sealedData);
            string named = info.Key == key ? "created here" : info.Key;
            Console.WriteLine($"{iban.Length} bytes sealed to {sealedData.Length}, under the KMS key {named}");

            // One Decrypt of the KMS. The array is the program's to erase.
            byte[] opened = envelope.Open(client, sealedData, "table=users;column=iban"u8);
            Console.WriteLine("opened: " + System.Text.Encoding.UTF8.GetString(opened));
            Array.Clear(opened);

            // With another context it does not open.
            try
            {
                envelope.Open(client, sealedData, "table=users;column=name"u8);
                throw new InvalidOperationException("sealed data opened with another context");
            }
            catch (KmipException moved) when (moved.Kind == ErrorKind.Integrity)
            {
                Console.WriteLine($"with another context: {moved.Kind}");
            }

            newKeyId = KmsKey(client, "kmipkit-csharp-envelope-new");
            RotateFiles(client, key, newKeyId.Text!);
        }
        finally
        {
            Common.Remove(client, newKeyId);
            Common.Remove(client, keyId);
        }
    });

    /// <summary>An Active AES key that may Encrypt and Decrypt: a KMS key.</summary>
    private static Id KmsKey(Client client, string name)
    {
        Id id = client.CreateAesKey(256)
            .WithName(name)
            .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
            .Send().UniqueIdentifier!;
        try
        {
            client.Activate(id).Send();
        }
        catch
        {
            Common.Remove(client, id);
            throw;
        }
        return id;
    }

    /// <summary>
    /// After a rotation of the KMS key: sealed files move from the <paramref name="old"/> key to the
    /// <paramref name="newKey"/>, in place. Only the data keys are encrypted again.
    /// </summary>
    private static void RotateFiles(Client client, string old, string newKey)
    {
        string folder = Path.Combine(Path.GetTempPath(), "kmipkit-envelope-files-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            string[] files = [Path.Combine(folder, "a.sealed"), Path.Combine(folder, "b.sealed")];
            using (var sealing = new Envelope(old))
            {
                foreach (string file in files)
                {
                    File.WriteAllBytes(file, sealing.Seal(client, "a backup"u8, "backups"u8));
                }
            }
            // The new key seals; the old one is still accepted, to open what it sealed.
            using var envelope = new Envelope(newKey).Accept(old);
            string journal = Path.Combine(folder, "journal.txt");
            RewrapReport report = envelope.RewrapFiles(client, files, journal);
            Console.WriteLine($"rewrap_files: {report.Rewrapped} rewrapped, {report.Failed.Count} failed");
            // A second run (as after a stop) skips what the journal lists.
            RewrapReport again = envelope.RewrapFiles(client, files, journal);
            Console.WriteLine($"again: {again.Rewrapped} rewrapped, {again.Already} already done");
        }
        finally
        {
            Directory.Delete(folder, true);
        }
    }
}
