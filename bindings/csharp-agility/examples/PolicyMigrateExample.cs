#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using KmipKit.Spec;

namespace KmipKit.Agility.Examples;

/// <summary>
/// The policy changes, and the program follows it: a key of 128 bits is replaced by one of 256, what it encrypted is
/// encrypted again, and a document gets two signatures, of two algorithms. It destroys at the end only the keys it made. The
/// server is named as for every example (Common.cs).
/// </summary>
internal static class PolicyMigrateExample
{
    private const string Archive = """
        format: 1
        name: archive
        recipes:
          archive-dek:
            object_type: Symmetric Key
            attributes:
              Cryptographic Algorithm: AES
              Cryptographic Length: 128
              Cryptographic Usage Mask: [Encrypt, Decrypt]
          archive-rsa:
            object_type: Key Pair
            attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 3072}
            private_key_attributes: {Cryptographic Usage Mask: [Sign]}
            public_key_attributes: {Cryptographic Usage Mask: [Verify]}
          archive-ed25519:
            object_type: Key Pair
            attributes: {Cryptographic Algorithm: Ed25519, Cryptographic Length: 256}
            private_key_attributes: {Cryptographic Usage Mask: [Sign]}
            public_key_attributes: {Cryptographic Usage Mask: [Verify]}

        """;

    /// <summary>
    /// An Active key, or a pair, by recipe. <paramref name="mine"/> receives each key made, for <see cref="Run"/> to destroy.
    /// </summary>
    private static Id Make(Client client, Guard guard, string recipe, string name, List<Id> mine)
    {
        Created made = guard.CreateKey(client, recipe, name);
        mine.Add(made.UniqueIdentifier);
        client.Activate(made.UniqueIdentifier).Send();
        if (made.PublicKey is not null)
        {
            mine.Add(made.PublicKey);
            client.Activate(made.PublicKey).Send();
        }
        return made.UniqueIdentifier;
    }

    private static void Data(Client client, Guard guard, string name, List<Id> mine)
    {
        Id old = Make(client, guard, "archive-dek", name, mine);
        byte[] letter = "letter 1: dear all"u8.ToArray();
        byte[] shelf = "shelf 7"u8.ToArray();
        Item gcm = new CryptographicParameters()
            .WithBlockCipherMode(BlockCipherMode.Gcm)
            .WithIvLength(96) // in bits
            .WithTagLength(16) // in bytes: GCM needs both
            .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes)
            .ToItem();
        // To encrypt, the server makes the IV, and returns it.
        Item gcmRandomIv = new CryptographicParameters()
            .WithBlockCipherMode(BlockCipherMode.Gcm)
            .WithIvLength(96) // in bits
            .WithTagLength(16) // in bytes: GCM needs both
            .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes)
            .WithRandomIv(true)
            .ToItem();
        // What the program keeps: all that Decrypt needs.
        Encrypted kept = Encrypted.Of(client.Send(new EncryptRequest
        {
            UniqueIdentifier = old,
            Data = letter,
            CryptographicParameters = gcmRandomIv,
            AuthenticatedEncryptionAdditionalData = shelf,
        }), shelf, gcm);

        // The policy asks for 256 bits from now on.
        using (Policy after = Policy.FromYaml(Archive.Replace("Length: 128", "Length: 256")))
        {
            guard.SetPolicy(after);
        }
        // [migrate]
        Rotated? migrated = guard.Migrate(client, "archive-dek", name);
        if (migrated is not null)
        {
            mine.Add(migrated.Created.UniqueIdentifier);
            // The new key was made all the same: with a problem that the name
            // did not move, Migrate again goes on with it.
            Console.WriteLine($"migrated, with {migrated.Problems.Count} problems");
            foreach (RotationProblem problem in migrated.Problems)
            {
                Console.WriteLine($"problem: {problem.Kind}: {Common.Escaped(problem.Message)}");
            }
        }
        Rotated? again = guard.Migrate(client, "archive-dek", name);
        Console.WriteLine($"there is nothing more to migrate: {(again is null ? "true" : "false")}");
        // [/migrate]

        // [reencrypt]
        // First without the plaintext leaving the server; if it cannot, this
        // program accepts that it comes and goes back.
        var options = new ReencryptOptions { CryptographicParameters = gcmRandomIv };
        Encrypted? moved;
        try
        {
            moved = guard.Reencrypt(client, "archive-dek", name, kept, options);
        }
        catch (AgilityException why) when (why.Status == AgilityStatus.PlaintextNeeded)
        {
            Console.WriteLine("the server needs the plaintext to come to the program");
            moved = guard.Reencrypt(client, "archive-dek", name, kept, options with { ThroughTheClient = true });
        }
        if (moved is not null)
        {
            // Here a program stores all of `moved`, and only then drops `kept`.
            byte[]? read = client.Send(new DecryptRequest
            {
                UniqueIdentifier = moved.Id,
                Data = moved.Data,
                CryptographicParameters = gcm,
                IvCounterNonce = moved.IvCounterNonce,
                AuthenticatedEncryptionTag = moved.AuthenticatedEncryptionTag,
                AuthenticatedEncryptionAdditionalData = moved.AuthenticatedEncryptionAdditionalData,
            }).Data;
            Console.WriteLine($"the letter is read with the new key: {(letter.SequenceEqual(read!) ? "true" : "false")}");
        }
        // [/reencrypt]
    }

    private static string Shown(IReadOnlyList<SignatureCheck> checks) => $"{checks[0].State}, {checks[1].State}";

    private static void Signatures(Client client, Guard guard, string rsa, string ed25519)
    {
        // [sign]
        byte[] contract = "contract 1"u8.ToArray();
        // An RSA key has to be told how it signs; Ed25519 has one way.
        Item pss = new CryptographicParameters()
            .WithCryptographicAlgorithm(CryptographicAlgorithm.Rsa)
            .WithPaddingMethod(PaddingMethod.Pss)
            .WithHashingAlgorithm(HashingAlgorithm.Sha256)
            .WithSaltLength(32) // that of the digest
            .WithMaskGenerator(MaskGenerator.Mgf1)
            .WithMaskGeneratorHashingAlgorithm(HashingAlgorithm.Sha256)
            .ToItem();
        SignWith[] keys = [new("archive-rsa", rsa, pss), new("archive-ed25519", ed25519)];
        IReadOnlyList<KeySignature> signed = guard.SignDual(client, keys, contract);
        // It returns only if both are good.
        IReadOnlyList<SignatureCheck> checks = guard.VerifyDual(client, contract, signed);
        Console.WriteLine($"the two signatures: {Shown(checks)}");
        // [/sign]

        // [altered]
        // One that is not right is enough to refuse both, by default.
        byte[] wrong = [.. signed[0].Signature];
        wrong[0] ^= 1;
        KeySignature[] altered = [signed[0] with { Signature = wrong }, signed[1]];
        try
        {
            guard.VerifyDual(client, contract, altered);
        }
        catch (AgilityException why) when (why.Checks is not null)
        {
            Console.WriteLine($"with one altered, refused: {Shown(why.Checks)}");
        }
        checks = guard.VerifyDual(client, contract, altered, new VerifyOptions { OneIsEnough = true });
        Console.WriteLine($"if one is enough: {Shown(checks)}");
        // [/altered]
    }

    internal static int Run(string[] args)
    {
        var mine = new List<Id>();
        using Policy policy = Policy.FromYaml(Archive);
        using var guard = new Guard(policy, Mode.Enforce);
        using Client client = Client.Connect(Common.Options().WithRequestHook(guard.Hook));
        try
        {
            Data(client, guard, Common.UniqueName("archive"), mine);
            string rsa = Common.UniqueName("rsa");
            string ed25519 = Common.UniqueName("ed25519");
            Make(client, guard, "archive-rsa", rsa, mine);
            Make(client, guard, "archive-ed25519", ed25519, mine);
            Signatures(client, guard, rsa, ed25519);
        }
        finally
        {
            mine.ForEach(key => Common.Retire(client, key));
        }
        return 0;
    }
}
