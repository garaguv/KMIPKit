#nullable enable

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using KmipKit.Spec;

namespace KmipKit.Examples;

/// <summary>
/// The key of a tape, as the <em>Tape Library Client</em> profile of KMIP asks: made with the barcode of the cartridge
/// and with the bytes (the KAD) by which the tape names it, and found again with what the tape says (docs/tape.md). From
/// 1.6.0 on.
/// </summary>
internal static class TapeExample
{
    internal static int Run() => Common.Run(client =>
    {
        // The program chooses it, writes it on the tape and never repeats it: at most 32 bytes of unauthenticated KAD
        // and 60 of authenticated in LTO-6.
        // This one is new for each process only: enough here, where its key is destroyed.
        byte[] kad = System.Text.Encoding.UTF8.GetBytes(Common.UniqueName("tape"));
        Id? key = client.Create(new CreateRequest()
            .WithObjectType(ObjectType.SymmetricKey)
            .WithAttributes(Tape.AttributesToCreate(TapeFormat.Lto6, kad, [], "XXA012L6")
                .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
                .AddInteger(Tag.CryptographicLength, 256)
                .AddUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt))).UniqueIdentifier;
        try
        {
            Find(client, kad);
        }
        finally
        {
            Common.Remove(client, key);
        }
    });

    /// <summary>The tape is back in the drive: which is its key?</summary>
    private static void Find(Client client, byte[] kad)
    {
        Console.WriteLine($"key identifier: {Tape.KeyIdentifier(TapeFormat.Lto6, kad, [])}");
        // By the KAD, never by the barcode: two keys can have the same.
        IReadOnlyList<Id> keys = client.Locate(new LocateRequest()
            .WithAttributes(Tape.AttributesToLocate(TapeFormat.Lto6, kad, [])
                .AddEnumeration(Tag.ObjectType, ObjectType.SymmetricKey))).UniqueIdentifiers ?? [];
        if (keys.Count != 1)
        {
            throw new InvalidOperationException($"{keys.Count} keys for this tape, and not one");
        }
        byte[] key = client.KeyBytes(client.Get(keys[0]).Send().Object!);
        Console.WriteLine($"found the key of the tape: {key.Length * 8} bits");
        CryptographicOperations.ZeroMemory(key);
    }
}
