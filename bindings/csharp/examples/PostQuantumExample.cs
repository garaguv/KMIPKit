#nullable enable

using System;
using System.Collections.Generic;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

/// <summary>
/// Post-quantum keys that never leave the server: sign and verify with
/// ML-DSA, and agree on an AES key with ML-KEM.
///
/// It needs a KMIP 3.0 server: KMIP 2.x has neither these algorithms nor
/// Encapsulate and Decapsulate, and the library then refuses the first
/// request without sending it. From 1.2.0 on.
/// </summary>
internal static class PostQuantumExample
{
    /// <summary>What was made, the last first, to remove it at the end whatever happens.</summary>
    private static readonly Stack<Id> Created = new();

    private static Id Made(Id? id)
    {
        Created.Push(id!);
        return id!;
    }

    internal static int Run() => Common.Run(client =>
    {
        try
        {
            Signatures(client);
            KeyAgreement(client);
        }
        finally
        {
            foreach (Id id in Created) Common.Remove(client, id);
        }
    });

    /// <summary>
    /// A new key pair, Active. The algorithm says the parameter set, which
    /// fixes the sizes: there is no Cryptographic Length to give, so the
    /// request is written with its fields, and not with
    /// client.CreateKeyPair(algorithm, length, KeyPurpose.Sign).
    /// </summary>
    private static (Id Private, Id Public) ActivePair(Client client, uint algorithm, uint privateUsage, uint publicUsage)
    {
        CreateKeyPairResponse pair = client.CreateKeyPair(new CreateKeyPairRequest()
            .WithCommonAttributes(new Attributes().AddEnumeration(Tag.CryptographicAlgorithm, algorithm))
            .WithPrivateKeyAttributes(new Attributes().AddMask(Tag.CryptographicUsageMask, privateUsage))
            .WithPublicKeyAttributes(new Attributes().AddMask(Tag.CryptographicUsageMask, publicUsage)));
        (Id Private, Id Public) keys = (Made(pair.PrivateKeyUniqueIdentifier), Made(pair.PublicKeyUniqueIdentifier));
        client.Activate(keys.Private).Send();
        client.Activate(keys.Public).Send();
        return keys;
    }

    /// <summary>ML-DSA (FIPS 204): the private key signs, the public key verifies.</summary>
    private static void Signatures(Client client)
    {
        var pair = ActivePair(client, CryptographicAlgorithm.MlDsa65,
            CryptographicUsageMask.Sign, CryptographicUsageMask.Verify);
        byte[] document = System.Text.Encoding.UTF8.GetBytes("pay 100 to Ana");
        byte[] signature = client.Sign(pair.Private, document).Send().SignatureData!;
        Console.WriteLine($"ML-DSA-65: a signature of {signature.Length} bytes");

        string Valid(byte[] data) => client.SignatureVerify(pair.Public, data, signature).Send()
            .ValidityIndicator == ValidityIndicator.Valid ? "true" : "false";
        Console.WriteLine($"the document: valid = {Valid(document)}");
        Console.WriteLine($"an altered document: valid = {Valid(System.Text.Encoding.UTF8.GetBytes("pay 900 to Ana"))}");
    }

    /// <summary>
    /// ML-KEM (FIPS 203): the sender, with the public key, and the receiver,
    /// with the private key, end with the same secret, and an AES key from
    /// it. Here one program is both.
    /// </summary>
    private static void KeyAgreement(Client client)
    {
        var pair = ActivePair(client, CryptographicAlgorithm.MlKem768,
            CryptographicUsageMask.KeyAgreement, CryptographicUsageMask.KeyAgreement);

        // The secret is a Secret Data object that other keys are derived from.
        Item kem = new CryptographicParameters().WithKemAlgorithm(KemAlgorithm.Mlkem).ToItem();
        Attributes attributes = new Attributes()
            .AddMask(Tag.CryptographicUsageMask, CryptographicUsageMask.DeriveKey)
            .AddDateTime(Tag.ActivationDate, DateTimeOffset.UtcNow);

        EncapsulateResponse sent = client.Encapsulate(new EncapsulateRequest()
            .WithUniqueIdentifier(pair.Public).WithCryptographicParameters(kem).WithAttributes(attributes));
        Made(sent.UniqueIdentifier);
        Console.WriteLine($"ML-KEM-768: {sent.Data!.Length} bytes to send");

        // Only sent.Data travels from one to the other.
        Id received = Made(client.Decapsulate(new DecapsulateRequest()
            .WithUniqueIdentifier(pair.Private).WithCryptographicParameters(kem)
            .WithData(sent.Data).WithAttributes(attributes)).UniqueIdentifier);

        Id senderKey = AesKey(client, sent.UniqueIdentifier!);
        Id receiverKey = AesKey(client, received);

        // AES-GCM decrypts only with the key it was encrypted with. That is
        // also the check that both have the same secret: ML-KEM gives no
        // error, but another secret, when what was sent arrives changed.
        var gcm = new CryptographicParameters()
            .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes)
            .WithBlockCipherMode(BlockCipherMode.Gcm)
            .WithIvLength(96) // in bits
            .WithTagLength(16) // in bytes: GCM needs both
            .WithRandomIv(true); // the server makes the IV
        EncryptResponse encrypted = client.Encrypt(senderKey, System.Text.Encoding.UTF8.GetBytes("hello, receiver"))
            .WithParameters(gcm).Send();
        DecryptResponse decrypted = client.Decrypt(receiverKey, encrypted.Data!)
            .WithParameters(gcm)
            .WithIv(encrypted.IvCounterNonce!)
            .WithTag(encrypted.AuthenticatedEncryptionTag!)
            .Send();
        Console.WriteLine($"the receiver reads: {System.Text.Encoding.UTF8.GetString(decrypted.Data!)}");
    }

    /// <summary>
    /// How the AES key comes from the secret: HKDF (RFC 5869), as is usual with ML-KEM. For a server without it, another
    /// that derives from a Secret Data, such as HMAC: both sides use the same one.
    /// </summary>
    private const uint Derivation = DerivationMethod.Hkdf;

    /// <summary>
    /// An AES-256 key derived from a shared secret with <see cref="Derivation"/> and SHA-256. The same secret and the
    /// same Derivation Data give the same key on both sides.
    /// </summary>
    private static Id AesKey(Client client, Id secret) => Made(client.DeriveKey(new DeriveKeyRequest()
        .WithObjectType(ObjectType.SymmetricKey)
        .WithUniqueIdentifiers([secret])
        .WithDerivationMethod(Derivation)
        .WithDerivationParameters(Item.Structure(Tag.DerivationParameters,
            new CryptographicParameters().WithHashingAlgorithm(HashingAlgorithm.Sha256).ToItem(),
            Item.Bytes(Tag.DerivationData, System.Text.Encoding.UTF8.GetBytes("kmipkit example, messages"))))
        .WithAttributes(new Attributes()
            .AddEnumeration(Tag.CryptographicAlgorithm, CryptographicAlgorithm.Aes)
            .AddInteger(Tag.CryptographicLength, 256)
            .AddMask(Tag.CryptographicUsageMask, CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
            .AddDateTime(Tag.ActivationDate, DateTimeOffset.UtcNow)))
        .UniqueIdentifier);
}
