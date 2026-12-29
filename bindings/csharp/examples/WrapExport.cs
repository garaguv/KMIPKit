#nullable enable

using System;
using KmipKit;
using KmipKit.Spec;
using KmipKit.Types;

namespace KmipKit.Examples;

/// <summary>Take a key out of the server safely: wrapped (encrypted) with another key, so that it never travels or rests in
/// the clear.</summary>
/// <remarks>
/// <para>The usual reason is moving a key to another system that holds the same wrapping key, or keeping a backup that is
/// useless without the server. Common.cs says which variables name the server.</para>
/// <code>dotnet run --project bindings/csharp/examples -- WrapExport</code>
/// </remarks>
internal static class WrapExport
{
    internal static int Run() => Common.Run(client =>
    {
        Id? wrappingKey = null;
        Id? dataKey = null;
        try
        {
            // The wrapping key: it may wrap and unwrap other keys, nothing else.
            wrappingKey = client.CreateAesKey(256)
                .WithName(Common.UniqueName("wrapping"))
                .WithUsage(CryptographicUsageMask.WrapKey | CryptographicUsageMask.UnwrapKey)
                .WithAttribute(KeyWrap().ToItem())
                .Send().UniqueIdentifier!;
            // The key to take out.
            dataKey = Common.CreateAesKey(client, Common.UniqueName("data"),
                CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt);
            Example(client, wrappingKey, dataKey);
        }
        finally
        {
            Common.Remove(client, dataKey);
            Common.Remove(client, wrappingKey);
        }
    });

    /// <summary>AES Key Wrap (RFC 3394), the algorithm made for wrapping keys. A server wraps only as the <em>Cryptographic
    /// Parameters</em> of the wrapping key say (KMIP 2.1, <em>Key Wrapping Specification</em>), so the key is made with
    /// them.</summary>
    private static CryptographicParameters KeyWrap() => new CryptographicParameters()
        .WithBlockCipherMode(BlockCipherMode.NISTKeyWrap)
        .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes);

    /// <summary>How to wrap: encrypt the key bytes with the wrapping key.</summary>
    private static Item Specification(Id wrappingKey) => new KeyWrappingSpecification
    {
        WrappingMethod = WrappingMethod.Encrypt,
        EncryptionKeyInformation = new KeyInformation
        {
            UniqueIdentifier = wrappingKey,
            CryptographicParameters = KeyWrap(),
        },
        // Wrap the key bytes alone, not a TTLV structure around them: what any other implementation of RFC 3394 unwraps.
        EncodingOption = EncodingOption.NoEncoding,
    }.ToItem();

    private static void Example(Client client, Id wrappingKey, Id dataKey)
    {
        client.Activate(wrappingKey).Send();
        client.Activate(dataKey).Send();

        GetResponse wrapped = client.Get(dataKey).WithWrappedWith(Specification(wrappingKey)).Send();
        KeyBlock block = SymmetricKey.Of(wrapped.Object!).KeyBlock;
        // The key block says how it was wrapped, for whoever unwraps it.
        if (block.WrappedKeyValue is not { } value || block.KeyWrappingData is not { } how)
        {
            throw new InvalidOperationException("the server returned the key unwrapped");
        }
        // 32 bytes of key become 40: RFC 3394 adds 8 of integrity check.
        Console.WriteLine($"the key, wrapped: {value.Length} bytes");
        Console.WriteLine("wrapping method: " + Common.NameOf(Tag.WrappingMethod, how.WrappingMethod));

        // For comparison, the same key in the clear. A server lets a key out like this only if it is extractable and not
        // sensitive; many keys should be neither.
        GetResponse plain = client.Get(dataKey).Send();
        // The bytes of the key, whatever the format the server sent it in.
        byte[] key = client.KeyBytes(plain.Object!);
        Console.WriteLine($"the key, in the clear: {key.Length} bytes");
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
    }
}
