#nullable enable

using System;
using KmipKit;
using KmipKit.Spec;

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
            wrappingKey = Common.CreateAesKey(client, Common.UniqueName("wrapping"),
                CryptographicUsageMask.WrapKey | CryptographicUsageMask.UnwrapKey);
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

    /// <summary>How to wrap: encrypt the key bytes with the wrapping key, using AES Key Wrap (RFC 3394), the algorithm made
    /// for this. <em>Key Wrapping Specification</em> is a structure built as an item, with two more inside.</summary>
    private static Item Specification(Client client, Id wrappingKey) => Item.Structure(
        Tag.KeyWrappingSpecification,
        Item.Enumeration(Tag.WrappingMethod, WrappingMethod.Encrypt),
        Item.Structure(
            Tag.EncryptionKeyInformation,
            // Inside an item, an identifier has the type the version of KMIP of the connection gives it; this chooses it.
            client.UniqueIdentifier(Tag.UniqueIdentifier, wrappingKey.Text!),
            new CryptographicParameters()
                .WithBlockCipherMode(BlockCipherMode.NISTKeyWrap)
                .WithCryptographicAlgorithm(CryptographicAlgorithm.Aes)
                .ToItem()),
        // Wrap the key bytes alone, not a TTLV structure around them: what any other implementation of RFC 3394 unwraps.
        Item.Enumeration(Tag.EncodingOption, EncodingOption.NoEncoding));

    private static void Example(Client client, Id wrappingKey, Id dataKey)
    {
        client.Activate(wrappingKey).Send();
        client.Activate(dataKey).Send();

        GetResponse wrapped = client.Get(dataKey).WithWrappedWith(Specification(client, wrappingKey)).Send();
        // The object is an item: a Symmetric Key, with a Key Block inside. The Key Value of a wrapped key is a Byte String;
        // of one in the clear, a structure with the Key Material in it.
        Item? block = wrapped.Object?.Child(Tag.KeyBlock);
        Item? value = block?.Child(Tag.KeyValue);
        if (value is null || value.Type != ItemType.ByteString)
        {
            throw new InvalidOperationException("the server returned the key unwrapped");
        }
        // 32 bytes of key become 40: RFC 3394 adds 8 of integrity check.
        Console.WriteLine($"the key, wrapped: {value.BytesValue!.Length} bytes");

        // The key block says how it was wrapped, for whoever unwraps it.
        Item method = block!.Child(Tag.KeyWrappingData)?.Child(Tag.WrappingMethod)
            ?? throw new InvalidOperationException("the wrapped key does not say how it was wrapped");
        Console.WriteLine("wrapping method: " + Common.NameOf(Tag.WrappingMethod, method.EnumerationValue!.Value));

        // For comparison, the same key in the clear. A server lets a key out like this only if it is extractable and not
        // sensitive; many keys should be neither.
        GetResponse plain = client.Get(dataKey).Send();
        // The bytes of the key, whatever the format the server sent it in.
        byte[] key = client.KeyBytes(plain.Object!);
        Console.WriteLine($"the key, in the clear: {key.Length} bytes");
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
    }
}
