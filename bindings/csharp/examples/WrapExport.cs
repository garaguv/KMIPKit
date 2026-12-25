#nullable enable

using System;
using KmipKit;
using KmipKit.Spec;
using KmipKit.Types;

namespace KmipKit.Examples;

internal static class WrapExport
{
    internal static int Run() => Common.Run(client =>
    {
        Id? kek = null;
        Id? target = null;
        try
        {
            kek = client.CreateAesKey(256)
                .WithName("kmipkit-csharp-kek")
                .WithUsage(CryptographicUsageMask.WrapKey | CryptographicUsageMask.UnwrapKey)
                .Send().UniqueIdentifier;
            client.Activate(kek!).Send();

            target = client.CreateAesKey(256)
                .WithName("kmipkit-csharp-wrapped-key")
                .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
                .WithAttribute(Item.Bool(Tag.Extractable, true))
                .Send().UniqueIdentifier;

            var wrapSpec = new KeyWrappingSpecification
            {
                WrappingMethod = WrappingMethod.Encrypt,
                EncryptionKeyInformation = new KeyInformation
                {
                    UniqueIdentifier = kek!,
                    CryptographicParameters = new CryptographicParameters()
                        .WithBlockCipherMode(BlockCipherMode.NISTKeyWrap),
                },
            };

            GetResponse wrapped = client.Get(target!).WithWrappedWith(wrapSpec.ToItem()).Send();
            byte[]? key = SymmetricKey.Of(wrapped.Object!).KeyBlock.WrappedKeyValue;
            Console.WriteLine(key is null ? "the key came in the clear" : $"wrapped key: {key.Length} bytes");
        }
        finally
        {
            Common.Remove(client, target);
            Common.Remove(client, kek);
        }
    });
}
