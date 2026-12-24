#nullable enable

using System;
using KmipKit;
using KmipKit.Spec;

namespace KmipKit.Examples;

internal static class Sign
{
    internal static int Run() => Common.Run(client =>
    {
        Id? privId = null;
        Id? pubId = null;
        try
        {
            CreateKeyPairResponse pair = client.CreateKeyPair(CryptographicAlgorithm.Rsa, 2048)
                .WithPrivateKeyAttribute(Structures.Name("kmipkit-csharp-sign"))
                .WithPublicKeyAttribute(Structures.Name("kmipkit-csharp-sign-public"))
                .WithUsage(CryptographicUsageMask.Sign, CryptographicUsageMask.Verify)
                .Send();
            privId = pair.PrivateKeyUniqueIdentifier;
            pubId = pair.PublicKeyUniqueIdentifier;
            client.Activate(privId!).Send();
            client.Activate(pubId!).Send();

            var pss = new CryptographicParameters()
                .WithHashingAlgorithm(HashingAlgorithm.Sha256)
                .WithPaddingMethod(PaddingMethod.Pss)
                .WithMaskGenerator(MaskGenerator.Mgf1)
                .WithMaskGeneratorHashingAlgorithm(HashingAlgorithm.Sha256);

            byte[] message = System.Text.Encoding.UTF8.GetBytes("document to sign");
            SignResponse signed = client.Sign(privId!, message).WithParameters(pss).Send();
            Console.WriteLine($"signed ({signed.SignatureData?.Length ?? 0} bytes)");

            SignatureVerifyResponse verified = client.SignatureVerify(pubId!, message, signed.SignatureData!)
                .WithParameters(pss)
                .Send();
            Console.WriteLine("validity: " + Common.NameOf(Tag.ValidityIndicator, verified.ValidityIndicator));
        }
        finally
        {
            Common.Remove(client, privId);
            Common.Remove(client, pubId);
        }
    });
}
