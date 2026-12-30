#nullable enable

using System.Collections.Generic;
using KmipKit.Spec;
using KmipKit.Types;
using Xunit;

namespace KmipKit.Tests;

public sealed class ZeroKmipTests
{
    [Fact]
    public void Level1CryptoPresetsConstructValidItems()
    {
        Assert.NotNull(CryptoPresets.AesGcm());
        Assert.NotNull(CryptoPresets.AesGcmForDecrypt());
        Assert.NotNull(CryptoPresets.AesCcm(96, 16));
        Assert.Throws<KmipLibraryException>(() => CryptoPresets.AesCcm(96, 5));
        Assert.NotNull(CryptoPresets.AesCbcPkcs5(true));
        Assert.NotNull(CryptoPresets.AesCtr(32, 1));
        Assert.NotNull(CryptoPresets.AesXts());
        Assert.NotNull(CryptoPresets.AesKw(false));
        Assert.NotNull(CryptoPresets.ChaCha20Poly1305(true));
        Assert.NotNull(CryptoPresets.RsaOaep(HashingAlgorithm.Sha256));
        Assert.NotNull(CryptoPresets.RsaPss(HashingAlgorithm.Sha384, 48));
        Assert.NotNull(CryptoPresets.RsaPkcs1V15(HashingAlgorithm.Sha256));
        Assert.NotNull(CryptoPresets.Ecdsa(HashingAlgorithm.Sha256));
        Assert.NotNull(CryptoPresets.Ed25519());
        Assert.NotNull(CryptoPresets.Ed448());
        Assert.NotNull(CryptoPresets.Hmac(HashingAlgorithm.Sha512));
        Assert.NotNull(CryptoPresets.Cmac(CryptographicAlgorithm.Aes));
        Assert.NotNull(CryptoPresets.MlKem());
        Assert.NotNull(CryptoPresets.DhKem());
        Assert.NotNull(CryptoPresets.RsaSve());
    }

    [Fact]
    public void PqcSelectorsCoverNistCategoriesAndAll24SlhDsaVariants()
    {
        Assert.Equal(CryptographicAlgorithm.MlKem512, PqcSelectors.MlKemForNistCategory(1));
        Assert.Equal(CryptographicAlgorithm.MlKem768, PqcSelectors.MlKemForNistCategory(3));
        Assert.Equal(CryptographicAlgorithm.MlKem1024, PqcSelectors.MlKemForNistCategory(5));
        Assert.Throws<KmipLibraryException>(() => PqcSelectors.MlKemForNistCategory(2));

        Assert.Equal(CryptographicAlgorithm.MlDsa44, PqcSelectors.MlDsaForNistCategory(2));
        Assert.Equal(CryptographicAlgorithm.MlDsa65, PqcSelectors.MlDsaForNistCategory(3));
        Assert.Equal(CryptographicAlgorithm.MlDsa87, PqcSelectors.MlDsaForNistCategory(5));
        Assert.Throws<KmipLibraryException>(() => PqcSelectors.MlDsaForNistCategory(1));

        var seen = new HashSet<uint>();
        uint[] cats = [1, 3, 5];
        foreach (bool shake in new[] { false, true })
        {
            foreach (uint cat in cats)
            {
                foreach (bool fast in new[] { false, true })
                {
                    foreach (bool prehash in new[] { false, true })
                    {
                        seen.Add(PqcSelectors.SlhDsaAlgorithm(shake, cat, fast, prehash));
                    }
                }
            }
        }
        Assert.Equal(24, seen.Count);
    }

    [Fact]
    public void Level2FluentRequestsAcceptTypedStructuresWithoutManualToItem()
    {
        var req = new ModifyAttributeRequest()
            .WithUniqueIdentifier("key-1")
            .WithNewAttribute(new Name()
                .WithValue("rotated-csharp")
                .WithNameType(NameType.UninterpretedTextString));
        Assert.NotNull(req.UniqueIdentifier);
        Assert.NotNull(req.NewAttribute);

        var handler = new Handler()
            .OnDiscoverVersions((_, _, answer) => answer)
            .OnSetEndpointRole((_, _, answer) => answer);
        Assert.NotNull(handler);
    }
}
