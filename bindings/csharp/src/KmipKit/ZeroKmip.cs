#nullable enable

using System;
using System.Text;
using KmipKit.Spec;

namespace KmipKit;

/// <summary>
/// Level-1 Zero-KMIP cryptographic parameter presets (Roadmap section 1.1)
/// backed directly by the shared Rust/C ABI core.
/// </summary>
public static class CryptoPresets
{
    private static unsafe Item Take(Func<nint, nint, uint> call)
    {
        using var arena = new MarshalArena();
        nint outPtr = arena.AllocPointer();
        nint errPtr = arena.AllocPointer();
        KmipException.Check(call(outPtr, errPtr), errPtr);
        nint raw = *(nint*)outPtr;
        return Item.TakeNative(raw, "failed to construct cryptographic parameters");
    }

    /// <summary>AES-GCM encryption parameters (96-bit random IV, 16-byte tag).</summary>
    public static Item AesGcm() => Take((o, e) => Native.kmip_params_aes_gcm(o, e));

    /// <summary>AES-GCM decryption parameters (96-bit IV, 16-byte tag, no random IV).</summary>
    public static Item AesGcmForDecrypt() => Take((o, e) => Native.kmip_params_aes_gcm_for_decrypt(o, e));

    /// <summary>AES-CCM parameters with validated nonce bits (56..=104) and tag bytes (4..=16, even).</summary>
    public static Item AesCcm(int ivBits, int tagBytes) =>
        Take((o, e) => Native.kmip_params_aes_ccm(ivBits, tagBytes, o, e));

    /// <summary>AES-CBC with PKCS#5 padding.</summary>
    public static Item AesCbcPkcs5(bool forEncrypt = true) =>
        Take((o, e) => Native.kmip_params_aes_cbc_pkcs5(forEncrypt, o, e));

    /// <summary>AES-CTR with explicit counter length (bits) and initial counter value.</summary>
    public static Item AesCtr(int counterLength, int initialCounterValue) =>
        Take((o, e) => Native.kmip_params_aes_ctr(counterLength, initialCounterValue, o, e));

    /// <summary>AES-XTS parameters.</summary>
    public static Item AesXts() => Take((o, e) => Native.kmip_params_aes_xts(o, e));

    /// <summary>AES Key Wrap (NIST KW when padded is false, KWP when true).</summary>
    public static Item AesKw(bool padded = false) =>
        Take((o, e) => Native.kmip_params_aes_kw(padded, o, e));

    /// <summary>ChaCha20-Poly1305 AEAD parameters.</summary>
    public static Item ChaCha20Poly1305(bool randomIv = true) =>
        Take((o, e) => Native.kmip_params_chacha20_poly1305(randomIv, o, e));

    /// <summary>RSA-OAEP with explicit hash for both OAEP and MGF1.</summary>
    public static Item RsaOaep(uint hashingAlgorithm = HashingAlgorithm.Sha256) =>
        Take((o, e) => Native.kmip_params_rsa_oaep(hashingAlgorithm, o, e));

    /// <summary>RSA-PSS with explicit hash, MGF1, and salt length.</summary>
    public static Item RsaPss(uint hashingAlgorithm = HashingAlgorithm.Sha256, int saltLength = 32) =>
        Take((o, e) => Native.kmip_params_rsa_pss(hashingAlgorithm, saltLength, o, e));

    /// <summary>RSA PKCS#1 v1.5 signing/verification parameters.</summary>
    public static Item RsaPkcs1V15(uint hashingAlgorithm = HashingAlgorithm.Sha256) =>
        Take((o, e) => Native.kmip_params_rsa_pkcs1_v15(hashingAlgorithm, o, e));

    /// <summary>ECDSA signing/verification parameters.</summary>
    public static Item Ecdsa(uint hashingAlgorithm = HashingAlgorithm.Sha256) =>
        Take((o, e) => Native.kmip_params_ecdsa(hashingAlgorithm, o, e));

    /// <summary>Ed25519 signature parameters.</summary>
    public static Item Ed25519() => Take((o, e) => Native.kmip_params_eddsa(false, o, e));

    /// <summary>Ed448 signature parameters.</summary>
    public static Item Ed448() => Take((o, e) => Native.kmip_params_eddsa(true, o, e));

    /// <summary>HMAC parameters for the given hashing algorithm.</summary>
    public static Item Hmac(uint hashingAlgorithm = HashingAlgorithm.Sha256) =>
        Take((o, e) => Native.kmip_params_hmac(hashingAlgorithm, o, e));

    /// <summary>CMAC parameters for a block cipher (AES or 3DES).</summary>
    public static Item Cmac(uint cipher = CryptographicAlgorithm.Aes) =>
        Take((o, e) => Native.kmip_params_cmac(cipher, o, e));

    /// <summary>ML-KEM family parameters (KMIP 3.0).</summary>
    public static Item MlKem() => Take((o, e) => Native.kmip_params_kem(KemAlgorithm.Mlkem, o, e));

    /// <summary>DH-KEM family parameters (KMIP 3.0).</summary>
    public static Item DhKem() => Take((o, e) => Native.kmip_params_kem(KemAlgorithm.Dhkem, o, e));

    /// <summary>RSA-SVE KEM family parameters (KMIP 3.0).</summary>
    public static Item RsaSve() => Take((o, e) => Native.kmip_params_kem(KemAlgorithm.Rsasve, o, e));
}

/// <summary>Level-1 PQC parameter selectors backed by the Rust protocol contract.</summary>
public static class PqcSelectors
{
    /// <summary>Resolves any of the 24 FIPS 205 SLH-DSA parameter sets in KMIP 3.0.</summary>
    public static unsafe uint SlhDsaAlgorithm(
        bool shake = false, uint category = 3, bool fast = true, bool prehash = false)
    {
        using var arena = new MarshalArena();
        nint outPtr = arena.Alloc((nuint)sizeof(uint));
        nint errPtr = arena.AllocPointer();
        KmipException.Check(
            Native.kmip_slh_dsa_algorithm(shake, category, fast, prehash, outPtr, errPtr), errPtr);
        return *(uint*)outPtr;
    }

    /// <summary>Maps NIST security category (1, 3, or 5) to ML-KEM-512, 768, or 1024.</summary>
    public static unsafe uint MlKemForNistCategory(uint category)
    {
        using var arena = new MarshalArena();
        nint outPtr = arena.Alloc((nuint)sizeof(uint));
        nint errPtr = arena.AllocPointer();
        KmipException.Check(Native.kmip_ml_kem_for_nist_category(category, outPtr, errPtr), errPtr);
        return *(uint*)outPtr;
    }

    /// <summary>Maps NIST security category (2, 3, or 5) to ML-DSA-44, 65, or 87.</summary>
    public static unsafe uint MlDsaForNistCategory(uint category)
    {
        using var arena = new MarshalArena();
        nint outPtr = arena.Alloc((nuint)sizeof(uint));
        nint errPtr = arena.AllocPointer();
        KmipException.Check(Native.kmip_ml_dsa_for_nist_category(category, outPtr, errPtr), errPtr);
        return *(uint*)outPtr;
    }
}

/// <summary>AEAD ciphertext paired with its IV/nonce and authentication tag.</summary>
public sealed record AeadCiphertext(byte[] Ciphertext, byte[] Iv, byte[] Tag);

/// <summary>Result of a get-or-create AES key lookup.</summary>
public sealed record GetOrCreateKeyResult(string UniqueIdentifier, bool Created);
