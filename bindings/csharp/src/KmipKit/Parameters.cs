#nullable enable

using System;
using KmipKit.Spec;

namespace KmipKit;

/// <summary>
/// <em>Cryptographic Parameters</em> that are right as they come, and the post-quantum algorithms by their security
/// category.
/// </summary>
/// <remarks>
/// Each says every field that KMIP asks of its algorithm, and those whose default in KMIP is not what a program
/// expects (SHA-1 in the mask of OAEP and PSS). Any field can be changed after. They need no client and send
/// nothing.
/// </remarks>
/// <example><code>
/// client.Encrypt(id, data).WithParameters(Parameters.AesGcm(true)).Send();
/// </code></example>
public static class Parameters
{
    private unsafe delegate uint Made(MarshalArena arena, nint made, nint error);

    private static unsafe CryptographicParameters Of(Made function)
    {
        using var arena = new MarshalArena();
        nint made = arena.AllocPointer();
        nint error = arena.AllocPointer();
        KmipException.Check(function(arena, made, error), error);
        return CryptographicParameters.Of(Item.TakeNative(*(nint*)made, "invalid CryptographicParameters"));
    }

    private static unsafe uint Algorithm(Made function)
    {
        using var arena = new MarshalArena();
        nint made = arena.Alloc(sizeof(uint));
        nint error = arena.AllocPointer();
        KmipException.Check(function(arena, made, error), error);
        return *(uint*)made;
    }

    /// <summary>
    /// AES-GCM with an IV of 96 bits and a tag of 16 bytes. <paramref name="randomIv"/> asks the server to make the
    /// IV, which it returns with the data: true to encrypt, false to decrypt or if the program gives the IV, which
    /// must never be the same twice with a key.
    /// </summary>
    public static CryptographicParameters AesGcm(bool randomIv) =>
        Of((arena, made, error) => Native.kmip_parameters_aes_gcm(randomIv, made, error));

    /// <summary>
    /// AES-CCM (NIST SP 800-38C) for data of <paramref name="dataLength"/> bytes, with a nonce of <paramref
    /// name="ivLength"/> bits (56 to 104, in whole bytes) and a tag of <paramref name="tagLength"/> bytes (4 to 16,
    /// even). <paramref name="randomIv"/> as in <see cref="AesGcm"/>. Fails if a length is another, or if the data
    /// are too long for the nonce: with one of 104 bits CCM takes less than 64 KiB, and with one of 96 bits, less
    /// than 16 MiB.
    /// </summary>
    /// <exception cref="KmipException">The algorithm does not take what it is given.</exception>
    public static CryptographicParameters AesCcm(ulong dataLength, int ivLength, int tagLength, bool randomIv) =>
        Of((arena, made, error) => Native.kmip_parameters_aes_ccm(dataLength, ivLength, tagLength, randomIv, made, error));

    /// <summary>
    /// AES-CBC with the padding of PKCS#5. <paramref name="randomIv"/> as in <see cref="AesGcm"/>. CBC does not
    /// notice data that somebody changed: for new data, use <see cref="AesGcm"/>.
    /// </summary>
    public static CryptographicParameters AesCbcPkcs5(bool randomIv) =>
        Of((arena, made, error) => Native.kmip_parameters_aes_cbc_pkcs5(randomIv, made, error));

    /// <summary>
    /// AES-CTR with a counter block of 128 bits (the <em>IV Length</em>, which KMIP requires for this mode), whose
    /// last <paramref name="counterLength"/> bits are the counter. <paramref name="initialCounterValue"/> is where
    /// it starts, or null if the IV says it: 1, with a counter of 32 bits, is RFC 3686. <paramref name="randomIv"/>
    /// as in <see cref="AesGcm"/>. CTR does not notice data that somebody changed, and a counter block used twice
    /// with a key gives the data away. Fails if the counter is not of 1 to 128 bits, or cannot start there, or if
    /// the server is to make the IV and a counter of 128 bits that starts at a given value leaves it nothing to
    /// choose.
    /// </summary>
    /// <exception cref="KmipException">The algorithm does not take what it is given.</exception>
    public static CryptographicParameters AesCtr(int counterLength, int? initialCounterValue, bool randomIv) =>
        Of((arena, made, error) => Native.kmip_parameters_aes_ctr(counterLength, arena.WriteOptionalInt(initialCounterValue), randomIv, made, error));

    /// <summary>
    /// AES Key Wrap: that of RFC 3394 (<em>NISTKeyWrap</em>), or with <paramref name="withPadding"/> that of RFC
    /// 5649 (<em>AESKeyWrapPadding</em>), which takes a key of any number of bytes. For the <em>Key
    /// Information</em> of a key that wraps another.
    /// </summary>
    public static CryptographicParameters AesKeyWrap(bool withPadding) =>
        Of((arena, made, error) => Native.kmip_parameters_aes_key_wrap(withPadding, made, error));

    /// <summary>
    /// ChaCha20-Poly1305 (RFC 8439) with a nonce of 96 bits and a tag of 16 bytes. <paramref name="randomIv"/> asks
    /// the server to make the nonce: only of a server that never repeats one, since 96 bits at random are too few
    /// for many messages with a key. If that is not known, the program gives one of its own each time, a counter
    /// for example.
    /// </summary>
    public static CryptographicParameters Chacha20Poly1305(bool randomIv) =>
        Of((arena, made, error) => Native.kmip_parameters_chacha20_poly1305(randomIv, made, error));

    /// <summary>
    /// RSA-OAEP with the hash <paramref name="hashingAlgorithm"/>, and <paramref name="maskHashingAlgorithm"/> in
    /// its mask (MGF1). Both are said, since other programs do not agree on the second: KMIP takes SHA-1 if it is
    /// left out. <paramref name="pSource"/> is the label, empty in almost every program, and then left out. Fails
    /// if a hash is not SHA-1 or one of SHA-2 and SHA-3. The hash is a value of <see cref="HashingAlgorithm"/>.
    /// </summary>
    /// <exception cref="KmipException">The algorithm does not take what it is given.</exception>
    public static CryptographicParameters RsaOaep(uint hashingAlgorithm, uint maskHashingAlgorithm, byte[]? pSource = null) =>
        Of((arena, made, error) => Native.kmip_parameters_rsa_oaep(hashingAlgorithm, maskHashingAlgorithm, arena.WriteBytes(pSource), made, error));

    /// <summary>
    /// RSA-PSS with the hash <paramref name="hashingAlgorithm"/>, the same in its mask (MGF1), and a salt of
    /// <paramref name="saltLength"/> bytes: the size of the hash (32 for SHA-256) is what most programs use. Fails
    /// if it is negative, or if the hash is not SHA-1 or one of SHA-2 and SHA-3. The hash is a value of <see
    /// cref="HashingAlgorithm"/>.
    /// </summary>
    /// <exception cref="KmipException">The algorithm does not take what it is given.</exception>
    public static CryptographicParameters RsaPss(uint hashingAlgorithm, int saltLength) =>
        Of((arena, made, error) => Native.kmip_parameters_rsa_pss(hashingAlgorithm, saltLength, made, error));

    /// <summary>
    /// RSA with the padding of PKCS#1 v1.5, to sign and to verify, never to encrypt. Fails if the hash is not
    /// SHA-224, SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384 or SHA3-512. The hash is a value of <see
    /// cref="HashingAlgorithm"/>.
    /// </summary>
    /// <exception cref="KmipException">The algorithm does not take what it is given.</exception>
    public static CryptographicParameters RsaPkcs1V15(uint hashingAlgorithm) =>
        Of((arena, made, error) => Native.kmip_parameters_rsa_pkcs1_v15(hashingAlgorithm, made, error));

    /// <summary>
    /// ECDSA with the hash <paramref name="hashingAlgorithm"/>. Fails if it is not SHA-224, SHA-256, SHA-384 or
    /// SHA-512, the ones this takes. The hash is a value of <see cref="HashingAlgorithm"/>.
    /// </summary>
    /// <exception cref="KmipException">The algorithm does not take what it is given.</exception>
    public static CryptographicParameters Ecdsa(uint hashingAlgorithm) =>
        Of((arena, made, error) => Native.kmip_parameters_ecdsa(hashingAlgorithm, made, error));

    /// <summary>
    /// HMAC with the hash <paramref name="hashingAlgorithm"/>, for <em>MAC</em> and <em>MAC Verify</em>. Fails if
    /// it is not SHA-1 or one of SHA-2 and SHA-3 that KMIP has an HMAC for (224, 256, 384 and 512 bits). The hash
    /// is a value of <see cref="HashingAlgorithm"/>.
    /// </summary>
    /// <exception cref="KmipException">The algorithm does not take what it is given.</exception>
    public static CryptographicParameters Hmac(uint hashingAlgorithm) =>
        Of((arena, made, error) => Native.kmip_parameters_hmac(hashingAlgorithm, made, error));

    /// <summary>
    /// CMAC (NIST SP 800-38B) with the block cipher <paramref name="algorithm"/>, AES or Triple DES, for
    /// <em>MAC</em> and <em>MAC Verify</em>. Fails if it is another. The algorithm is a value of <see
    /// cref="CryptographicAlgorithm"/>.
    /// </summary>
    /// <exception cref="KmipException">The algorithm does not take what it is given.</exception>
    public static CryptographicParameters Cmac(uint algorithm) =>
        Of((arena, made, error) => Native.kmip_parameters_cmac(algorithm, made, error));

    /// <summary>
    /// ML-DSA (FIPS 204) of the whole message, with <paramref name="algorithm"/> ML-DSA-44, ML-DSA-65 or ML-DSA-87
    /// (<see cref="MlDsaAlgorithm"/> gives it by its category). <paramref name="context"/> is a text of the program
    /// that whoever verifies has to give too, of 255 bytes at most; empty is none. <paramref name="deterministic"/>
    /// makes the same signature each time for the same message; false is what FIPS 204 prefers. Fails if the
    /// algorithm is another, or the context is longer. KMIP 3.0. The algorithm is a value of <see
    /// cref="CryptographicAlgorithm"/>.
    /// </summary>
    /// <exception cref="KmipException">The algorithm does not take what it is given.</exception>
    public static CryptographicParameters MlDsa(uint algorithm, byte[]? context = null, bool deterministic = false) =>
        Of((arena, made, error) => Native.kmip_parameters_ml_dsa(algorithm, arena.WriteBytes(context), deterministic, made, error));

    /// <summary>
    /// HashML-DSA (FIPS 204, section 5.4), which signs the hash of the message: <paramref name="algorithm"/> is
    /// Hash-ML-DSA-44-with-SHA512 or that of 65 or 87. The rest is as in <see cref="MlDsa"/>. A signature of the
    /// one is not valid for the other. KMIP 3.0. The algorithm is a value of <see cref="CryptographicAlgorithm"/>.
    /// </summary>
    /// <exception cref="KmipException">The algorithm does not take what it is given.</exception>
    public static CryptographicParameters HashMlDsa(uint algorithm, byte[]? context = null, bool deterministic = false) =>
        Of((arena, made, error) => Native.kmip_parameters_hash_ml_dsa(algorithm, arena.WriteBytes(context), deterministic, made, error));

    /// <summary>
    /// SLH-DSA (FIPS 205), of the message or of its hash as <paramref name="algorithm"/> says, one of the 24 of
    /// KMIP (<see cref="SlhDsaAlgorithm"/> gives it by its category). The rest is as in <see cref="MlDsa"/>. KMIP
    /// 3.0. The algorithm is a value of <see cref="CryptographicAlgorithm"/>.
    /// </summary>
    /// <exception cref="KmipException">The algorithm does not take what it is given.</exception>
    public static CryptographicParameters SlhDsa(uint algorithm, byte[]? context = null, bool deterministic = false) =>
        Of((arena, made, error) => Native.kmip_parameters_slh_dsa(algorithm, arena.WriteBytes(context), deterministic, made, error));

    /// <summary>
    /// The ML-KEM (FIPS 203) of a security category of NIST: 1 is ML-KEM-512, 3 ML-KEM-768 and 5 ML-KEM-1024. It
    /// has no other: they fail. KMIP 3.0.
    /// </summary>
    /// <exception cref="KmipException">The algorithm does not take what it is given.</exception>
    public static uint MlKemAlgorithm(int category) =>
        Algorithm((arena, made, error) => Native.kmip_algorithm_ml_kem(category, made, error));

    /// <summary>
    /// The ML-DSA (FIPS 204) of a security category: 2 is ML-DSA-44, 3 ML-DSA-65 and 5 ML-DSA-87. It has no other:
    /// they fail. With <paramref name="preHash"/>, the one that signs the hash of the message
    /// (Hash-ML-DSA-65-with-SHA512). KMIP 3.0.
    /// </summary>
    /// <exception cref="KmipException">The algorithm does not take what it is given.</exception>
    public static uint MlDsaAlgorithm(int category, bool preHash) =>
        Algorithm((arena, made, error) => Native.kmip_algorithm_ml_dsa(category, preHash, made, error));

    /// <summary>
    /// The SLH-DSA (FIPS 205) of a security category (1, 3 or 5: any other fails), made of SHA-2 or, with <paramref
    /// name="shake"/>, of SHAKE. With <paramref name="fast"/> it signs sooner and its signatures are longer
    /// (SLH-DSA-SHA2-128f, and not -128s). With <paramref name="preHash"/>, the one that signs the hash of the
    /// message. KMIP 3.0.
    /// </summary>
    /// <exception cref="KmipException">The algorithm does not take what it is given.</exception>
    public static uint SlhDsaAlgorithm(int category, bool shake, bool fast, bool preHash) =>
        Algorithm((arena, made, error) => Native.kmip_algorithm_slh_dsa(category, shake, fast, preHash, made, error));
}
