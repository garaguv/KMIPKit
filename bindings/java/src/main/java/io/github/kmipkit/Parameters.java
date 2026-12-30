package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.lang.foreign.MemorySegment;

/**
 * <em>Cryptographic Parameters</em> that are right as they come, and the post-quantum
 * algorithms by their security category.
 *
 * <p>Each says every field that KMIP asks of its algorithm, and those whose default
 * in KMIP is not what a program expects (SHA-1 in the mask of OAEP and PSS). Any
 * field can be changed after. They need no client and send nothing.
 *
 * <pre>{@code
 * client.encrypt(id, data).parameters(Parameters.aesGcm(true).item()).send();
 * }</pre>
 */
public final class Parameters {
    private Parameters() {}

    /** A function of C that gives an item or a number. */
    private interface Made {
        int call(Marshal marshal, MemorySegment out, MemorySegment error);
    }

    private static CryptographicParameters made(Made function) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(function.call(marshal, out, error), error);
            return CryptographicParameters.of(Item.owned(out.get(ADDRESS, 0), "the parameters"));
        }
    }

    private static int algorithm(Made function) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.allocate(JAVA_INT);
            MemorySegment error = marshal.pointer();
            KmipException.check(function.call(marshal, out, error), error);
            return out.get(JAVA_INT, 0);
        }
    }

    /**
     * AES-GCM with an IV of 96 bits and a tag of 16 bytes. {@code randomIv} asks the
     * server to make the IV, which it returns with the data: true to encrypt, false to
     * decrypt or if the program gives the IV, which must never be the same twice with a
     * key.
     *
     * @param randomIv whether the server makes the IV
     * @return the parameters
     */
    public static CryptographicParameters aesGcm(boolean randomIv) {
        return made((marshal, out, error) ->
            Native.kmip_parameters_aes_gcm(randomIv, out, error));
    }

    /**
     * AES-CCM (NIST SP 800-38C) for data of {@code dataLength} bytes, with a nonce of
     * {@code ivLength} bits (56 to 104, in whole bytes) and a tag of {@code tagLength}
     * bytes (4 to 16, even). {@code randomIv} as in {@link #aesGcm}. Fails if a length
     * is another, or if the data are too long for the nonce: with one of 104 bits CCM
     * takes less than 64 KiB, and with one of 96 bits, less than 16 MiB.
     *
     * @param dataLength the bytes of the data
     * @param ivLength the bits of the nonce
     * @param tagLength the bytes of the tag
     * @param randomIv whether the server makes the IV
     * @return the parameters
     * @throws KmipException if the algorithm does not take what it is given
     */
    public static CryptographicParameters aesCcm(long dataLength, int ivLength, int tagLength, boolean randomIv) {
        if (dataLength < 0) {
            throw new IllegalArgumentException("dataLength is negative");
        }
        return made((marshal, out, error) ->
            Native.kmip_parameters_aes_ccm(dataLength, ivLength, tagLength, randomIv, out, error));
    }

    /**
     * AES-CBC with the padding of PKCS#5. {@code randomIv} as in {@link #aesGcm}. CBC
     * does not notice data that somebody changed: for new data, use {@link #aesGcm}.
     *
     * @param randomIv whether the server makes the IV
     * @return the parameters
     */
    public static CryptographicParameters aesCbcPkcs5(boolean randomIv) {
        return made((marshal, out, error) ->
            Native.kmip_parameters_aes_cbc_pkcs5(randomIv, out, error));
    }

    /**
     * AES-CTR with a counter block of 128 bits (the <em>IV Length</em>, which KMIP
     * requires for this mode), whose last {@code counterLength} bits are the counter.
     * {@code initialCounterValue} is where it starts, or {@code null} if the IV says
     * it: 1, with a counter of 32 bits, is RFC 3686. {@code randomIv} as in {@link
     * #aesGcm}. CTR does not notice data that somebody changed, and a counter block
     * used twice with a key gives the data away. Fails if the counter is not of 1 to
     * 128 bits, or cannot start there, or if the server is to make the IV and a counter
     * of 128 bits that starts at a given value leaves it nothing to choose.
     *
     * @param counterLength the bits of the counter
     * @param initialCounterValue where it starts, or {@code null}
     * @param randomIv whether the server makes the IV
     * @return the parameters
     * @throws KmipException if the algorithm does not take what it is given
     */
    public static CryptographicParameters aesCtr(int counterLength, Integer initialCounterValue, boolean randomIv) {
        return made((marshal, out, error) ->
            Native.kmip_parameters_aes_ctr(counterLength, optional(marshal, initialCounterValue), randomIv, out, error));
    }

    /**
     * AES Key Wrap: that of RFC 3394 (<em>NISTKeyWrap</em>), or with {@code
     * withPadding} that of RFC 5649 (<em>AESKeyWrapPadding</em>), which takes a key of
     * any number of bytes. For the <em>Key Information</em> of a key that wraps
     * another.
     *
     * @param withPadding whether it is that of RFC 5649
     * @return the parameters
     */
    public static CryptographicParameters aesKeyWrap(boolean withPadding) {
        return made((marshal, out, error) ->
            Native.kmip_parameters_aes_key_wrap(withPadding, out, error));
    }

    /**
     * ChaCha20-Poly1305 (RFC 8439) with a nonce of 96 bits and a tag of 16 bytes.
     * {@code randomIv} asks the server to make the nonce: only of a server that never
     * repeats one, since 96 bits at random are too few for many messages with a key. If
     * that is not known, the program gives one of its own each time, a counter for
     * example.
     *
     * @param randomIv whether the server makes the IV
     * @return the parameters
     */
    public static CryptographicParameters chacha20Poly1305(boolean randomIv) {
        return made((marshal, out, error) ->
            Native.kmip_parameters_chacha20_poly1305(randomIv, out, error));
    }

    /**
     * RSA-OAEP with the hash {@code hashingAlgorithm}, and {@code maskHashingAlgorithm}
     * in its mask (MGF1). Both are said, since other programs do not agree on the
     * second: KMIP takes SHA-1 if it is left out. {@code pSource} is the label, empty
     * in almost every program, and then left out. Fails if a hash is not SHA-1 or one
     * of SHA-2 and SHA-3.
     *
     * @param hashingAlgorithm a value of {@link io.github.kmipkit.spec.HashingAlgorithm}
     * @param maskHashingAlgorithm another, or the same
     * @param pSource the label; {@code null} is none
     * @return the parameters
     * @throws KmipException if the algorithm does not take what it is given
     */
    public static CryptographicParameters rsaOaep(int hashingAlgorithm, int maskHashingAlgorithm, byte[] pSource) {
        return made((marshal, out, error) ->
            Native.kmip_parameters_rsa_oaep(hashingAlgorithm, maskHashingAlgorithm, cBytes(marshal, pSource), out, error));
    }

    /**
     * RSA-PSS with the hash {@code hashingAlgorithm}, the same in its mask (MGF1), and
     * a salt of {@code saltLength} bytes: the size of the hash (32 for SHA-256) is what
     * most programs use. Fails if it is negative, or if the hash is not SHA-1 or one of
     * SHA-2 and SHA-3.
     *
     * @param hashingAlgorithm a value of {@link io.github.kmipkit.spec.HashingAlgorithm}
     * @param saltLength the bytes of the salt
     * @return the parameters
     * @throws KmipException if the algorithm does not take what it is given
     */
    public static CryptographicParameters rsaPss(int hashingAlgorithm, int saltLength) {
        return made((marshal, out, error) ->
            Native.kmip_parameters_rsa_pss(hashingAlgorithm, saltLength, out, error));
    }

    /**
     * RSA with the padding of PKCS#1 v1.5, to sign and to verify, never to encrypt.
     * Fails if the hash is not SHA-224, SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384
     * or SHA3-512.
     *
     * @param hashingAlgorithm a value of {@link io.github.kmipkit.spec.HashingAlgorithm}
     * @return the parameters
     * @throws KmipException if the algorithm does not take what it is given
     */
    public static CryptographicParameters rsaPkcs1V15(int hashingAlgorithm) {
        return made((marshal, out, error) ->
            Native.kmip_parameters_rsa_pkcs1_v15(hashingAlgorithm, out, error));
    }

    /**
     * ECDSA with the hash {@code hashingAlgorithm}. Fails if it is not SHA-224,
     * SHA-256, SHA-384 or SHA-512, the ones this takes.
     *
     * @param hashingAlgorithm a value of {@link io.github.kmipkit.spec.HashingAlgorithm}
     * @return the parameters
     * @throws KmipException if the algorithm does not take what it is given
     */
    public static CryptographicParameters ecdsa(int hashingAlgorithm) {
        return made((marshal, out, error) ->
            Native.kmip_parameters_ecdsa(hashingAlgorithm, out, error));
    }

    /**
     * HMAC with the hash {@code hashingAlgorithm}, for <em>MAC</em> and <em>MAC
     * Verify</em>. Fails if it is not SHA-1 or one of SHA-2 and SHA-3 that KMIP has an
     * HMAC for (224, 256, 384 and 512 bits).
     *
     * @param hashingAlgorithm a value of {@link io.github.kmipkit.spec.HashingAlgorithm}
     * @return the parameters
     * @throws KmipException if the algorithm does not take what it is given
     */
    public static CryptographicParameters hmac(int hashingAlgorithm) {
        return made((marshal, out, error) ->
            Native.kmip_parameters_hmac(hashingAlgorithm, out, error));
    }

    /**
     * CMAC (NIST SP 800-38B) with the block cipher {@code algorithm}, AES or Triple
     * DES, for <em>MAC</em> and <em>MAC Verify</em>. Fails if it is another.
     *
     * @param algorithm a value of {@link io.github.kmipkit.spec.CryptographicAlgorithm}
     * @return the parameters
     * @throws KmipException if the algorithm does not take what it is given
     */
    public static CryptographicParameters cmac(int algorithm) {
        return made((marshal, out, error) ->
            Native.kmip_parameters_cmac(algorithm, out, error));
    }

    /**
     * ML-DSA (FIPS 204) of the whole message, with {@code algorithm} ML-DSA-44,
     * ML-DSA-65 or ML-DSA-87 ({@link #mlDsaAlgorithm} gives it by its category). {@code
     * context} is a text of the program that whoever verifies has to give too, of 255
     * bytes at most; empty is none. {@code deterministic} makes the same signature each
     * time for the same message; false is what FIPS 204 prefers. Fails if the algorithm
     * is another, or the context is longer. KMIP 3.0.
     *
     * @param algorithm a value of {@link io.github.kmipkit.spec.CryptographicAlgorithm}
     * @param context the context; {@code null} is none
     * @param deterministic whether it is always the same signature
     * @return the parameters
     * @throws KmipException if the algorithm does not take what it is given
     */
    public static CryptographicParameters mlDsa(int algorithm, byte[] context, boolean deterministic) {
        return made((marshal, out, error) ->
            Native.kmip_parameters_ml_dsa(algorithm, cBytes(marshal, context), deterministic, out, error));
    }

    /**
     * HashML-DSA (FIPS 204, section 5.4), which signs the hash of the message: {@code
     * algorithm} is Hash-ML-DSA-44-with-SHA512 or that of 65 or 87. The rest is as in
     * {@link #mlDsa}. A signature of the one is not valid for the other. KMIP 3.0.
     *
     * @param algorithm a value of {@link io.github.kmipkit.spec.CryptographicAlgorithm}
     * @param context the context; {@code null} is none
     * @param deterministic whether it is always the same signature
     * @return the parameters
     * @throws KmipException if the algorithm does not take what it is given
     */
    public static CryptographicParameters hashMlDsa(int algorithm, byte[] context, boolean deterministic) {
        return made((marshal, out, error) ->
            Native.kmip_parameters_hash_ml_dsa(algorithm, cBytes(marshal, context), deterministic, out, error));
    }

    /**
     * SLH-DSA (FIPS 205), of the message or of its hash as {@code algorithm} says, one
     * of the 24 of KMIP ({@link #slhDsaAlgorithm} gives it by its category). The rest
     * is as in {@link #mlDsa}. KMIP 3.0.
     *
     * @param algorithm a value of {@link io.github.kmipkit.spec.CryptographicAlgorithm}
     * @param context the context; {@code null} is none
     * @param deterministic whether it is always the same signature
     * @return the parameters
     * @throws KmipException if the algorithm does not take what it is given
     */
    public static CryptographicParameters slhDsa(int algorithm, byte[] context, boolean deterministic) {
        return made((marshal, out, error) ->
            Native.kmip_parameters_slh_dsa(algorithm, cBytes(marshal, context), deterministic, out, error));
    }

    /**
     * The ML-KEM (FIPS 203) of a security category of NIST: 1 is ML-KEM-512, 3
     * ML-KEM-768 and 5 ML-KEM-1024. It has no other: they fail. KMIP 3.0.
     *
     * @param category the category
     * @return a value of {@link io.github.kmipkit.spec.CryptographicAlgorithm}
     * @throws KmipException if the algorithm does not take what it is given
     */
    public static int mlKemAlgorithm(int category) {
        return algorithm((marshal, out, error) ->
            Native.kmip_algorithm_ml_kem(category, out, error));
    }

    /**
     * The ML-DSA (FIPS 204) of a security category: 2 is ML-DSA-44, 3 ML-DSA-65 and 5
     * ML-DSA-87. It has no other: they fail. With {@code preHash}, the one that signs
     * the hash of the message (Hash-ML-DSA-65-with-SHA512). KMIP 3.0.
     *
     * @param category the category
     * @param preHash whether it signs the hash
     * @return a value of {@link io.github.kmipkit.spec.CryptographicAlgorithm}
     * @throws KmipException if the algorithm does not take what it is given
     */
    public static int mlDsaAlgorithm(int category, boolean preHash) {
        return algorithm((marshal, out, error) ->
            Native.kmip_algorithm_ml_dsa(category, preHash, out, error));
    }

    /**
     * The SLH-DSA (FIPS 205) of a security category (1, 3 or 5: any other fails), made
     * of SHA-2 or, with {@code shake}, of SHAKE. With {@code fast} it signs sooner and
     * its signatures are longer (SLH-DSA-SHA2-128f, and not -128s). With {@code
     * preHash}, the one that signs the hash of the message. KMIP 3.0.
     *
     * @param category the category
     * @param shake whether it is of SHAKE
     * @param fast whether it signs sooner
     * @param preHash whether it signs the hash
     * @return a value of {@link io.github.kmipkit.spec.CryptographicAlgorithm}
     * @throws KmipException if the algorithm does not take what it is given
     */
    public static int slhDsaAlgorithm(int category, boolean shake, boolean fast, boolean preHash) {
        return algorithm((marshal, out, error) ->
            Native.kmip_algorithm_slh_dsa(category, shake, fast, preHash, out, error));
    }

    /** The bytes of C; with none, those of null. */
    private static MemorySegment cBytes(Marshal marshal, byte[] bytes) {
        MemorySegment given = marshal.allocate(Structs.KMIP_BYTES);
        marshal.bytes(given, 0, bytes);
        return given;
    }

    private static MemorySegment optional(Marshal marshal, Integer value) {
        if (value == null) {
            return MemorySegment.NULL;
        }
        MemorySegment given = marshal.allocate(JAVA_INT);
        given.set(JAVA_INT, 0, value);
        return given;
    }
}
