package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.HashingAlgorithm;
import io.github.kmipkit.spec.KemAlgorithm;
import java.lang.foreign.MemorySegment;

/**
 * Level-1 Zero-KMIP cryptographic parameter presets (Roadmap section 1.1) and
 * PQC selectors (section 1.6.2) backed directly by the shared Rust/C ABI core.
 */
@SuppressWarnings("restricted")
public final class ZeroKmip {
    private ZeroKmip() {}

    @FunctionalInterface
    private interface ParamsCall {
        int call(MemorySegment out, MemorySegment error);
    }

    private static Item takeParams(ParamsCall fn) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(fn.call(out, error), error);
            MemorySegment raw = out.get(ADDRESS, 0);
            try {
                return Item.read(raw);
            } finally {
                Native.kmip_item_free(raw);
            }
        }
    }

    /**
     * Returns AES-GCM encryption parameters (96-bit random IV, 16-byte tag).
     *
     * @return cryptographic parameters item
     */
    public static Item aesGcm() { return takeParams(Native::kmip_params_aes_gcm); }

    /**
     * Returns AES-GCM decryption parameters (96-bit IV, 16-byte tag, no random IV).
     *
     * @return cryptographic parameters item
     */
    public static Item aesGcmForDecrypt() { return takeParams(Native::kmip_params_aes_gcm_for_decrypt); }

    /**
     * Returns validated AES-CCM parameters.
     *
     * @param ivBits nonce length in bits (56..104, multiple of 8)
     * @param tagBytes authentication tag length in bytes (4..16, even)
     * @return cryptographic parameters item
     */
    public static Item aesCcm(int ivBits, int tagBytes) {
        return takeParams((o, e) -> Native.kmip_params_aes_ccm(ivBits, tagBytes, o, e));
    }

    /**
     * Returns AES-CBC parameters with PKCS#5 padding.
     *
     * @param forEncrypt true for encryption (requests random IV), false for decryption
     * @return cryptographic parameters item
     */
    public static Item aesCbcPkcs5(boolean forEncrypt) {
        return takeParams((o, e) -> Native.kmip_params_aes_cbc_pkcs5(forEncrypt, o, e));
    }

    /**
     * Returns AES-CTR parameters with explicit counter length and initial counter.
     *
     * @param counterLength counter length in bits
     * @param initialCounterValue initial counter value
     * @return cryptographic parameters item
     */
    public static Item aesCtr(int counterLength, int initialCounterValue) {
        return takeParams((o, e) -> Native.kmip_params_aes_ctr(counterLength, initialCounterValue, o, e));
    }

    /**
     * Returns AES-XTS parameters.
     *
     * @return cryptographic parameters item
     */
    public static Item aesXts() { return takeParams(Native::kmip_params_aes_xts); }

    /**
     * Returns NIST AES Key Wrap parameters.
     *
     * @param padded false for KW, true for KWP (with padding)
     * @return cryptographic parameters item
     */
    public static Item aesKw(boolean padded) {
        return takeParams((o, e) -> Native.kmip_params_aes_kw(padded, o, e));
    }

    /**
     * Returns ChaCha20-Poly1305 AEAD parameters.
     *
     * @param randomIv true to request a server-generated random nonce
     * @return cryptographic parameters item
     */
    public static Item chacha20Poly1305(boolean randomIv) {
        return takeParams((o, e) -> Native.kmip_params_chacha20_poly1305(randomIv, o, e));
    }

    /**
     * Returns RSA-OAEP parameters with matching hash and MGF1 hash.
     *
     * @param hashingAlgorithm KMIP {@link HashingAlgorithm} constant
     * @return cryptographic parameters item
     */
    public static Item rsaOaep(int hashingAlgorithm) {
        return takeParams((o, e) -> Native.kmip_params_rsa_oaep(hashingAlgorithm, o, e));
    }

    /**
     * Returns RSA-OAEP parameters with SHA-256.
     *
     * @return cryptographic parameters item
     */
    public static Item rsaOaep() { return rsaOaep(HashingAlgorithm.SHA_256); }

    /**
     * Returns RSA-PSS parameters with explicit hash, MGF1 hash, and salt length.
     *
     * @param hashingAlgorithm KMIP {@link HashingAlgorithm} constant
     * @param saltLength PSS salt length in bytes
     * @return cryptographic parameters item
     */
    public static Item rsaPss(int hashingAlgorithm, int saltLength) {
        return takeParams((o, e) -> Native.kmip_params_rsa_pss(hashingAlgorithm, saltLength, o, e));
    }

    /**
     * Returns RSA PKCS#1 v1.5 signing/verification parameters.
     *
     * @param hashingAlgorithm KMIP {@link HashingAlgorithm} constant
     * @return cryptographic parameters item
     */
    public static Item rsaPkcs1V15(int hashingAlgorithm) {
        return takeParams((o, e) -> Native.kmip_params_rsa_pkcs1_v15(hashingAlgorithm, o, e));
    }

    /**
     * Returns ECDSA parameters with explicit hashing algorithm.
     *
     * @param hashingAlgorithm KMIP {@link HashingAlgorithm} constant
     * @return cryptographic parameters item
     */
    public static Item ecdsa(int hashingAlgorithm) {
        return takeParams((o, e) -> Native.kmip_params_ecdsa(hashingAlgorithm, o, e));
    }

    /**
     * Returns Ed25519 signature parameters.
     *
     * @return cryptographic parameters item
     */
    public static Item ed25519() { return takeParams((o, e) -> Native.kmip_params_eddsa(false, o, e)); }

    /**
     * Returns Ed448 signature parameters.
     *
     * @return cryptographic parameters item
     */
    public static Item ed448() { return takeParams((o, e) -> Native.kmip_params_eddsa(true, o, e)); }

    /**
     * Returns HMAC parameters for the given hashing algorithm.
     *
     * @param hashingAlgorithm KMIP {@link HashingAlgorithm} constant
     * @return cryptographic parameters item
     */
    public static Item hmac(int hashingAlgorithm) {
        return takeParams((o, e) -> Native.kmip_params_hmac(hashingAlgorithm, o, e));
    }

    /**
     * Returns CMAC parameters for the given block cipher.
     *
     * @param cipherAlgorithm KMIP {@link CryptographicAlgorithm} constant
     * @return cryptographic parameters item
     */
    public static Item cmac(int cipherAlgorithm) {
        return takeParams((o, e) -> Native.kmip_params_cmac(cipherAlgorithm, o, e));
    }

    /**
     * Returns AES-CMAC parameters.
     *
     * @return cryptographic parameters item
     */
    public static Item cmac() { return cmac(CryptographicAlgorithm.AES); }

    /**
     * Returns ML-KEM family parameters (KMIP 3.0).
     *
     * @return cryptographic parameters item
     */
    public static Item mlKem() { return takeParams((o, e) -> Native.kmip_params_kem(KemAlgorithm.MLKEM, o, e)); }

    /**
     * Returns DH-KEM family parameters (KMIP 3.0).
     *
     * @return cryptographic parameters item
     */
    public static Item dhKem() { return takeParams((o, e) -> Native.kmip_params_kem(KemAlgorithm.DHKEM, o, e)); }

    /**
     * Returns RSA-SVE KEM family parameters (KMIP 3.0).
     *
     * @return cryptographic parameters item
     */
    public static Item rsaSve() { return takeParams((o, e) -> Native.kmip_params_kem(KemAlgorithm.RSASVE, o, e)); }

    /**
     * Resolves any of the 24 FIPS 205 SLH-DSA parameter sets in KMIP 3.0.
     *
     * @param shake false for SHA2 family, true for SHAKE family
     * @param category NIST security category (1, 3, or 5)
     * @param fast false for small (`s`), true for fast (`f`)
     * @param prehash false for pure SLH-DSA, true for HashSLH-DSA
     * @return KMIP {@link CryptographicAlgorithm} constant
     */
    public static int slhDsaAlgorithm(boolean shake, int category, boolean fast, boolean prehash) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.allocate(JAVA_INT);
            MemorySegment error = marshal.pointer();
            KmipException.check(
                Native.kmip_slh_dsa_algorithm(shake, category, fast, prehash, out, error), error);
            return out.get(JAVA_INT, 0);
        }
    }

    /**
     * Maps NIST security category 1, 3, or 5 to ML-KEM-512, 768, or 1024.
     *
     * @param category NIST security category (1, 3, or 5)
     * @return KMIP {@link CryptographicAlgorithm} constant
     */
    public static int mlKemForNistCategory(int category) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.allocate(JAVA_INT);
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_ml_kem_for_nist_category(category, out, error), error);
            return out.get(JAVA_INT, 0);
        }
    }

    /**
     * Maps NIST security category 2, 3, or 5 to ML-DSA-44, 65, or 87.
     *
     * @param category NIST security category (2, 3, or 5)
     * @return KMIP {@link CryptographicAlgorithm} constant
     */
    public static int mlDsaForNistCategory(int category) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.allocate(JAVA_INT);
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_ml_dsa_for_nist_category(category, out, error), error);
            return out.get(JAVA_INT, 0);
        }
    }
}
