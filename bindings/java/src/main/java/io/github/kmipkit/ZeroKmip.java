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

    public static Item aesGcm() { return takeParams(Native::kmip_params_aes_gcm); }
    public static Item aesGcmForDecrypt() { return takeParams(Native::kmip_params_aes_gcm_for_decrypt); }
    public static Item aesCcm(int ivBits, int tagBytes) {
        return takeParams((o, e) -> Native.kmip_params_aes_ccm(ivBits, tagBytes, o, e));
    }
    public static Item aesCbcPkcs5(boolean forEncrypt) {
        return takeParams((o, e) -> Native.kmip_params_aes_cbc_pkcs5(forEncrypt, o, e));
    }
    public static Item aesCtr(int counterLength, int initialCounterValue) {
        return takeParams((o, e) -> Native.kmip_params_aes_ctr(counterLength, initialCounterValue, o, e));
    }
    public static Item aesXts() { return takeParams(Native::kmip_params_aes_xts); }
    public static Item aesKw(boolean padded) {
        return takeParams((o, e) -> Native.kmip_params_aes_kw(padded, o, e));
    }
    public static Item chacha20Poly1305(boolean randomIv) {
        return takeParams((o, e) -> Native.kmip_params_chacha20_poly1305(randomIv, o, e));
    }
    public static Item rsaOaep(int hashingAlgorithm) {
        return takeParams((o, e) -> Native.kmip_params_rsa_oaep(hashingAlgorithm, o, e));
    }
    public static Item rsaOaep() { return rsaOaep(HashingAlgorithm.SHA_256); }
    public static Item rsaPss(int hashingAlgorithm, int saltLength) {
        return takeParams((o, e) -> Native.kmip_params_rsa_pss(hashingAlgorithm, saltLength, o, e));
    }
    public static Item rsaPkcs1V15(int hashingAlgorithm) {
        return takeParams((o, e) -> Native.kmip_params_rsa_pkcs1_v15(hashingAlgorithm, o, e));
    }
    public static Item ecdsa(int hashingAlgorithm) {
        return takeParams((o, e) -> Native.kmip_params_ecdsa(hashingAlgorithm, o, e));
    }
    public static Item ed25519() { return takeParams((o, e) -> Native.kmip_params_eddsa(false, o, e)); }
    public static Item ed448() { return takeParams((o, e) -> Native.kmip_params_eddsa(true, o, e)); }
    public static Item hmac(int hashingAlgorithm) {
        return takeParams((o, e) -> Native.kmip_params_hmac(hashingAlgorithm, o, e));
    }
    public static Item cmac(int cipherAlgorithm) {
        return takeParams((o, e) -> Native.kmip_params_cmac(cipherAlgorithm, o, e));
    }
    public static Item cmac() { return cmac(CryptographicAlgorithm.AES); }
    public static Item mlKem() { return takeParams((o, e) -> Native.kmip_params_kem(KemAlgorithm.MLKEM, o, e)); }
    public static Item dhKem() { return takeParams((o, e) -> Native.kmip_params_kem(KemAlgorithm.DHKEM, o, e)); }
    public static Item rsaSve() { return takeParams((o, e) -> Native.kmip_params_kem(KemAlgorithm.RSASVE, o, e)); }

    /** Resolves any of the 24 FIPS 205 SLH-DSA parameter sets in KMIP 3.0. */
    public static int slhDsaAlgorithm(boolean shake, int category, boolean fast, boolean prehash) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.allocate(JAVA_INT);
            MemorySegment error = marshal.pointer();
            KmipException.check(
                Native.kmip_slh_dsa_algorithm(shake, category, fast, prehash, out, error), error);
            return out.get(JAVA_INT, 0);
        }
    }

    /** Maps NIST security category 1, 3, or 5 to ML-KEM-512, 768, or 1024. */
    public static int mlKemForNistCategory(int category) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.allocate(JAVA_INT);
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_ml_kem_for_nist_category(category, out, error), error);
            return out.get(JAVA_INT, 0);
        }
    }

    /** Maps NIST security category 2, 3, or 5 to ML-DSA-44, 65, or 87. */
    public static int mlDsaForNistCategory(int category) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment out = marshal.allocate(JAVA_INT);
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_ml_dsa_for_nist_category(category, out, error), error);
            return out.get(JAVA_INT, 0);
        }
    }
}
