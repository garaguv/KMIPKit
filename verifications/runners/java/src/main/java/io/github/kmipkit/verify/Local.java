package io.github.kmipkit.verify;

import io.github.kmipkit.spec.HashingAlgorithm;
import io.github.kmipkit.spec.KeyFormatType;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.SignatureException;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.interfaces.DSAParams;
import java.security.interfaces.DSAPrivateKey;
import java.security.interfaces.DSAPublicKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.DSAPrivateKeySpec;
import java.security.spec.DSAPublicKeySpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.RSAPrivateCrtKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.ChaCha20ParameterSpec;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

/**
 * Cryptography done on this side, to compare with what the server computes: a
 * round trip through the server alone does not show that both ends mean the
 * same algorithm. The counterpart of verifications/runners/rust/src/local.rs,
 * function by function, with the JDK (JCA) instead of OpenSSL.
 *
 * <p>Where Rust returns an OpenSSL error that the check turns into its
 * failure with {@code local::ok}, these functions throw that {@link Fail}
 * themselves: "wrong result: the local computation failed: ...". Where Rust
 * returns an Option, they return null.
 *
 * <p>What the JDK lacks is done by hand, each with a comment saying why:
 * AES-CMAC, AES-XTS, AES-CCM, PBKDF2 over any bytes, HKDF, RSA-PSS
 * verification with any salt length, elliptic curves ({@link Ec}), DER
 * ({@link Der}), X.509 certificates and PKCS#10 requests.
 */
public final class Local {
    private Local() {}

    private static final SecureRandom RANDOM = new SecureRandom();

    /** A failure on this side, as the failure of the check. */
    private static Fail failed(Exception e) {
        String message = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
        return Fail.wrong("the local computation failed: " + message);
    }

    /** A failure on this side, said in words. */
    private static Fail failed(String what) {
        return Fail.wrong("the local computation failed: " + what);
    }

    // ---- Digests and MACs

    /** The JCA name of the digest for a KMIP Hashing Algorithm, or null if the JDK does not have it (RIPEMD-160). */
    public static String digest(int hashingAlgorithm) {
        return switch (hashingAlgorithm) {
            case HashingAlgorithm.MD5 -> "MD5";
            case HashingAlgorithm.SHA_1 -> "SHA-1";
            case HashingAlgorithm.SHA_224 -> "SHA-224";
            case HashingAlgorithm.SHA_256 -> "SHA-256";
            case HashingAlgorithm.SHA_384 -> "SHA-384";
            case HashingAlgorithm.SHA_512 -> "SHA-512";
            case HashingAlgorithm.SHA_512_224 -> "SHA-512/224";
            case HashingAlgorithm.SHA_512_256 -> "SHA-512/256";
            case HashingAlgorithm.SHA3_224 -> "SHA3-224";
            case HashingAlgorithm.SHA3_256 -> "SHA3-256";
            case HashingAlgorithm.SHA3_384 -> "SHA3-384";
            case HashingAlgorithm.SHA3_512 -> "SHA3-512";
            default -> null;
        };
    }

    /** The digest of {@code data}, or null. */
    public static byte[] hashed(int hashingAlgorithm, byte[] data) {
        String name = digest(hashingAlgorithm);
        if (name == null) {
            return null;
        }
        try {
            return MessageDigest.getInstance(name).digest(data);
        } catch (GeneralSecurityException e) {
            return null;
        }
    }

    /** The JCA name of HMAC with the digest {@code name}: "HmacSHA256", "HmacSHA512/224", "HmacSHA3-256". */
    private static String hmacName(String name) {
        return "Hmac" + (name.startsWith("SHA3") ? name : name.replace("SHA-", "SHA"));
    }

    /** HMAC of {@code data}, or null. */
    public static byte[] hmac(int hashingAlgorithm, byte[] key, byte[] data) {
        String name = digest(hashingAlgorithm);
        if (name == null) {
            return null;
        }
        try {
            Mac mac = Mac.getInstance(hmacName(name));
            // HMAC pads its key with zeros: an empty key is one zero byte,
            // which JCA takes where it refuses an empty one.
            mac.init(new SecretKeySpec(key.length > 0 ? key : new byte[1], "HMAC"));
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            return null;
        }
    }

    /** One AES block with {@code key}: the primitive the modes done by hand are built on. */
    private static Cipher aesBlock(byte[] key, boolean encrypt) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/ECB/NoPadding");
        cipher.init(encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"));
        return cipher;
    }

    /** Doubling in GF(2^128) as CMAC defines it (big-endian). */
    private static byte[] doubled(byte[] block) {
        byte[] out = new byte[16];
        int carry = 0;
        for (int i = 15; i >= 0; i--) {
            int b = block[i] & 0xFF;
            out[i] = (byte) ((b << 1) | carry);
            carry = b >>> 7;
        }
        if ((block[0] & 0x80) != 0) {
            out[15] ^= (byte) 0x87;
        }
        return out;
    }

    /**
     * AES-CMAC of {@code data} (NIST SP 800-38B). By hand: the JDK has no
     * CMAC.
     */
    public static byte[] cmac(byte[] key, byte[] data) throws Fail {
        try {
            Cipher aes = aesBlock(key, true);
            byte[] l = aes.doFinal(new byte[16]);
            byte[] k1 = doubled(l);
            byte[] k2 = doubled(k1);
            int blocks = Math.max(1, (data.length + 15) / 16);
            boolean complete = data.length > 0 && data.length % 16 == 0;
            byte[] x = new byte[16];
            for (int i = 0; i < blocks; i++) {
                byte[] block = new byte[16];
                int from = i * 16;
                int length = Math.min(16, data.length - from);
                System.arraycopy(data, from, block, 0, Math.max(length, 0));
                if (i == blocks - 1) {
                    if (complete) {
                        xor(block, k1);
                    } else {
                        block[Math.max(length, 0)] = (byte) 0x80;
                        xor(block, k2);
                    }
                }
                xor(x, block);
                x = aes.doFinal(x);
            }
            return x;
        } catch (GeneralSecurityException e) {
            throw failed(e);
        }
    }

    private static void xor(byte[] into, byte[] with) {
        for (int i = 0; i < into.length && i < with.length; i++) {
            into[i] ^= with[i];
        }
    }

    // ---- Ciphers

    /** The ciphers of the checks, named as OpenSSL names them in Rust ({@code Cipher::aes_256_cbc()}). */
    public enum Ciphers {
        AES_128_CBC, AES_192_CBC, AES_256_CBC, AES_128_ECB, AES_192_ECB, AES_256_ECB, AES_128_CTR, AES_256_CTR,
        AES_128_CFB128, AES_256_CFB128, AES_128_OFB, AES_256_OFB, AES_128_XTS, AES_256_XTS, CHACHA20, DES_EDE3_CBC,
        AES_128_GCM, AES_192_GCM, AES_256_GCM, AES_128_CCM, AES_192_CCM, AES_256_CCM, CHACHA20_POLY1305
    }

    /** Encrypt or decrypt. */
    public enum Mode {
        ENCRYPT, DECRYPT
    }

    /** The JCA transformation of a cipher that has one: "AES/CBC". */
    private static final Map<Ciphers, String> JCA = new EnumMap<>(Ciphers.class);

    static {
        for (Ciphers c : Ciphers.values()) {
            String name = c.name();
            if (name.startsWith("AES_")) {
                String mode = name.substring(name.lastIndexOf('_') + 1);
                JCA.put(c, "AES/" + (mode.equals("CFB128") ? "CFB" : mode));
            }
        }
        JCA.put(Ciphers.DES_EDE3_CBC, "DESede/CBC");
    }

    /** The AES-GCM cipher for a key of this length. */
    public static Ciphers aesGcm(byte[] key) {
        return switch (key.length) {
            case 16 -> Ciphers.AES_128_GCM;
            case 24 -> Ciphers.AES_192_GCM;
            default -> Ciphers.AES_256_GCM;
        };
    }

    /**
     * Encrypts or decrypts with a cipher that has no tag. {@code iv} is null
     * if the cipher has none; {@code padding} is PKCS#5.
     */
    public static byte[] crypt(Ciphers cipher, Mode mode, byte[] key, byte[] iv, byte[] data, boolean padding)
            throws Fail {
        boolean encrypt = mode == Mode.ENCRYPT;
        try {
            switch (cipher) {
                case AES_128_XTS, AES_256_XTS:
                    return xts(encrypt, key, iv, data);
                case CHACHA20: {
                    // OpenSSL's IV is the 32-bit block counter (little endian),
                    // then the 96-bit nonce.
                    if (iv == null || iv.length != 16) {
                        throw failed("ChaCha20 takes a 16-byte IV");
                    }
                    int counter = ByteBuffer.wrap(iv, 0, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
                    Cipher c = Cipher.getInstance("ChaCha20");
                    c.init(encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE, new SecretKeySpec(key, "ChaCha20"),
                        new ChaCha20ParameterSpec(Arrays.copyOfRange(iv, 4, 16), counter));
                    return c.doFinal(data);
                }
                default: {
                    String base = JCA.get(cipher);
                    if (base == null || cipher.name().endsWith("GCM") || cipher.name().endsWith("CCM")
                            || cipher == Ciphers.CHACHA20_POLY1305) {
                        throw failed(cipher + " has a tag: open() and seal() are for it");
                    }
                    boolean block = base.endsWith("CBC") || base.endsWith("ECB");
                    Cipher c = Cipher.getInstance(base + "/" + (block && padding ? "PKCS5Padding" : "NoPadding"));
                    SecretKeySpec spec = new SecretKeySpec(key, base.startsWith("DESede") ? "DESede" : "AES");
                    if (iv == null) {
                        c.init(encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE, spec);
                    } else {
                        c.init(encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE, spec, new IvParameterSpec(iv));
                    }
                    return c.doFinal(data);
                }
            }
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw failed(e);
        }
    }

    /** Multiplies the XTS tweak by x in GF(2^128) (little-endian). */
    private static void nextTweak(byte[] t) {
        int carry = 0;
        for (int i = 0; i < 16; i++) {
            int b = t[i] & 0xFF;
            t[i] = (byte) ((b << 1) | carry);
            carry = b >>> 7;
        }
        if (carry != 0) {
            t[0] ^= (byte) 0x87;
        }
    }

    /**
     * AES-XTS (IEEE 1619), with ciphertext stealing for a last partial
     * block. By hand: the JDK has no XTS. {@code key} is both keys, {@code iv}
     * the tweak.
     */
    private static byte[] xts(boolean encrypt, byte[] key, byte[] iv, byte[] data) throws GeneralSecurityException, Fail {
        if (iv == null || iv.length != 16 || data.length < 16) {
            throw failed("XTS takes a 16-byte tweak and at least 16 bytes of data");
        }
        int half = key.length / 2;
        Cipher k1 = aesBlock(Arrays.copyOfRange(key, 0, half), encrypt);
        byte[] t = aesBlock(Arrays.copyOfRange(key, half, key.length), true).doFinal(iv);
        int full = data.length / 16;
        int rest = data.length % 16;
        byte[] out = new byte[data.length];
        // With a partial block, the last full block is done with the tweak
        // after its own when decrypting (stealing in reverse).
        int plain = rest == 0 ? full : full - 1;
        for (int i = 0; i < plain; i++) {
            byte[] block = Arrays.copyOfRange(data, i * 16, i * 16 + 16);
            xor(block, t);
            block = k1.doFinal(block);
            xor(block, t);
            System.arraycopy(block, 0, out, i * 16, 16);
            nextTweak(t);
        }
        if (rest != 0) {
            byte[] tLast = t.clone();
            byte[] tNext = t.clone();
            nextTweak(tNext);
            byte[] first = encrypt ? tLast : tNext;
            byte[] second = encrypt ? tNext : tLast;
            int at = plain * 16;
            byte[] block = Arrays.copyOfRange(data, at, at + 16);
            xor(block, first);
            block = k1.doFinal(block);
            xor(block, first);
            byte[] tail = new byte[16];
            System.arraycopy(data, at + 16, tail, 0, rest);
            System.arraycopy(block, rest, tail, rest, 16 - rest);
            System.arraycopy(block, 0, out, at + 16, rest);
            xor(tail, second);
            tail = k1.doFinal(tail);
            xor(tail, second);
            System.arraycopy(tail, 0, out, at, 16);
        }
        return out;
    }

    /**
     * AES-CCM (NIST SP 800-38C): the ciphertext, then the tag of
     * {@code tagLength} bytes. By hand: the JDK has no CCM.
     */
    private static byte[] ccm(boolean encrypt, byte[] key, byte[] nonce, byte[] aad, byte[] input, int tagLength)
            throws GeneralSecurityException, Fail {
        if (nonce.length < 7 || nonce.length > 13 || tagLength < 4 || tagLength > 16 || tagLength % 2 != 0) {
            throw failed("CCM takes a nonce of 7 to 13 bytes and an even tag of 4 to 16 bytes");
        }
        Cipher aes = aesBlock(key, true);
        int q = 15 - nonce.length;
        byte[] payload = input;
        byte[] receivedTag = null;
        if (!encrypt) {
            payload = Arrays.copyOfRange(input, 0, input.length - tagLength);
            receivedTag = Arrays.copyOfRange(input, input.length - tagLength, input.length);
        }
        // The counter blocks: flags (q - 1), the nonce, the counter.
        byte[] counter = new byte[16];
        counter[0] = (byte) (q - 1);
        System.arraycopy(nonce, 0, counter, 1, nonce.length);
        byte[] s0 = aes.doFinal(counter);
        byte[] text = new byte[payload.length];
        for (int i = 0; i * 16 < payload.length; i++) {
            long n = i + 1L;
            for (int j = 0; j < q; j++) {
                counter[15 - j] = (byte) (n >>> (8 * j));
            }
            byte[] stream = aes.doFinal(counter);
            for (int j = 0; j < 16 && i * 16 + j < payload.length; j++) {
                text[i * 16 + j] = (byte) (payload[i * 16 + j] ^ stream[j]);
            }
        }
        byte[] plaintext = encrypt ? payload : text;
        // The CBC-MAC over B0, the associated data and the plaintext.
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        byte[] b0 = new byte[16];
        b0[0] = (byte) ((aad.length > 0 ? 0x40 : 0) | (((tagLength - 2) / 2) << 3) | (q - 1));
        System.arraycopy(nonce, 0, b0, 1, nonce.length);
        for (int j = 0; j < q; j++) {
            b0[15 - j] = (byte) ((long) plaintext.length >>> (8 * j));
        }
        b.writeBytes(b0);
        if (aad.length > 0) {
            ByteArrayOutputStream a = new ByteArrayOutputStream();
            if (aad.length < 0xFF00) {
                a.write(aad.length >>> 8);
                a.write(aad.length);
            } else {
                a.writeBytes(new byte[] {(byte) 0xFF, (byte) 0xFE});
                a.writeBytes(ByteBuffer.allocate(4).putInt(aad.length).array());
            }
            a.writeBytes(aad);
            b.writeBytes(padded(a.toByteArray()));
        }
        b.writeBytes(padded(plaintext));
        byte[] blocks = b.toByteArray();
        byte[] mac = new byte[16];
        for (int i = 0; i < blocks.length; i += 16) {
            xor(mac, Arrays.copyOfRange(blocks, i, i + 16));
            mac = aes.doFinal(mac);
        }
        byte[] tag = Arrays.copyOf(mac, tagLength);
        xor(tag, s0);
        if (encrypt) {
            byte[] out = Arrays.copyOf(text, text.length + tagLength);
            System.arraycopy(tag, 0, out, text.length, tagLength);
            return out;
        }
        if (!MessageDigest.isEqual(tag, receivedTag)) {
            throw failed("the CCM tag does not match");
        }
        return text;
    }

    private static byte[] padded(byte[] data) {
        return Arrays.copyOf(data, (data.length + 15) / 16 * 16);
    }

    /** Decrypts with an AEAD cipher; fails if the tag does not match. */
    public static byte[] open(Ciphers cipher, byte[] key, byte[] iv, byte[] aad, byte[] ciphertext, byte[] tag)
            throws Fail {
        byte[] joined = Arrays.copyOf(ciphertext, ciphertext.length + tag.length);
        System.arraycopy(tag, 0, joined, ciphertext.length, tag.length);
        try {
            if (cipher.name().endsWith("CCM")) {
                return ccm(false, key, iv, aad, joined, tag.length);
            }
            Cipher c = aead(cipher, Cipher.DECRYPT_MODE, key, iv, tag.length);
            c.updateAAD(aad);
            return c.doFinal(joined);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw failed(e);
        }
    }

    /** What {@link #seal} gives: the ciphertext and a 16-byte tag. */
    public record Sealed(byte[] ciphertext, byte[] tag) {}

    /** Encrypts with an AEAD cipher; gives the ciphertext and a 16-byte tag. */
    public static Sealed seal(Ciphers cipher, byte[] key, byte[] iv, byte[] aad, byte[] plaintext) throws Fail {
        try {
            byte[] out;
            if (cipher.name().endsWith("CCM")) {
                out = ccm(true, key, iv, aad, plaintext, 16);
            } else {
                Cipher c = aead(cipher, Cipher.ENCRYPT_MODE, key, iv, 16);
                c.updateAAD(aad);
                out = c.doFinal(plaintext);
            }
            return new Sealed(Arrays.copyOf(out, out.length - 16), Arrays.copyOfRange(out, out.length - 16, out.length));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw failed(e);
        }
    }

    private static Cipher aead(Ciphers cipher, int mode, byte[] key, byte[] iv, int tagLength)
            throws GeneralSecurityException, Fail {
        if (cipher == Ciphers.CHACHA20_POLY1305) {
            Cipher c = Cipher.getInstance("ChaCha20-Poly1305");
            c.init(mode, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(iv));
            return c;
        }
        if (!cipher.name().endsWith("GCM")) {
            throw failed(cipher + " has no tag: crypt() is for it");
        }
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(tagLength * 8, iv));
        return c;
    }

    /** Unwraps with AES Key Wrap (RFC 3394), or with padding (RFC 5649). */
    public static byte[] aesUnwrap(byte[] kek, byte[] wrapped, boolean padded) throws Fail {
        return keyWrap(Cipher.DECRYPT_MODE, kek, wrapped, padded);
    }

    /** Wraps with AES Key Wrap (RFC 3394), or with padding (RFC 5649). */
    public static byte[] aesWrap(byte[] kek, byte[] key, boolean padded) throws Fail {
        return keyWrap(Cipher.ENCRYPT_MODE, kek, key, padded);
    }

    private static byte[] keyWrap(int mode, byte[] kek, byte[] input, boolean padded) throws Fail {
        try {
            Cipher c = Cipher.getInstance(padded ? "AES/KWP/NoPadding" : "AES/KW/NoPadding");
            c.init(mode, new SecretKeySpec(kek, "AES"));
            return c.doFinal(input);
        } catch (GeneralSecurityException e) {
            throw failed(e);
        }
    }

    // ---- Key derivation

    /**
     * PBKDF2 with HMAC (RFC 8018), or null. By hand over the JDK's HMAC: the
     * JDK's PBKDF2 takes the password as characters, and the checks derive
     * from any bytes.
     */
    public static byte[] pbkdf2(int hashingAlgorithm, byte[] password, byte[] salt, int iterations, int length) {
        String name = digest(hashingAlgorithm);
        if (name == null || iterations < 1) {
            return null;
        }
        try {
            Mac mac = Mac.getInstance(hmacName(name));
            mac.init(new SecretKeySpec(password.length > 0 ? password : new byte[] {0}, "HMAC"));
            byte[] out = new byte[length];
            int done = 0;
            for (int block = 1; done < length; block++) {
                mac.update(salt);
                byte[] u = mac.doFinal(ByteBuffer.allocate(4).putInt(block).array());
                byte[] t = u.clone();
                for (int i = 1; i < iterations; i++) {
                    u = mac.doFinal(u);
                    xor(t, u);
                }
                int take = Math.min(t.length, length - done);
                System.arraycopy(t, 0, out, done, take);
                done += take;
            }
            return out;
        } catch (GeneralSecurityException e) {
            return null;
        }
    }

    /**
     * HKDF, extract and expand (RFC 5869), with SHA-1, SHA-384, SHA-512 or
     * otherwise SHA-256 as the Rust verifier does. By hand over the JDK's
     * HMAC: the JDK's KDF API is newer than the Java this suite builds for.
     */
    public static byte[] hkdf(int hashingAlgorithm, byte[] key, byte[] salt, byte[] info, int length) throws Fail {
        String name = switch (hashingAlgorithm) {
            case HashingAlgorithm.SHA_1 -> "HmacSHA1";
            case HashingAlgorithm.SHA_384 -> "HmacSHA384";
            case HashingAlgorithm.SHA_512 -> "HmacSHA512";
            default -> "HmacSHA256";
        };
        try {
            Mac mac = Mac.getInstance(name);
            int size = mac.getMacLength();
            mac.init(new SecretKeySpec(salt.length > 0 ? salt : new byte[size], "HMAC"));
            byte[] prk = mac.doFinal(key);
            mac.init(new SecretKeySpec(prk, "HMAC"));
            if (length > 255 * size) {
                throw failed("HKDF cannot give " + length + " bytes");
            }
            byte[] out = new byte[length];
            byte[] t = new byte[0];
            for (int i = 1, done = 0; done < length; i++) {
                mac.update(t);
                mac.update(info);
                t = mac.doFinal(new byte[] {(byte) i});
                int take = Math.min(t.length, length - done);
                System.arraycopy(t, 0, out, done, take);
                done += take;
            }
            return out;
        } catch (GeneralSecurityException e) {
            throw failed(e);
        }
    }

    // ---- Key pairs made once for the whole run

    private static KeyPair rsa;
    private static KeyPair dsa;
    private static final Map<Ec.Curve, KeyPair> EC = new EnumMap<>(Ec.Curve.class);

    /** An RSA key pair (2048 bits) made once for the whole run. */
    public static synchronized KeyPair rsa() {
        if (rsa == null) {
            rsa = generate("RSA", 2048);
        }
        return rsa;
    }

    /** An elliptic curve key pair made once for the whole run: {@link Ec.Private} and {@link Ec.Public}. */
    public static synchronized KeyPair ec(Ec.Curve curve) {
        return EC.computeIfAbsent(curve, c -> {
            Ec.Private key = Ec.generate(c);
            return new KeyPair(key.publicKey, key);
        });
    }

    /** A DSA key pair (2048 bits) made once for the whole run. */
    public static synchronized KeyPair dsa() {
        if (dsa == null) {
            dsa = generate("DSA", 2048);
        }
        return dsa;
    }

    private static KeyPair cloud;

    /** The RSA pair of a cloud, made here once for the whole run (3072 bits). */
    public static synchronized KeyPair cloud() {
        if (cloud == null) {
            cloud = generate("RSA", 3072);
        }
        return cloud;
    }

    private static KeyPair generate(String algorithm, int bits) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(algorithm);
            generator.initialize(bits);
            return generator.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("the JDK cannot make " + algorithm + " keys", e);
        }
    }

    /** The uncompressed point of an EC public key. */
    public static byte[] ecPoint(PublicKey key) throws Fail {
        if (key instanceof Ec.Public ec) {
            return ec.point();
        }
        throw failed("not an EC key: " + key.getAlgorithm());
    }

    /** An EC public key from its curve and point. */
    public static PublicKey ecPublic(Ec.Curve curve, byte[] point) throws Fail {
        try {
            return Ec.publicKey(curve, point);
        } catch (IllegalArgumentException e) {
            throw failed(e);
        }
    }

    /** An EC private key from its curve and private number. */
    public static Ec.Private ecPrivate(Ec.Curve curve, byte[] d) throws Fail {
        try {
            return new Ec.Private(curve, new BigInteger(1, d));
        } catch (IllegalArgumentException e) {
            throw failed(e);
        }
    }

    /** An RSA public key from its modulus and exponent. */
    public static PublicKey rsaPublic(byte[] modulus, byte[] exponent) throws Fail {
        try {
            return KeyFactory.getInstance("RSA").generatePublic(
                new RSAPublicKeySpec(new BigInteger(1, modulus), new BigInteger(1, exponent)));
        } catch (GeneralSecurityException e) {
            throw failed(e);
        }
    }

    /** An RSA private key from all its numbers. */
    public static PrivateKey rsaPrivate(byte[] n, byte[] e, byte[] d, byte[] p, byte[] q, byte[] dp, byte[] dq,
            byte[] qi) throws Fail {
        try {
            return KeyFactory.getInstance("RSA").generatePrivate(new RSAPrivateCrtKeySpec(big(n), big(e), big(d),
                big(p), big(q), big(dp), big(dq), big(qi)));
        } catch (GeneralSecurityException x) {
            throw failed(x);
        }
    }

    /**
     * An RSA private key from its modulus and exponents only, as OpenSSL
     * holds one. The JDK keeps no public exponent in such a key, so the
     * primes are found from n, e and d (NIST SP 800-56B, appendix C) and the
     * key is made whole.
     */
    public static PrivateKey rsaPrivate(byte[] n, byte[] e, byte[] d) throws Fail {
        BigInteger modulus = big(n);
        BigInteger publicExponent = big(e);
        BigInteger privateExponent = big(d);
        BigInteger k = privateExponent.multiply(publicExponent).subtract(BigInteger.ONE);
        int t = k.getLowestSetBit();
        BigInteger r = k.shiftRight(t);
        BigInteger minusOne = modulus.subtract(BigInteger.ONE);
        for (int g = 2; g < 200; g++) {
            BigInteger y = BigInteger.valueOf(g).modPow(r, modulus);
            if (y.equals(BigInteger.ONE) || y.equals(minusOne)) {
                continue;
            }
            for (int i = 0; i < t; i++) {
                BigInteger x = y.modPow(BigInteger.TWO, modulus);
                if (x.equals(BigInteger.ONE)) {
                    BigInteger p = y.subtract(BigInteger.ONE).gcd(modulus);
                    BigInteger q = modulus.divide(p);
                    try {
                        return KeyFactory.getInstance("RSA").generatePrivate(new RSAPrivateCrtKeySpec(modulus,
                            publicExponent, privateExponent, p, q, privateExponent.mod(p.subtract(BigInteger.ONE)),
                            privateExponent.mod(q.subtract(BigInteger.ONE)), q.modInverse(p)));
                    } catch (GeneralSecurityException | ArithmeticException x2) {
                        throw failed(x2);
                    }
                }
                if (x.equals(minusOne)) {
                    break;
                }
                y = x;
            }
        }
        throw Fail.wrong("the private key does not belong to its public key");
    }

    /**
     * Whether the private part of an RSA or EC key is the one of its public
     * part, which is all that comparing public keys looks at: what
     * RSA_check_key and EC_KEY_check_key of OpenSSL say.
     */
    public static boolean works(PrivateKey key) {
        if (key instanceof Ec.Private k) {
            return new Ec.Private(k.curve, k.d).publicKey.equals(k.publicKey);
        }
        if (key instanceof RSAPrivateCrtKey k) {
            BigInteger p = k.getPrimeP();
            BigInteger q = k.getPrimeQ();
            BigInteger d = k.getPrivateExponent();
            if (!p.isProbablePrime(64) || !q.isProbablePrime(64) || !p.multiply(q).equals(k.getModulus())) {
                return false;
            }
            BigInteger p1 = p.subtract(BigInteger.ONE);
            BigInteger q1 = q.subtract(BigInteger.ONE);
            BigInteger product = d.multiply(k.getPublicExponent());
            return product.mod(p1).equals(BigInteger.ONE) && product.mod(q1).equals(BigInteger.ONE)
                && k.getPrimeExponentP().equals(d.mod(p1)) && k.getPrimeExponentQ().equals(d.mod(q1))
                && k.getCrtCoefficient().equals(q.modInverse(p));
        }
        return true;
    }

    private static BigInteger big(byte[] unsigned) {
        return new BigInteger(1, unsigned);
    }

    /** A number of a key as OpenSSL gives it: big endian, with no sign byte. */
    public static byte[] unsigned(BigInteger value) {
        byte[] bytes = value.toByteArray();
        return bytes.length > 1 && bytes[0] == 0 ? Arrays.copyOfRange(bytes, 1, bytes.length) : bytes;
    }

    // ---- Encodings of keys

    private static final String RSA_ENCRYPTION = "1.2.840.113549.1.1.1";
    private static final String DSA = "1.2.840.10040.4.1";

    /** The JCA algorithm of a key algorithm OID, for those the JDK reads. */
    private static String algorithmOf(String oid) {
        return switch (oid) {
            case RSA_ENCRYPTION -> "RSA";
            case "1.2.840.113549.1.1.10" -> "RSASSA-PSS";
            case DSA -> "DSA";
            case "1.3.101.110" -> "X25519";
            case "1.3.101.111" -> "X448";
            case "1.3.101.112" -> "Ed25519";
            case "1.3.101.113" -> "Ed448";
            default -> null;
        };
    }

    /** An RSA public key from the RSAPublicKey of PKCS#1 in DER. */
    public static PublicKey rsaPublicFromPkcs1(byte[] der) throws Fail {
        try {
            Der.Node top = Der.parse(der);
            List<Der.Node> parts = top.children();
            if (top.tag() != Der.SEQUENCE || parts.size() != 2) {
                throw failed("not an RSAPublicKey");
            }
            return KeyFactory.getInstance("RSA").generatePublic(
                new RSAPublicKeySpec(parts.get(0).integer(), parts.get(1).integer()));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw failed(e);
        }
    }

    /** A public key from its SubjectPublicKeyInfo in DER. */
    public static PublicKey publicKeyFromDer(byte[] der) throws Fail {
        try {
            Der.Node spki = Der.parse(der);
            List<Der.Node> parts = spki.children();
            if (parts.size() == 2 && parts.get(0).tag() == Der.SEQUENCE) {
                List<Der.Node> algorithm = parts.get(0).children();
                String oid = algorithm.get(0).oid();
                if (oid.equals(Ec.EC_PUBLIC_KEY)) {
                    Ec.Curve curve = algorithm.size() > 1 && algorithm.get(1).tag() == Der.OID
                        ? Ec.Curve.ofOid(algorithm.get(1).oid()) : null;
                    if (curve == null) {
                        throw failed("an EC key on a curve this suite does not know");
                    }
                    return Ec.publicKey(curve, parts.get(1).bits());
                }
                String name = algorithmOf(oid);
                if (name == null) {
                    throw failed("a public key of the algorithm " + oid);
                }
                return KeyFactory.getInstance(name).generatePublic(new X509EncodedKeySpec(der));
            }
            throw failed("not a SubjectPublicKeyInfo");
        } catch (GeneralSecurityException | IllegalArgumentException | IndexOutOfBoundsException e) {
            throw failed(e);
        }
    }

    /**
     * A private key from DER, read as its Key Format Type says: PKCS#8,
     * PKCS#1 or ECPrivateKey (SEC 1). With any other format, whichever of
     * those it is, or the form OpenSSL has for DSA.
     */
    public static PrivateKey privateKeyFromDer(byte[] der, int format) throws Fail {
        boolean any = format != KeyFormatType.PKCS_8 && format != KeyFormatType.PKCS_1
            && format != KeyFormatType.ECPRIVATEKEY;
        try {
            Der.Node top = Der.parse(der);
            List<Der.Node> parts = top.children();
            if ((any || format == KeyFormatType.PKCS_8) && parts.size() >= 3 && parts.get(1).tag() == Der.SEQUENCE
                    && parts.get(2).tag() == Der.OCTET_STRING) {
                List<Der.Node> algorithm = parts.get(1).children();
                String oid = algorithm.get(0).oid();
                if (oid.equals(Ec.EC_PUBLIC_KEY)) {
                    Ec.Curve curve = algorithm.size() > 1 && algorithm.get(1).tag() == Der.OID
                        ? Ec.Curve.ofOid(algorithm.get(1).oid()) : null;
                    return sec1(parts.get(2).inner(), curve);
                }
                String name = algorithmOf(oid);
                if (name == null) {
                    throw failed("a private key of the algorithm " + oid);
                }
                return KeyFactory.getInstance(name).generatePrivate(new PKCS8EncodedKeySpec(der));
            }
            if ((any || format == KeyFormatType.PKCS_1) && parts.size() == 9 && parts.get(0).tag() == Der.INTEGER) {
                BigInteger[] n = new BigInteger[9];
                for (int i = 0; i < 9; i++) {
                    n[i] = parts.get(i).integer();
                }
                return KeyFactory.getInstance("RSA").generatePrivate(
                    new RSAPrivateCrtKeySpec(n[1], n[2], n[3], n[4], n[5], n[6], n[7], n[8]));
            }
            if (any && parts.size() == 6 && parts.get(0).tag() == Der.INTEGER) {
                return KeyFactory.getInstance("DSA").generatePrivate(new DSAPrivateKeySpec(parts.get(5).integer(),
                    parts.get(1).integer(), parts.get(2).integer(), parts.get(3).integer()));
            }
            if ((any || format == KeyFormatType.ECPRIVATEKEY) && parts.size() >= 2
                    && parts.get(1).tag() == Der.OCTET_STRING) {
                return sec1(top, null);
            }
            throw failed("not a private key DER this suite reads");
        } catch (GeneralSecurityException | IllegalArgumentException | IndexOutOfBoundsException e) {
            throw failed(e);
        }
    }

    /** An ECPrivateKey of SEC 1; {@code curve} from around it, or null to read it inside. */
    private static Ec.Private sec1(Der.Node key, Ec.Curve curve) throws Fail {
        List<Der.Node> parts = key.children();
        Ec.Curve named = curve;
        for (Der.Node part : parts) {
            if (part.tag() == 0xA0) {
                named = Ec.Curve.ofOid(part.inner().oid());
            }
        }
        if (named == null) {
            throw failed("an EC key on a curve this suite does not know");
        }
        Ec.Public given = null;
        for (Der.Node part : parts) {
            if (part.tag() == 0xA1) {
                given = Ec.publicKey(named, part.inner().bits());
            }
        }
        return new Ec.Private(named, new BigInteger(1, parts.get(1).octets()), given);
    }

    /** The SubjectPublicKeyInfo of a key, in DER. */
    public static byte[] publicKeyToDer(PublicKey key) {
        return key.getEncoded();
    }

    /** The PrivateKeyInfo of PKCS#8 of a key, in DER, not encrypted. */
    public static byte[] privateKeyToPkcs8(PrivateKey key) {
        return key.getEncoded();
    }

    /**
     * A private key in the traditional DER of OpenSSL: RSA of PKCS#1, EC of
     * SEC 1 (with the curve), DSA; PKCS#8 for the others, as OpenSSL does.
     */
    public static byte[] privateKeyToDer(PrivateKey key) throws Fail {
        if (key instanceof RSAPrivateCrtKey k) {
            return Der.sequence(Der.integer(0), Der.integer(k.getModulus()), Der.integer(k.getPublicExponent()),
                Der.integer(k.getPrivateExponent()), Der.integer(k.getPrimeP()), Der.integer(k.getPrimeQ()),
                Der.integer(k.getPrimeExponentP()), Der.integer(k.getPrimeExponentQ()),
                Der.integer(k.getCrtCoefficient()));
        }
        if (key instanceof Ec.Private k) {
            return k.sec1(true);
        }
        if (key instanceof DSAPrivateKey k) {
            DSAParams p = k.getParams();
            BigInteger y = p.getG().modPow(k.getX(), p.getP());
            return Der.sequence(Der.integer(0), Der.integer(p.getP()), Der.integer(p.getQ()), Der.integer(p.getG()),
                Der.integer(y), Der.integer(k.getX()));
        }
        if (key instanceof RSAPrivateKey) {
            throw failed("an RSA key without its primes has no PKCS#1 form");
        }
        return key.getEncoded();
    }

    /** An RSA public key in the RSAPublicKey of PKCS#1. */
    public static byte[] rsaPublicToPkcs1(PublicKey key) throws Fail {
        if (key instanceof RSAPublicKey k) {
            return Der.sequence(Der.integer(k.getModulus()), Der.integer(k.getPublicExponent()));
        }
        throw failed("not an RSA key: " + key.getAlgorithm());
    }

    /**
     * A SecureRandom that gives back the bytes it was made with: what lets
     * the JDK's key pair generators make the public key of a given private
     * one (they draw the private key from it), as the JDK has no function
     * for that.
     */
    private static final class Given extends SecureRandom {
        private static final long serialVersionUID = 1L;
        private final byte[] bytes;

        Given(byte[] bytes) {
            this.bytes = bytes.clone();
        }

        @Override
        public void nextBytes(byte[] out) {
            System.arraycopy(bytes, 0, out, 0, Math.min(bytes.length, out.length));
        }
    }

    /** The private bytes of an EdDSA or XDH key, from its PKCS#8 (OCTET STRING in OCTET STRING). */
    private static byte[] curvePrivateBytes(PrivateKey key) {
        return Der.parse(key.getEncoded()).children().get(2).inner().octets();
    }

    /** The public key of a key, private or public. */
    public static PublicKey publicOf(Key key) throws Fail {
        if (key instanceof PublicKey p) {
            return p;
        }
        try {
            if (key instanceof Ec.Private k) {
                return k.publicKey;
            }
            if (key instanceof RSAPrivateCrtKey k) {
                return KeyFactory.getInstance("RSA").generatePublic(
                    new RSAPublicKeySpec(k.getModulus(), k.getPublicExponent()));
            }
            if (key instanceof RSAPrivateKey) {
                throw failed("an RSA private key without its public exponent");
            }
            if (key instanceof DSAPrivateKey k) {
                DSAParams p = k.getParams();
                return KeyFactory.getInstance("DSA").generatePublic(new DSAPublicKeySpec(
                    p.getG().modPow(k.getX(), p.getP()), p.getP(), p.getQ(), p.getG()));
            }
            String algorithm = key.getAlgorithm();
            String oid = Der.parse(key.getEncoded()).children().get(1).children().get(0).oid();
            String name = algorithmOf(oid);
            if (name != null && (name.startsWith("Ed") || name.startsWith("X"))) {
                KeyPairGenerator generator = KeyPairGenerator.getInstance(name);
                generator.initialize(name.endsWith("25519") ? 255 : 448, new Given(curvePrivateBytes((PrivateKey) key)));
                return generator.generateKeyPair().getPublic();
            }
            throw failed("the public key of a " + algorithm + " key");
        } catch (GeneralSecurityException | IllegalArgumentException | IndexOutOfBoundsException e) {
            throw failed(e);
        }
    }

    /** Whether two keys (private or public) have the same public key. */
    public static boolean publicEquals(Key a, Key b) throws Fail {
        return Arrays.equals(publicOf(a).getEncoded(), publicOf(b).getEncoded());
    }

    // ---- Signatures and RSA encryption

    /** How an RSA signature is padded. */
    public enum RsaScheme {
        PKCS1,
        /** The hash of the mask is that of the message. */
        PSS,
        /** The hash of the mask is this one. */
        PSS_MASK_SHA1, PSS_MASK_SHA256;

        /** The digest of the mask, of a message hashed with {@code digest}. */
        String mask(String digest) {
            return this == PSS_MASK_SHA1 ? "SHA-1" : this == PSS_MASK_SHA256 ? "SHA-256" : digest;
        }
    }

    /** The prefix of a JCA signature algorithm for a digest: "SHA256", "SHA512/224", "SHA3-256". */
    private static String signatureDigest(String digest) {
        return digest.startsWith("SHA3") ? digest : digest.replace("SHA-", "SHA");
    }

    private static byte[] digestOf(int hashingAlgorithm, byte[] data) throws Fail {
        if (hashingAlgorithm == 0) {
            return data;
        }
        byte[] digest = hashed(hashingAlgorithm, data);
        if (digest == null) {
            throw failed("no digest " + hashingAlgorithm);
        }
        return digest;
    }

    /** The JCA Signature for a key, a hash and an RSA scheme. */
    private static Signature signature(Key key, int hashingAlgorithm, RsaScheme scheme) throws GeneralSecurityException,
            Fail {
        String algorithm = key.getAlgorithm();
        if (algorithm.equals("EdDSA") || algorithm.startsWith("Ed")) {
            return Signature.getInstance(algorithm);
        }
        String digest = digest(hashingAlgorithm);
        if (digest == null) {
            throw failed("a " + algorithm + " signature needs a digest the JDK has");
        }
        if (algorithm.equals("RSA") && scheme != null && scheme != RsaScheme.PKCS1) {
            Signature s = Signature.getInstance("RSASSA-PSS");
            int length = MessageDigest.getInstance(digest).getDigestLength();
            s.setParameter(new PSSParameterSpec(digest, "MGF1", new MGF1ParameterSpec(scheme.mask(digest)), length,
                1));
            return s;
        }
        if (algorithm.equals("RSA") || algorithm.equals("DSA")) {
            return Signature.getInstance(signatureDigest(digest) + "with" + algorithm);
        }
        throw failed("a signature with a " + algorithm + " key");
    }

    /**
     * Verifies a signature over {@code data} hashed with
     * {@code hashingAlgorithm} (0: none, as EdDSA wants). For ECDSA the
     * signature is DER; RSA-PSS takes any salt length.
     */
    public static boolean verify(PublicKey key, int hashingAlgorithm, RsaScheme scheme, byte[] data, byte[] signature)
            throws Fail {
        try {
            if (key instanceof Ec.Public ec) {
                return Ec.verify(ec, digestOf(hashingAlgorithm, data), signature);
            }
            if (key instanceof RSAPublicKey rsaKey && scheme != null && scheme != RsaScheme.PKCS1) {
                return pssVerify(rsaKey, hashingAlgorithm, scheme, data, signature);
            }
            Signature s = signature(key, hashingAlgorithm, scheme);
            s.initVerify(key);
            s.update(data);
            return s.verify(signature);
        } catch (java.security.SignatureException e) {
            // A signature that cannot even be read is not a good one.
            return false;
        } catch (GeneralSecurityException e) {
            throw failed(e);
        }
    }

    /**
     * RSA-PSS verification with the salt length read from the signature,
     * as OpenSSL does when told "any length" (RFC 8017, EMSA-PSS-VERIFY). By
     * hand: the JDK checks one salt length given in advance.
     */
    private static boolean pssVerify(RSAPublicKey key, int hashingAlgorithm, RsaScheme scheme, byte[] data,
            byte[] signature) throws GeneralSecurityException, Fail {
        String digest = digest(hashingAlgorithm);
        if (digest == null) {
            throw failed("an RSA-PSS signature needs a digest the JDK has");
        }
        MessageDigest md = MessageDigest.getInstance(digest);
        int hLen = md.getDigestLength();
        BigInteger s = new BigInteger(1, signature);
        // As many bytes as the modulus has, zeros in front included.
        if (signature.length != (key.getModulus().bitLength() + 7) / 8 || s.compareTo(key.getModulus()) >= 0) {
            return false;
        }
        int modBits = key.getModulus().bitLength();
        int emBits = modBits - 1;
        int emLen = (emBits + 7) / 8;
        byte[] em = fixedLength(s.modPow(key.getPublicExponent(), key.getModulus()), emLen);
        byte[] mHash = md.digest(data);
        if (emLen < hLen + 2 || (em[emLen - 1] & 0xFF) != 0xBC) {
            return false;
        }
        byte[] maskedDb = Arrays.copyOfRange(em, 0, emLen - hLen - 1);
        byte[] h = Arrays.copyOfRange(em, emLen - hLen - 1, emLen - 1);
        int topBits = 8 * emLen - emBits;
        if ((maskedDb[0] & (0xFF << (8 - topBits)) & 0xFF) != 0) {
            return false;
        }
        byte[] mask = mgf1(MessageDigest.getInstance(scheme.mask(digest)), h, maskedDb.length);
        byte[] db = maskedDb.clone();
        xor(db, mask);
        db[0] &= (byte) (0xFF >>> topBits);
        int i = 0;
        while (i < db.length && db[i] == 0) {
            i++;
        }
        if (i == db.length || db[i] != 1) {
            return false;
        }
        byte[] salt = Arrays.copyOfRange(db, i + 1, db.length);
        md.update(new byte[8]);
        md.update(mHash);
        md.update(salt);
        return MessageDigest.isEqual(md.digest(), h);
    }

    private static byte[] mgf1(MessageDigest md, byte[] seed, int length) {
        byte[] out = new byte[length];
        int done = 0;
        for (int counter = 0; done < length; counter++) {
            md.update(seed);
            byte[] block = md.digest(ByteBuffer.allocate(4).putInt(counter).array());
            int take = Math.min(block.length, length - done);
            System.arraycopy(block, 0, out, done, take);
            done += take;
        }
        return out;
    }

    private static byte[] fixedLength(BigInteger value, int length) {
        byte[] bytes = unsigned(value);
        if (bytes.length >= length) {
            return Arrays.copyOfRange(bytes, bytes.length - length, bytes.length);
        }
        byte[] out = new byte[length];
        System.arraycopy(bytes, 0, out, length - bytes.length, bytes.length);
        return out;
    }

    /**
     * Signs {@code data} hashed with {@code hashingAlgorithm} (0: none). ECDSA
     * gives DER; RSA-PSS uses a salt as long as the digest.
     */
    public static byte[] sign(PrivateKey key, int hashingAlgorithm, RsaScheme scheme, byte[] data) throws Fail {
        try {
            if (key instanceof Ec.Private ec) {
                return Ec.sign(ec, digestOf(hashingAlgorithm, data));
            }
            Signature s = signature(key, hashingAlgorithm, scheme);
            s.initSign(key);
            s.update(data);
            return s.sign();
        } catch (GeneralSecurityException e) {
            throw failed(e);
        }
    }

    private static Cipher rsaCipher(int mode, Key key, int hashingAlgorithm, int mask)
            throws GeneralSecurityException, Fail {
        String digest = hashingAlgorithm == 0 ? null : digest(hashingAlgorithm);
        if (hashingAlgorithm != 0 && digest == null) {
            throw failed("OAEP with a digest the JDK does not have");
        }
        if (digest == null) {
            Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");
            c.init(mode, key);
            return c;
        }
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPPadding");
        c.init(mode, key, new OAEPParameterSpec(digest, "MGF1", new MGF1ParameterSpec(digest(mask)),
            PSource.PSpecified.DEFAULT));
        return c;
    }

    /** RSA encryption with OAEP ({@code hashingAlgorithm} given, for the digest and MGF1) or PKCS#1 v1.5 (0). */
    public static byte[] rsaEncrypt(PublicKey key, int hashingAlgorithm, byte[] data) throws Fail {
        return rsaEncrypt(key, hashingAlgorithm, hashingAlgorithm, data);
    }

    /** The same with another hash in the mask. */
    public static byte[] rsaEncrypt(PublicKey key, int hashingAlgorithm, int mask, byte[] data) throws Fail {
        try {
            return rsaCipher(Cipher.ENCRYPT_MODE, key, hashingAlgorithm, mask).doFinal(data);
        } catch (GeneralSecurityException e) {
            throw failed(e);
        }
    }

    /** RSA decryption with OAEP ({@code hashingAlgorithm} given) or PKCS#1 v1.5 (0). */
    public static byte[] rsaDecrypt(PrivateKey key, int hashingAlgorithm, byte[] data) throws Fail {
        return rsaDecrypt(key, hashingAlgorithm, hashingAlgorithm, data);
    }

    /** The same with another hash in the mask. */
    public static byte[] rsaDecrypt(PrivateKey key, int hashingAlgorithm, int mask, byte[] data) throws Fail {
        try {
            return rsaCipher(Cipher.DECRYPT_MODE, key, hashingAlgorithm, mask).doFinal(data);
        } catch (GeneralSecurityException e) {
            throw failed(e);
        }
    }

    // ---- Certificates

    /** The subject (and issuer) of the certificates the suite makes: C, O and CN. */
    private static byte[] subject(String commonName) {
        return Der.sequence(
            Der.set(Der.sequence(Der.oid("2.5.4.6"), Der.printable("ES"))),
            Der.set(Der.sequence(Der.oid("2.5.4.10"), Der.utf8("KMIPKit interoperability"))),
            Der.set(Der.sequence(Der.oid("2.5.4.3"), Der.utf8(commonName))));
    }

    /** The AlgorithmIdentifier of a signature with SHA-256 by this key, and the signature of {@code tbs}. */
    private static byte[][] signSha256(PrivateKey key, byte[] tbs) throws Fail {
        byte[] algorithm;
        if (key instanceof Ec.Private) {
            algorithm = Der.sequence(Der.oid("1.2.840.10045.4.3.2"));
        } else if (key.getAlgorithm().equals("RSA")) {
            algorithm = Der.sequence(Der.oid("1.2.840.113549.1.1.11"), Der.nullValue());
        } else if (key.getAlgorithm().equals("DSA")) {
            algorithm = Der.sequence(Der.oid("2.16.840.1.101.3.4.3.2"));
        } else {
            throw failed("a certificate signed with a " + key.getAlgorithm() + " key and SHA-256");
        }
        return new byte[][] {algorithm, sign(key, HashingAlgorithm.SHA_256, RsaScheme.PKCS1, tbs)};
    }

    /**
     * A self-signed X.509 v3 certificate for {@code key}, DER encoded: serial
     * 0x12345678, valid from now for 30 days, subject and issuer C=ES,
     * O=KMIPKit interoperability, CN={@code commonName}, no extensions, as the
     * Rust verifier makes it with OpenSSL. By hand: the JDK cannot make
     * certificates.
     */
    public static byte[] certificate(KeyPair key, String commonName) throws Fail {
        return certificate(key.getPrivate(), key.getPublic(), commonName);
    }

    /** The same for a public key that {@code signer} need not be of, with these extensions. */
    private static byte[] certificate(PrivateKey signer, PublicKey key, String commonName, byte[]... extensions)
            throws Fail {
        ZonedDateTime now = ZonedDateTime.now(ZoneOffset.UTC);
        byte[] name = subject(commonName);
        byte[][] probe = signSha256(signer, new byte[0]);
        byte[] tbs = Der.sequence(Der.explicit(0, Der.integer(2)), Der.integer(0x12345678), probe[0], name,
            Der.sequence(Der.utcTime(now), Der.utcTime(now.plusDays(30))), name, key.getEncoded(),
            extensions.length == 0 ? new byte[0] : Der.explicit(3, Der.sequence(extensions)));
        byte[][] signed = signSha256(signer, tbs);
        return Der.sequence(tbs, signed[0], Der.bitString(signed[1]));
    }

    /** The extension Subject Alternative Name with one name: {@code tag} says of what kind. */
    private static byte[] alternativeName(int tag, byte[] name) {
        return Der.sequence(Der.oid("2.5.29.17"), Der.octetString(Der.sequence(Der.tlv(tag, name))));
    }

    /**
     * A certificate of this machine alone (127.0.0.1), DER encoded: its own
     * authority, for a server and a client that this program starts.
     */
    public static byte[] ofThisMachine(KeyPair key) throws Fail {
        byte[] yes = Der.tlv(0x01, new byte[] {(byte) 0xFF});
        byte[] authority = Der.sequence(Der.oid("2.5.29.19"), yes, Der.octetString(Der.sequence(yes)));
        return certificate(key.getPrivate(), key.getPublic(), "127.0.0.1", authority,
            alternativeName(0x87, new byte[] {127, 0, 0, 1}));
    }

    /** Something in PEM. */
    public static byte[] pem(String kind, byte[] der) {
        return Kit.text("-----BEGIN " + kind + "-----\n" + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der)
            + "\n-----END " + kind + "-----\n");
    }

    /** A PKCS#10 certificate request for {@code key}, DER encoded. By hand: the JDK cannot make them. */
    public static byte[] certificateRequest(KeyPair key, String commonName) throws Fail {
        byte[] info = requestToSign(key.getPublic(), commonName);
        byte[][] signed = signSha256(key.getPrivate(), info);
        return Der.sequence(info, signed[0], Der.bitString(signed[1]));
    }

    /** What a certificate request for {@code key} signs. */
    public static byte[] requestToSign(PublicKey key, String commonName) {
        return Der.sequence(Der.integer(0), subject(commonName), key.getEncoded(), Der.tlv(0xA0));
    }

    /** The certificate request of an EC key, with its signature of {@link #requestToSign}: ECDSA with SHA-256. */
    public static byte[] signedRequest(byte[] toSign, byte[] signature) {
        return Der.sequence(toSign, Der.sequence(Der.oid("1.2.840.10045.4.3.2")), Der.bitString(signature));
    }

    /** Whether a certificate request (ECDSA with SHA-256) is signed with the key it is for. */
    public static boolean isSignedRequest(byte[] request) throws Fail {
        List<Der.Node> parts = Der.parse(request).children();
        PublicKey key = publicKeyFromDer(parts.get(0).children().get(2).encoded());
        byte[] signature = parts.get(2).bits();
        return verify(key, HashingAlgorithm.SHA_256, null, parts.get(0).encoded(),
            signature);
    }

    /** A certificate for {@code key} and {@code host}, DER encoded, of an authority that nobody has. */
    public static byte[] certificateFor(PublicKey key, String host) throws Fail {
        return certificate(ec(Ec.Curve.P256).getPrivate(), key, host, alternativeName(0x82, Kit.text(host)));
    }

    /** A PKCS#12 archive with {@code key} and a self-signed certificate for it, with the JDK's KeyStore. */
    public static byte[] pkcs12(KeyPair key, String password) throws Fail {
        try {
            Certificate certificate = CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(certificate(key, "kmipkit-interop-pkcs12")));
            KeyStore store = KeyStore.getInstance("PKCS12");
            store.load(null, null);
            store.setKeyEntry("kmipkit-interop", key.getPrivate(), password.toCharArray(),
                new Certificate[] {certificate});
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            store.store(out, password.toCharArray());
            return out.toByteArray();
        } catch (GeneralSecurityException | java.io.IOException e) {
            throw failed(e);
        }
    }

    /** The certificate of an archive {@link #pkcs12} made, in DER. */
    public static byte[] pkcs12Certificate(byte[] archive, String password) throws Fail {
        try {
            KeyStore store = KeyStore.getInstance("PKCS12");
            store.load(new ByteArrayInputStream(archive), password.toCharArray());
            return store.getCertificate("kmipkit-interop").getEncoded();
        } catch (GeneralSecurityException | java.io.IOException e) {
            throw failed(e);
        }
    }

    /** A certificate read from DER: what the checks look at. */
    public record X509(byte[] der, List<String[]> subject, List<String[]> issuer, PublicKey publicKey) {}

    /** The long names OpenSSL gives to the attributes of a name. */
    private static String attributeName(String oid) {
        return switch (oid) {
            case "2.5.4.3" -> "commonName";
            case "2.5.4.4" -> "surname";
            case "2.5.4.5" -> "serialNumber";
            case "2.5.4.6" -> "countryName";
            case "2.5.4.7" -> "localityName";
            case "2.5.4.8" -> "stateOrProvinceName";
            case "2.5.4.9" -> "streetAddress";
            case "2.5.4.10" -> "organizationName";
            case "2.5.4.11" -> "organizationalUnitName";
            case "2.5.4.12" -> "title";
            case "2.5.4.42" -> "givenName";
            case "1.2.840.113549.1.9.1" -> "emailAddress";
            case "0.9.2342.19200300.100.1.25" -> "domainComponent";
            case "0.9.2342.19200300.100.1.1" -> "userId";
            default -> oid;
        };
    }

    /** A certificate from DER; fails if it is not one. */
    public static X509 x509FromDer(byte[] der) throws Fail {
        try {
            List<Der.Node> tbs = Der.parse(der).children().get(0).children();
            int at = tbs.get(0).tag() == 0xA0 ? 1 : 0;
            return new X509(der.clone(), entriesOf(tbs.get(at + 4)), entriesOf(tbs.get(at + 2)),
                publicKeyFromDer(tbs.get(at + 5).encoded()));
        } catch (IllegalArgumentException | IndexOutOfBoundsException e) {
            throw failed(e);
        }
    }

    /** Whether the certificate {@code der} is signed with the key of the certificate {@code authority}. */
    public static boolean isIssuedBy(byte[] der, byte[] authority) throws Fail {
        try {
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            Certificate by = factory.generateCertificate(new ByteArrayInputStream(authority));
            factory.generateCertificate(new ByteArrayInputStream(der)).verify(by.getPublicKey());
            return true;
        } catch (SignatureException | InvalidKeyException e) {
            return false;
        } catch (GeneralSecurityException e) {
            throw failed(e);
        }
    }

    /** The attributes of a name, in order: the long name of each and its value. */
    private static List<String[]> entriesOf(Der.Node name) {
        List<String[]> entries = new ArrayList<>();
        for (Der.Node rdn : name.children()) {
            for (Der.Node attribute : rdn.children()) {
                List<Der.Node> pair = attribute.children();
                entries.add(new String[] {attributeName(pair.get(0).oid()), pair.get(1).text()});
            }
        }
        return entries;
    }

    /** The subject of a certificate as the Rust verifier prints it: [countryName = "ES", commonName = "..."]. */
    public static String subject(X509 certificate) {
        return printed(certificate.subject());
    }

    /** The issuer of a certificate, written the same way. */
    public static String issuer(X509 certificate) {
        return printed(certificate.issuer());
    }

    private static String printed(List<String[]> name) {
        List<String> parts = new ArrayList<>();
        for (String[] entry : name) {
            parts.add(entry[0] + " = \"" + entry[1] + "\"");
        }
        return "[" + String.join(", ", parts) + "]";
    }
}
