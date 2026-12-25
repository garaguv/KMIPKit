package io.github.kmipkit;

import io.github.kmipkit.spec.HashingAlgorithm;
import io.github.kmipkit.spec.PaddingMethod;
import java.io.ByteArrayOutputStream;
import java.io.Serial;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.InvalidParameterException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.ProviderException;
import java.security.PublicKey;
import java.security.SignatureException;
import java.security.SignatureSpi;
import java.security.interfaces.ECKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The provider of the Java Cryptography Architecture that signs, and decrypts, with the
 * {@linkplain KmipKey#privateKey() keys of a KMS}, by the name {@code KMIPKit}.
 *
 * <p>{@code Security.addProvider(new KmipProvider())}, once, puts it after those of
 * Java, which is where it goes: it takes only its own keys, and they do not take
 * them, so {@code Signature.getInstance("SHA256withRSA")} goes on as it was for
 * every other key.
 *
 * <p>Its signatures: {@code SHA256withRSA}, {@code SHA384withRSA}, {@code
 * SHA512withRSA}, {@code RSASSA-PSS}, {@code SHA256withECDSA}, {@code
 * SHA384withECDSA}, {@code SHA512withECDSA}, {@code EdDSA} and {@code Ed25519}; and
 * {@code SHA256withRSAandMGF1} and the like, which is what Bouncy Castle calls PSS.
 * Those of ECDSA are DER, and R and S with {@code inP1363Format} at the end of the name.
 *
 * <p>For who has only the digest, of SHA-256, SHA-384 or SHA-512: {@code
 * NONEwithECDSA}, {@code NONEwithRSA}, which takes the {@code DigestInfo} as that of
 * Java does, and {@code NONEwithRSAandMGF1}, with its {@link PSSParameterSpec}. Some
 * servers hash a digest again, which fails: give the message when it is at hand.
 *
 * <p>From 1.4.0 on it also decrypts, with RSA-OAEP: {@code
 * Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")}, and with SHA-1, SHA-384 or
 * SHA-512, and {@code RSA/ECB/OAEPPadding}. An {@code OAEPParameterSpec} says more; without one the
 * mask has SHA-1, as in the JDK. The JDK of Oracle loads a {@code Cipher} only from a provider they
 * have signed: there, {@link KmipKey#decrypt}.
 *
 * <p>It does not verify nor encrypt, which are of the public key and need no KMS. An error of the KMS
 * is the {@link KmipException} that is the cause of the {@link SignatureException}, or of the
 * {@code BadPaddingException}. Since 1.3.0.
 */
public final class KmipProvider extends Provider {
    @Serial
    private static final long serialVersionUID = 1L;

    private static final Map<String, Integer> HASHES = Map.of("SHA256", HashingAlgorithm.SHA_256, "SHA384",
        HashingAlgorithm.SHA_384, "SHA512", HashingAlgorithm.SHA_512);

    /** What a DigestInfo has before the digest (RFC 8017, 9.2), by its hash. */
    private static final Map<Integer, String> DIGEST_INFO = Map.of(
        HashingAlgorithm.SHA_256, "3031300d060960864801650304020105000420",
        HashingAlgorithm.SHA_384, "3041300d060960864801650304020205000430",
        HashingAlgorithm.SHA_512, "3051300d060960864801650304020305000440");

    /** The provider, to register with {@link java.security.Security#addProvider}. */
    public KmipProvider() {
        super("KMIPKit", "1.0", "Signatures with private keys that stay in a KMS (KMIP)");
        HASHES.forEach((name, hash) -> {
            put(name + "withRSA", KmipKey.Rsa.class, hash, PaddingMethod.PKCS1_V1_5);
            put(name + "withRSAandMGF1", KmipKey.Rsa.class, hash, PaddingMethod.PSS);
            put(name + "withECDSA", KmipKey.Ec.class, hash, 0);
            put(name + "withECDSAinP1363Format", KmipKey.Ec.class, hash, 0);
        });
        put("NONEwithRSA", KmipKey.Rsa.class, 0, PaddingMethod.PKCS1_V1_5);
        put("NONEwithRSAandMGF1", KmipKey.Rsa.class, 0, PaddingMethod.PSS);
        put("NONEwithECDSA", KmipKey.Ec.class, 0, 0);
        put("NONEwithECDSAinP1363Format", KmipKey.Ec.class, 0, 0);
        put("RSASSA-PSS", KmipKey.Rsa.class, 0, PaddingMethod.PSS);
        put("EdDSA", KmipKey.Ed25519.class, 0, 0);
        put("Ed25519", KmipKey.Ed25519.class, 0, 0);
        putOaep("OAEPPadding", "SHA-1");
        for (String digest : new String[] {"SHA-1", "SHA1", "SHA-256", "SHA-384", "SHA-512"}) {
            putOaep("OAEPWith" + digest + "AndMGF1Padding", digest);
        }
    }

    private void putOaep(String padding, String digest) {
        putService(new Service(this, "Cipher", "RSA/ECB/" + padding, OaepCipher.class.getName(), List.of(),
            Map.of()) {
            @Override
            public Object newInstance(Object parameter) {
                return new OaepCipher(digest);
            }

            @Override
            public boolean supportsParameter(Object key) {
                return key instanceof KmipKey.Rsa;
            }
        });
    }

    private void put(String algorithm, Class<? extends KmipKey.Remote> keys, int hash, int padding) {
        putService(new Service(this, "Signature", algorithm, Signer.class.getName(), List.of(), Map.of()) {
            @Override
            public Object newInstance(Object parameter) {
                return new Signer(algorithm, keys, hash, padding);
            }

            @Override
            public boolean supportsParameter(Object key) {
                return keys.isInstance(key);
            }
        });
    }

    /**
     * One signature. It keeps the message, which the KMS hashes, or its digest: a message longer than what is sent
     * whole is hashed here as it comes, as the C library does with one in memory.
     */
    private static final class Signer extends SignatureSpi {
        private static final int WHOLE = 1 << 20;

        private final Class<? extends KmipKey.Remote> keys;
        private final int padding;
        /** It is given the digest, not the message. */
        private final boolean digested;
        /** R and S, not DER. */
        private final boolean fixed;
        /** 0 while the name of the algorithm does not say it, nor its parameters. */
        private int hash;
        private final boolean named;
        private PSSParameterSpec pss;
        private KmipKey key;
        private ByteArrayOutputStream message = new ByteArrayOutputStream();
        /** Of a message longer than {@link #WHOLE}, of which nothing is kept; null for another. */
        private MessageDigest digest;

        Signer(String algorithm, Class<? extends KmipKey.Remote> keys, int hash, int padding) {
            this.digested = algorithm.startsWith("NONEwith");
            this.fixed = algorithm.endsWith("inP1363Format");
            this.keys = keys;
            this.hash = hash;
            this.named = hash != 0;
            this.padding = padding;
            if (named && padding == PaddingMethod.PSS) {
                String name = name(hash);
                this.pss = new PSSParameterSpec(name, "MGF1", new MGF1ParameterSpec(name),
                    bytes(name.replace("-", "")), 1);
            }
        }

        /** As {@link MessageDigest} has it: SHA-256. */
        private static String name(int hash) {
            for (Map.Entry<String, Integer> each : HASHES.entrySet()) {
                if (each.getValue() == hash) {
                    return "SHA-" + each.getKey().substring(3);
                }
            }
            throw new IllegalArgumentException("not a hash of HASHES: " + hash);
        }

        private static int bytes(String name) {
            return Integer.parseInt(name.substring(3)) / 8;
        }

        @Override
        protected void engineInitVerify(PublicKey publicKey) throws InvalidKeyException {
            throw new InvalidKeyException("KMIPKit signs, and does not verify: use another provider");
        }

        @Override
        protected void engineInitSign(PrivateKey privateKey) throws InvalidKeyException {
            if (!keys.isInstance(privateKey)) {
                throw new InvalidKeyException("not a private key of a KmipKey of this algorithm");
            }
            key = ((KmipKey.Remote) privateKey).key;
            forget();
        }

        private void forget() {
            message = new ByteArrayOutputStream();
            digest = null;
        }

        @Override
        protected void engineUpdate(byte b) throws SignatureException {
            engineUpdate(new byte[] {b}, 0, 1);
        }

        @Override
        protected void engineUpdate(byte[] bytes, int offset, int length) throws SignatureException {
            if (digest == null && hash != 0 && !digested && length > WHOLE - message.size()) {
                try {
                    digest = MessageDigest.getInstance(name(hash));
                } catch (GeneralSecurityException error) {
                    throw new SignatureException("Java has no " + name(hash), error);
                }
                digest.update(message.toByteArray());
                message = new ByteArrayOutputStream();
            }
            if (digest != null) {
                digest.update(bytes, offset, length);
            } else {
                message.write(bytes, offset, length);
            }
        }

        @Override
        protected byte[] engineSign() throws SignatureException {
            if (padding == PaddingMethod.PSS && pss == null) {
                throw new SignatureException("RSASSA-PSS needs its PSSParameterSpec: call setParameter");
            }
            boolean hashed = digested || digest != null;
            byte[] whole = digest == null ? message.toByteArray() : digest.digest();
            forget();
            try {
                byte[] signature;
                if (!digested || padding == PaddingMethod.PSS) {
                    signature = key.sign(hash, padding, hashed, whole);
                } else if (padding == PaddingMethod.PKCS1_V1_5) {
                    signature = signInfo(whole);
                } else {
                    signature = key.sign(hashOf(whole), 0, true, whole);
                }
                return fixed ? fixed(signature) : signature;
            } catch (KmipException | IllegalStateException error) {
                // Also of a closed pool: TLS expects no other exception.
                throw new SignatureException(error.getMessage(), error);
            }
        }

        /** The hash a digest is of, which its length says. */
        private static int hashOf(byte[] digest) throws SignatureException {
            for (Map.Entry<String, Integer> each : HASHES.entrySet()) {
                if (bytes(each.getKey()) == digest.length) {
                    return each.getValue();
                }
            }
            throw new SignatureException(digest.length + " bytes are not a digest of SHA-256, SHA-384 or SHA-512");
        }

        private byte[] signInfo(byte[] info) throws SignatureException {
            String hex = HexFormat.of().formatHex(info);
            for (Map.Entry<Integer, String> each : DIGEST_INFO.entrySet()) {
                if (hex.startsWith(each.getValue())) {
                    return key.sign(each.getKey(), padding, true,
                        Arrays.copyOfRange(info, each.getValue().length() / 2, info.length));
                }
            }
            throw new SignatureException("NONEwithRSA needs the DigestInfo of SHA-256, SHA-384 or SHA-512, "
                + "with its NULL (RFC 8017, 9.2)");
        }

        /** R and S, each of the size of the curve, of the DER the library gives, which it has verified. */
        private byte[] fixed(byte[] der) {
            int size = (((ECKey) key.privateKey()).getParams().getOrder().bitLength() + 7) / 8;
            byte[] signature = new byte[2 * size];
            // The length of the sequence of P-521 has two bytes.
            int at = der[1] < 0 ? 3 : 2;
            for (int end = size; end <= 2 * size; end += size) {
                int length = der[at + 1];
                at += 2 + length;
                // Without the zero that a number may begin with.
                int kept = Math.min(length, size);
                System.arraycopy(der, at - kept, signature, end - kept, kept);
            }
            return signature;
        }

        @Override
        protected boolean engineVerify(byte[] signature) throws SignatureException {
            throw new SignatureException("KMIPKit signs, and does not verify");
        }

        @Override
        protected void engineSetParameter(AlgorithmParameterSpec params) throws InvalidAlgorithmParameterException {
            if (padding != PaddingMethod.PSS) {
                if (params != null) {
                    throw new InvalidAlgorithmParameterException("this algorithm has no parameters");
                }
                return;
            }
            if (!(params instanceof PSSParameterSpec asked)) {
                throw new InvalidAlgorithmParameterException("RSASSA-PSS needs a PSSParameterSpec");
            }
            String asks = plain(asked.getDigestAlgorithm());
            Integer known = HASHES.get(asks);
            if (known == null) {
                throw new InvalidAlgorithmParameterException("only SHA-256, SHA-384 and SHA-512");
            }
            if (named && known != hash) {
                throw new InvalidAlgorithmParameterException("the hash is not that of the name of the algorithm");
            }
            if (digest != null && known != hash) {
                throw new InvalidAlgorithmParameterException("the message has begun, with another hash");
            }
            if (!"MGF1".equalsIgnoreCase(asked.getMGFAlgorithm())
                || !(asked.getMGFParameters() instanceof MGF1ParameterSpec mask)
                || !plain(mask.getDigestAlgorithm()).equals(asks)) {
                throw new InvalidAlgorithmParameterException("the mask of PSS has to be MGF1 with the same hash");
            }
            if (asked.getSaltLength() != bytes(asks) || asked.getTrailerField() != 1) {
                throw new InvalidAlgorithmParameterException("the salt of PSS has to be as long as the hash");
            }
            hash = known;
            pss = asked;
        }

        /** The name of a hash, which Java takes in any case, as {@link #HASHES} has it. */
        private static String plain(String digest) {
            return digest.replace("-", "").toUpperCase(Locale.ROOT);
        }

        @Override
        protected AlgorithmParameters engineGetParameters() {
            if (pss == null) {
                return null;
            }
            try {
                AlgorithmParameters parameters = AlgorithmParameters.getInstance("RSASSA-PSS");
                parameters.init(pss);
                return parameters;
            } catch (GeneralSecurityException error) {
                throw new ProviderException("Java has no parameters of RSASSA-PSS", error);
            }
        }

        @Deprecated
        @Override
        protected void engineSetParameter(String name, Object value) {
            throw new InvalidParameterException("use a PSSParameterSpec");
        }

        @Deprecated
        @Override
        protected Object engineGetParameter(String name) {
            throw new InvalidParameterException("use getParameters");
        }
    }
}
