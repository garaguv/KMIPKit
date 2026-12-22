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
import java.security.PrivateKey;
import java.security.Provider;
import java.security.ProviderException;
import java.security.PublicKey;
import java.security.SignatureException;
import java.security.SignatureSpi;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.List;
import java.util.Map;

/**
 * The provider of the Java Cryptography Architecture that signs with the
 * {@linkplain SigningKey#privateKey() keys of a KMS}, by the name {@code KMIPKit}.
 *
 * <p>{@code Security.addProvider(new KmipProvider())}, once, puts it after those of
 * Java, which is where it goes: it takes only its own keys, and they do not take
 * them, so {@code Signature.getInstance("SHA256withRSA")} goes on as it was for
 * every other key.
 *
 * <p>Its signatures: {@code SHA256withRSA}, {@code SHA384withRSA}, {@code
 * SHA512withRSA}, {@code RSASSA-PSS}, {@code SHA256withECDSA}, {@code
 * SHA384withECDSA}, {@code SHA512withECDSA}, {@code EdDSA} and {@code Ed25519}; and
 * {@code SHA256withRSAandMGF1} and the like, which is what Bouncy Castle calls PSS. It
 * does not verify, which is of the public key and needs no KMS, and has no {@code
 * Cipher}. An error of the KMS is the {@link KmipException} that is the cause of the
 * {@link SignatureException}. Since 1.3.0.
 */
public final class KmipProvider extends Provider {
    @Serial
    private static final long serialVersionUID = 1L;

    private static final Map<String, Integer> HASHES = Map.of("SHA256", HashingAlgorithm.SHA_256, "SHA384",
        HashingAlgorithm.SHA_384, "SHA512", HashingAlgorithm.SHA_512);

    /** The provider, to register with {@link java.security.Security#addProvider}. */
    public KmipProvider() {
        super("KMIPKit", "1.0", "Signatures with private keys that stay in a KMS (KMIP)");
        HASHES.forEach((name, hash) -> {
            put(name + "withRSA", SigningKey.Rsa.class, hash, PaddingMethod.PKCS1_V1_5);
            put(name + "withRSAandMGF1", SigningKey.Rsa.class, hash, PaddingMethod.PSS);
            put(name + "withECDSA", SigningKey.Ec.class, hash, 0);
        });
        put("RSASSA-PSS", SigningKey.Rsa.class, 0, PaddingMethod.PSS);
        put("EdDSA", SigningKey.Ed25519.class, 0, 0);
        put("Ed25519", SigningKey.Ed25519.class, 0, 0);
    }

    private void put(String algorithm, Class<? extends SigningKey.Remote> keys, int hash, int padding) {
        putService(new Service(this, "Signature", algorithm, Signer.class.getName(), List.of(), Map.of()) {
            @Override
            public Object newInstance(Object parameter) {
                return new Signer(keys, hash, padding);
            }

            @Override
            public boolean supportsParameter(Object key) {
                return keys.isInstance(key);
            }
        });
    }

    /** One signature. It keeps the message, which the KMS hashes. */
    private static final class Signer extends SignatureSpi {
        private final Class<? extends SigningKey.Remote> keys;
        private final int padding;
        /** 0 while the name of the algorithm does not say it, nor its parameters. */
        private int hash;
        private final boolean named;
        private PSSParameterSpec pss;
        private SigningKey key;
        private final ByteArrayOutputStream message = new ByteArrayOutputStream();

        Signer(Class<? extends SigningKey.Remote> keys, int hash, int padding) {
            this.keys = keys;
            this.hash = hash;
            this.named = hash != 0;
            this.padding = padding;
            if (named && padding == PaddingMethod.PSS) {
                HASHES.forEach((name, value) -> {
                    if (value == hash) {
                        String digest = "SHA-" + name.substring(3);
                        this.pss = new PSSParameterSpec(digest, "MGF1", new MGF1ParameterSpec(digest), bytes(name), 1);
                    }
                });
            }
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
                throw new InvalidKeyException("not a private key of a SigningKey of this algorithm");
            }
            key = ((SigningKey.Remote) privateKey).key;
            message.reset();
        }

        @Override
        protected void engineUpdate(byte b) {
            message.write(b);
        }

        @Override
        protected void engineUpdate(byte[] bytes, int offset, int length) {
            message.write(bytes, offset, length);
        }

        @Override
        protected byte[] engineSign() throws SignatureException {
            if (padding == PaddingMethod.PSS && pss == null) {
                throw new SignatureException("RSASSA-PSS needs its PSSParameterSpec: call setParameter");
            }
            byte[] whole = message.toByteArray();
            message.reset();
            try {
                return key.sign(hash, padding, whole);
            } catch (KmipException error) {
                throw new SignatureException(error.getMessage(), error);
            }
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
            String digest = asked.getDigestAlgorithm().replace("-", "");
            Integer known = HASHES.get(digest);
            if (known == null) {
                throw new InvalidAlgorithmParameterException("only SHA-256, SHA-384 and SHA-512");
            }
            if (named && known != hash) {
                throw new InvalidAlgorithmParameterException("the hash is not that of the name of the algorithm");
            }
            if (!(asked.getMGFParameters() instanceof MGF1ParameterSpec mask)
                || !mask.getDigestAlgorithm().replace("-", "").equals(digest)) {
                throw new InvalidAlgorithmParameterException("the mask of PSS has to be MGF1 with the same hash");
            }
            if (asked.getSaltLength() != bytes(digest) || asked.getTrailerField() != 1) {
                throw new InvalidAlgorithmParameterException("the salt of PSS has to be as long as the hash");
            }
            hash = known;
            pss = asked;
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
