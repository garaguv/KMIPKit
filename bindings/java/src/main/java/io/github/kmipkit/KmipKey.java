package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.io.Serial;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.math.BigInteger;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.KeyFactory;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.EdECKey;
import java.security.interfaces.RSAKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Objects;
import javax.crypto.spec.OAEPParameterSpec;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedKeyManager;

/**
 * A private key that stays in the KMS, as the libraries of Java want one: a
 * {@link PrivateKey} without material, with which {@link java.security.Signature}
 * and TLS ({@code SSLContext}) sign once the {@link KmipProvider} is registered.
 *
 * <pre>{@code
 * Security.addProvider(new KmipProvider()); // once, when the program starts
 *
 * KmipKey key = KmipKey.read(pool, privateKey, publicKey);
 * SSLContext context = SSLContext.getInstance("TLS");
 * context.init(new KeyManager[] {key.keyManager(certificate, authority)}, null, null);
 * }</pre>
 *
 * <p>It signs with RSA (PKCS#1 v1.5, and PSS with a salt as long as the hash)
 * and with ECDSA (P-256, P-384 and P-521), both with SHA-256, SHA-384 or SHA-512,
 * and with Ed25519. Each signature is a <em>Sign</em> of the KMS with a client of
 * the pool, and is checked here with the public key before it is given. An RSA key
 * also decrypts, with OAEP: a {@link javax.crypto.Cipher}, or {@link #decrypt}.
 * docs/platform-keys.md has what works with it and what does not.
 *
 * <p>A key does not change and is used by many threads at once. There is nothing
 * to close but the pool. Since kmipkit_c 1.3.0.
 */
@SuppressWarnings("restricted")
public final class KmipKey {
    private final Handle handle;
    private final Pool pool;
    private final Id privateKeyId;
    private final PublicKey publicKey;
    private final PrivateKey privateKey;

    private KmipKey(Pool pool, Id privateKeyId, MemorySegment key) {
        this.handle = new Handle(this, key, Native::kmip_signing_key_free, null);
        this.pool = pool;
        this.privateKeyId = privateKeyId;
        this.publicKey = publicKey(key);
        this.privateKey = switch (publicKey) {
            case RSAPublicKey rsa -> new Rsa(this, rsa.getModulus(), rsa.getParams());
            case ECPublicKey ec -> new Ec(this, ec.getParams());
            default -> new Ed25519(this);
        };
        // The cleaner must not free it while it is read here.
        Reference.reachabilityFence(this);
    }

    /**
     * {@link #read(Pool, Id, Id)} with the texts of the identifiers.
     *
     * @param pool where each signature takes a client
     * @param privateKey the <em>Unique Identifier</em> of the private key
     * @param publicKey the <em>Unique Identifier</em> of its public key
     * @return the key
     * @throws KmipException as the other
     */
    public static KmipKey read(Pool pool, String privateKey, String publicKey) {
        return read(pool, Id.of(privateKey), Id.of(publicKey));
    }

    /**
     * The pair of {@code privateKey} and {@code publicKey}. The public key is read
     * with one <em>Get</em>; nothing is asked of the private one, which the first
     * signature shows to be of the pair.
     *
     * @param pool where each signature takes a client
     * @param privateKey the <em>Unique Identifier</em> of the private key
     * @param publicKey the <em>Unique Identifier</em> of its public key
     * @return the key
     * @throws KmipException {@link ErrorKind#CONFIGURATION} if {@code publicKey}
     *     is not a public key, or is not RSA of 2048 bits or more, P-256, P-384,
     *     P-521 or Ed25519
     */
    public static KmipKey read(Pool pool, Id privateKey, Id publicKey) {
        Objects.requireNonNull(pool, "pool");
        Objects.requireNonNull(privateKey, "privateKey");
        Objects.requireNonNull(publicKey, "publicKey");
        try (Client client = pool.get()) {
            return client.with(() -> {
                try (Marshal marshal = new Marshal()) {
                    MemorySegment out = marshal.pointer();
                    MemorySegment error = marshal.pointer();
                    KmipException.check(Native.kmip_signing_key_read(client.pointer(),
                        marshal.cId(privateKey, "privateKey"), marshal.cId(publicKey, "publicKey"), out, error),
                        error);
                    return new KmipKey(pool, privateKey, out.get(ADDRESS, 0));
                }
            });
        }
    }

    /**
     * {@return the private key, which has no material: its {@code getEncoded()} is
     * {@code null}, and only the {@link KmipProvider} signs with it}
     */
    public PrivateKey privateKey() {
        return privateKey;
    }

    /** {@return the <em>Unique Identifier</em> of the private key, as {@link #read} was given it} */
    public Id privateKeyId() {
        return privateKeyId;
    }

    /** {@return the public key} */
    public PublicKey publicKey() {
        return publicKey;
    }

    /**
     * What {@code SSLContext.init} takes for a server, or a client, that shows
     * {@code chain}. A {@code KeyStore} cannot keep a key without material.
     *
     * @param chain the certificate of this key, and those of its authorities
     * @return the key manager
     * @throws IllegalArgumentException if the first certificate is not of this key
     */
    public X509ExtendedKeyManager keyManager(X509Certificate... chain) {
        Objects.requireNonNull(chain, "chain");
        for (X509Certificate each : chain) {
            Objects.requireNonNull(each, "a certificate of chain");
        }
        if (chain.length == 0 || !chain[0].getPublicKey().equals(publicKey)) {
            throw new IllegalArgumentException("the first certificate is not of this key");
        }
        return new Manager(privateKey, chain.clone());
    }

    /**
     * What {@code ciphertext} has, with one <em>Decrypt</em>: RSA-OAEP, for whoever encrypted with the public key.
     * The private key must have <em>Decrypt</em> in its <em>Cryptographic Usage Mask</em>.
     *
     * <p>A {@code Cipher} of the {@link KmipProvider} does the same, for a library that wants one. This also works
     * in the JDK of Oracle, which loads a {@code Cipher} only from a provider that they have signed.
     *
     * @param ciphertext what was encrypted
     * @param parameters the hash and that of the mask, which is MGF1: each of SHA-1, SHA-256, SHA-384 or SHA-512; and
     *     no label
     * @return the plaintext
     * @throws InvalidAlgorithmParameterException if the parameters are others
     * @throws KmipException {@link ErrorKind#CONFIGURATION} if the key is not RSA
     * @since 1.4.0
     */
    public byte[] decrypt(byte[] ciphertext, OAEPParameterSpec parameters) throws InvalidAlgorithmParameterException {
        Objects.requireNonNull(ciphertext, "ciphertext");
        Objects.requireNonNull(parameters, "parameters");
        int hash = OaepCipher.hash(parameters);
        int mask = OaepCipher.mask(parameters);
        return ask((client, marshal, buffer, error) -> Native.kmip_signing_key_decrypt(handle.get("key"), client,
            hash, mask, marshal.cBytes(ciphertext), ciphertext.length, buffer, error));
    }

    /**
     * The signature of a message, or of its digest if {@code digested}: {@code hash} and {@code padding} are of
     * KMIP, 0 for none.
     */
    byte[] sign(int hash, int padding, boolean digested, byte[] data) {
        return ask((client, marshal, buffer, error) -> Native.kmip_signing_key_sign(handle.get("key"), client, hash,
            padding, digested, marshal.cBytes(data), data.length, buffer, error));
    }

    /** A function of the library that fills a {@code kmip_buffer} with a client. */
    private interface Asked {
        int call(MemorySegment client, Marshal marshal, MemorySegment buffer, MemorySegment error);
    }

    private byte[] ask(Asked asked) {
        try (Client client = pool.get()) {
            return client.with(() -> {
                try (Marshal marshal = new Marshal()) {
                    MemorySegment buffer = marshal.sized(Structs.KMIP_BUFFER);
                    MemorySegment error = marshal.pointer();
                    try {
                        KmipException.check(asked.call(client.pointer(), marshal, buffer, error), error);
                        // No bytes are a buffer without any: what was encrypted may be empty.
                        byte[] bytes = Read.buffer(buffer);
                        return bytes == null ? new byte[0] : bytes;
                    } finally {
                        Native.kmip_buffer_free(buffer);
                    }
                } finally {
                    Reference.reachabilityFence(this);
                }
            });
        }
    }

    private static PublicKey publicKey(MemorySegment key) {
        try (Marshal marshal = new Marshal()) {
            MemorySegment length = marshal.pointer();
            MemorySegment der = Native.kmip_signing_key_public_key(key, length);
            byte[] bytes = der.reinterpret(length.get(JAVA_LONG, 0)).toArray(JAVA_BYTE);
            GeneralSecurityException last = null;
            for (String algorithm : new String[] {"RSA", "EC", "Ed25519"}) {
                try {
                    return KeyFactory.getInstance(algorithm).generatePublic(new X509EncodedKeySpec(bytes));
                } catch (GeneralSecurityException error) {
                    last = error;
                }
            }
            throw new IllegalStateException("Java does not read the public key", last);
        }
    }

    /**
     * A private key without material. It is an {@code RSAKey} or an {@code ECKey},
     * from which TLS takes the size and the curve, and not an {@code RSAPrivateKey}
     * nor an {@code ECPrivateKey}, which other providers would take for theirs.
     */
    abstract static class Remote implements PrivateKey {
        @Serial
        private static final long serialVersionUID = 1L;

        /** Not serializable, and so neither is this. */
        @SuppressWarnings("serial")
        final KmipKey key;

        Remote(KmipKey key) {
            this.key = key;
        }

        @Override
        public final String getFormat() {
            return null;
        }

        @Override
        public final byte[] getEncoded() {
            return null;
        }

        @Override
        public final String toString() {
            return getAlgorithm() + " private key of the KMS";
        }
    }

    static final class Rsa extends Remote implements RSAKey {
        @Serial
        private static final long serialVersionUID = 1L;

        private final BigInteger modulus;
        @SuppressWarnings("serial")
        private final AlgorithmParameterSpec params;

        Rsa(KmipKey key, BigInteger modulus, AlgorithmParameterSpec params) {
            super(key);
            this.modulus = modulus;
            this.params = params;
        }

        @Override
        public String getAlgorithm() {
            return "RSA";
        }

        @Override
        public BigInteger getModulus() {
            return modulus;
        }

        @Override
        public AlgorithmParameterSpec getParams() {
            return params;
        }
    }

    static final class Ec extends Remote implements ECKey {
        @Serial
        private static final long serialVersionUID = 1L;

        @SuppressWarnings("serial")
        private final ECParameterSpec params;

        Ec(KmipKey key, ECParameterSpec params) {
            super(key);
            this.params = params;
        }

        @Override
        public String getAlgorithm() {
            return "EC";
        }

        @Override
        public ECParameterSpec getParams() {
            return params;
        }
    }

    static final class Ed25519 extends Remote implements EdECKey {
        @Serial
        private static final long serialVersionUID = 1L;

        Ed25519(KmipKey key) {
            super(key);
        }

        @Override
        public String getAlgorithm() {
            return "EdDSA";
        }

        @Override
        public NamedParameterSpec getParams() {
            return NamedParameterSpec.ED25519;
        }
    }

    /** One key and its certificates, for every connection that can use them. */
    private static final class Manager extends X509ExtendedKeyManager {
        private static final String ALIAS = "kmipkit";

        private final PrivateKey key;
        private final X509Certificate[] chain;

        Manager(PrivateKey key, X509Certificate[] chain) {
            this.key = key;
            this.chain = chain;
        }

        /** Without a type there is none, as in the key managers of Java. */
        private String alias(String... keyTypes) {
            if (keyTypes == null) {
                return null;
            }
            for (String type : keyTypes) {
                if (key.getAlgorithm().equals(type)) {
                    return ALIAS;
                }
            }
            return null;
        }

        private String[] aliases(String keyType) {
            return alias(keyType) == null ? null : new String[] {ALIAS};
        }

        @Override
        public String[] getClientAliases(String keyType, Principal[] issuers) {
            return aliases(keyType);
        }

        @Override
        public String chooseClientAlias(String[] keyTypes, Principal[] issuers, Socket socket) {
            return alias(keyTypes);
        }

        @Override
        public String chooseEngineClientAlias(String[] keyTypes, Principal[] issuers, SSLEngine engine) {
            return alias(keyTypes);
        }

        @Override
        public String[] getServerAliases(String keyType, Principal[] issuers) {
            return aliases(keyType);
        }

        @Override
        public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
            return alias(keyType);
        }

        @Override
        public String chooseEngineServerAlias(String keyType, Principal[] issuers, SSLEngine engine) {
            return alias(keyType);
        }

        @Override
        public X509Certificate[] getCertificateChain(String alias) {
            return ALIAS.equals(alias) ? chain.clone() : null;
        }

        @Override
        public PrivateKey getPrivateKey(String alias) {
            return ALIAS.equals(alias) ? key : null;
        }
    }
}
