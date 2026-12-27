package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.util.Collection;
import java.util.List;
import java.util.Objects;

/**
 * The public key of a pair of the KMS that signs JSON Web Tokens ({@code
 * kmip_jws_key} in C): it says the algorithm, asks the KMS for the signature
 * as JWS writes it, and is what the program publishes in its JWK Set.
 *
 * <pre>{@code
 * JwsKey key = JwsKey.read(client, publicKey); // once, when the program starts
 *
 * String header = "{\"alg\":\"" + key.algorithm() + "\",\"kid\":\"" + key.kid() + "\"}";
 * byte[] input = (base64url(header) + "." + base64url(claims)).getBytes(US_ASCII);
 * byte[] signature = key.sign(client, privateKey, input);
 * String jwks = JwsKey.jwkSet(List.of(key));  // what /.well-known/jwks.json answers
 * }</pre>
 *
 * <p>It is not a JWT library, and it goes with the one a program has:
 * docs/java/jwt.md has the signer for Nimbus JOSE + JWT. docs/jwt.md has the
 * change of a key, how long a JWKS may be cached and what each token costs.
 *
 * <p>A key does not change and is used by many threads at once. It has nothing
 * secret and nothing to close. Since kmipkit_c 1.3.0.
 */
@SuppressWarnings("restricted")
public final class JwsKey {
    private final Handle handle;
    private final String algorithm;
    private final String kid;
    private final String jwk;

    private JwsKey(MemorySegment key) {
        this.handle = new Handle(this, key, Native::kmip_jws_key_free, null);
        this.algorithm = Read.cText(Native.kmip_jws_key_algorithm(key));
        this.kid = Read.cText(Native.kmip_jws_key_kid(key));
        this.jwk = Read.cText(Native.kmip_jws_key_jwk(key));
        // The cleaner must not free it while it is read here.
        Reference.reachabilityFence(this);
    }

    /**
     * The key, with the algorithm it says; of an RSA key, {@code RS256}, and of
     * Ed25519 and Ed448, {@code EdDSA}.
     *
     * @param client the client
     * @param publicKey the <em>Unique Identifier</em> of the public key
     * @return the key
     * @throws KmipException as {@link #read(Client, String, String)}
     */
    public static JwsKey read(Client client, String publicKey) {
        return read(client, publicKey, null);
    }

    /**
     * {@link #read(Client, String)} with the identifier the server gave.
     *
     * @param client the client
     * @param publicKey the <em>Unique Identifier</em> of the public key
     * @return the key
     * @throws KmipException as the other
     */
    public static JwsKey read(Client client, Id publicKey) {
        return read(client, publicKey, null);
    }

    /**
     * {@link #read(Client, Id, String)} with the text of the identifier.
     *
     * @param client the client
     * @param publicKey the <em>Unique Identifier</em> of the public key
     * @param algorithm the algorithm, or {@code null}
     * @return the key
     * @throws KmipException as the other
     */
    public static JwsKey read(Client client, String publicKey, String algorithm) {
        return read(client, Id.of(publicKey), algorithm);
    }

    /**
     * The key, with one <em>Get</em> of the client.
     *
     * @param client the client
     * @param publicKey the <em>Unique Identifier</em> of the public key
     * @param algorithm of an RSA key, {@code RS256}, {@code RS384}, {@code
     *     RS512}, {@code PS256}, {@code PS384} or {@code PS512}; of Ed25519 and
     *     Ed448, {@code EdDSA} or the name of the key; or {@code null}. It is a
     *     setting of the program, never what a token says
     * @return the key
     * @throws KmipException {@link ErrorKind#CONFIGURATION} if it is not a
     *     public key, JOSE has no algorithm for it, it is not of {@code
     *     algorithm}, or it is an RSA key of less than 2048 bits
     */
    public static JwsKey read(Client client, Id publicKey, String algorithm) {
        Objects.requireNonNull(client, "client");
        Objects.requireNonNull(publicKey, "publicKey");
        return client.with(() -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment out = marshal.pointer();
                MemorySegment error = marshal.pointer();
                KmipException.check(Native.kmip_jws_key_read(client.pointer(), marshal.cId(publicKey, "publicKey"),
                    marshal.cText(algorithm, "algorithm"), out, error), error);
                return new JwsKey(out.get(ADDRESS, 0));
            }
        });
    }

    /** {@return the {@code alg} of the header of its tokens: {@code ES256}} */
    public String algorithm() {
        return algorithm;
    }

    /**
     * {@return the {@code kid} of the header of its tokens and of its JWK: the
     * thumbprint of the public key (RFC 7638, SHA-256), which does not say how
     * the KMS names it}
     */
    public String kid() {
        return kid;
    }

    /** {@return the public key as a JSON Web Key, with {@code kid}, {@code alg} and {@code "use":"sig"}} */
    public String jwk() {
        return jwk;
    }

    /**
     * {@link #sign(Client, Id, byte[])} with the text of the identifier.
     *
     * @param client the client, its own or one of a pool
     * @param privateKey the <em>Unique Identifier</em> of the private key of the pair
     * @param signingInput the header and the claims, as the other takes them
     * @return the signature
     * @throws KmipException as the other
     */
    public byte[] sign(Client client, String privateKey, byte[] signingInput) {
        return sign(client, Id.of(privateKey), signingInput);
    }

    /**
     * The signature of a token, with one <em>Sign</em> of the client. It is
     * checked here with the public key before it is given.
     *
     * @param client the client, its own or one of a pool
     * @param privateKey the <em>Unique Identifier</em> of the private key of the pair
     * @param signingInput the header and the claims, each in base64url, with a
     *     {@code .} between them
     * @return the signature as JWS writes it, before base64url: of ECDSA, R and
     *     S, each of the size of the curve
     * @throws KmipException {@link ErrorKind#INVALID_RESPONSE} if the signature
     *     is not right: the private key is of another pair, or the server signs
     *     in another way
     */
    public byte[] sign(Client client, Id privateKey, byte[] signingInput) {
        Objects.requireNonNull(client, "client");
        Objects.requireNonNull(privateKey, "privateKey");
        Objects.requireNonNull(signingInput, "signingInput");
        return client.with(() -> {
            try (Marshal marshal = new Marshal()) {
                MemorySegment buffer = marshal.sized(Structs.KMIP_BUFFER);
                MemorySegment error = marshal.pointer();
                try {
                    KmipException.check(Native.kmip_jws_key_sign(handle.get("key"), client.pointer(),
                        marshal.cId(privateKey, "privateKey"), marshal.cBytes(signingInput), signingInput.length,
                        buffer, error), error);
                    return Read.buffer(buffer);
                } finally {
                    Native.kmip_buffer_free(buffer);
                }
            } finally {
                Reference.reachabilityFence(this);
            }
        });
    }

    /**
     * The JWK Set (RFC 7517) a program answers with at the address its
     * verifiers read: the key that signs, the one that will and those whose
     * tokens have not expired. It has public keys only.
     *
     * @param keys the keys; the same one twice is there once
     * @return {@code {"keys":[...]}}
     */
    public static String jwkSet(Collection<JwsKey> keys) {
        List<JwsKey> all = List.copyOf(keys);
        try (Marshal marshal = new Marshal(); Arena arena = Arena.ofConfined()) {
            MemorySegment pointers = arena.allocate(ADDRESS, Math.max(1, all.size()));
            for (int index = 0; index < all.size(); index++) {
                pointers.setAtIndex(ADDRESS, index, all.get(index).handle.get("key"));
            }
            MemorySegment out = marshal.pointer();
            MemorySegment error = marshal.pointer();
            KmipException.check(Native.kmip_jws_jwk_set(pointers, all.size(), out, error), error);
            return Read.ownedText(out.get(ADDRESS, 0));
        } finally {
            Reference.reachabilityFence(all);
        }
    }
}
