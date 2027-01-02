package io.github.kmipkit.verify.checks;

import io.github.kmipkit.JwsKey;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.KmipKey;
import io.github.kmipkit.KmipProvider;
import io.github.kmipkit.Pool;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.HashingAlgorithm;
import io.github.kmipkit.spec.RecommendedCurve;
import io.github.kmipkit.verify.Area;
import io.github.kmipkit.verify.Der;
import io.github.kmipkit.verify.Fail;
import io.github.kmipkit.verify.Kit;
import io.github.kmipkit.verify.Local;
import io.github.kmipkit.verify.Session;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.Security;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

/**
 * A key of the KMS as what the JDK signs and decrypts with
 * (docs/platform-keys.md), and the keys of tokens over a change (docs/jwt.md).
 * The library verifies each signature with the public key before it gives it,
 * so one that arrives is right.
 *
 * <p>The counterpart of verifications/runners/rust/src/checks/signing.rs.
 */
public final class Signing {
    private Signing() {}

    private static final byte[] MESSAGE = Kit.text("signed by a key that never leaves the KMS");
    private static final int SIGN = CryptographicUsageMask.SIGN;
    private static final int VERIFY = CryptographicUsageMask.VERIFY;
    /** What the server of the check says to who connects. */
    private static final String HELLO = "hello, signed by the KMS";
    /** How long the two ends of the check of TLS wait for each other, in milliseconds. */
    private static final int WAIT = 60_000;

    private static final PSSParameterSpec PSS =
        new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, PSSParameterSpec.TRAILER_FIELD_BC);

    /** How the JDK calls a signature, and its parameters. */
    private record Scheme(String algorithm, AlgorithmParameterSpec parameters) {}

    private record Signer(String row, int algorithm, int bits, List<Scheme> message, List<Scheme> digest) {}

    public static void run(Session s) {
        // TLS asks the JCA for the signature. It takes no other key than those of the KMS.
        Security.addProvider(new KmipProvider());
        List<String> needs = List.of("Create Key Pair", "Get", "Sign");
        // [signing-tokens/the-old-key-and-the-new-one-after]
        // Of two pairs, before and after a change, both public keys are in one JWK Set, each with
        // its own `kid`, and verify the tokens of theirs.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <DigitalSignatureAlgorithm type="Enumeration" value="ECDSAWithSHA256"/>
        //       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(41 bytes)"/>
        //   </RequestPayload>
        s.checkIf(Area.TOKENS, "JWK Set: the old key and the new one after a change", "two pairs of P-256, ES256",
            "Create Key Pair; Activate; Get the public key; Sign (for each pair)", needs, Signing::changedKeys);
        for (Signer signer : List.of(
                new Signer("Platform key: RSA, PKCS#1 v1.5 and PSS", CryptographicAlgorithm.RSA, 2048,
                    List.of(new Scheme("SHA256withRSA", null), new Scheme("RSASSA-PSS", PSS)),
                    List.of(new Scheme("NONEwithRSA", null), new Scheme("NONEwithRSAandMGF1", PSS))),
                new Signer("Platform key: EC P-256", CryptographicAlgorithm.EC, 256,
                    List.of(new Scheme("SHA256withECDSA", null)), List.of(new Scheme("NONEwithECDSA", null))))) {
            // [signing-platform-keys/a-message]
            // A key of the KMS signs as a private key of the platform does: OpenSSL verifies the
            // signature with the public key.
            // It makes 2 checks: Platform key: RSA, PKCS#1 v1.5 and PSS | Platform key: EC P-256.
            // It sends, in KMIP 2.1, for Platform key: RSA, PKCS#1 v1.5 and PSS (in the others
            // change CryptographicAlgorithm, DigitalSignatureAlgorithm, PaddingMethod):
            //   <Operation type="Enumeration" value="Sign"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <CryptographicParameters>
            //       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
            //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
            //       <DigitalSignatureAlgorithm type="Enumeration"
            //           value="SHA_256WithRSAEncryption"/>
            //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
            //     </CryptographicParameters>
            //     <Data type="ByteString" value="(41 bytes)"/>
            //   </RequestPayload>
            s.checkIf(Area.PLATFORM_KEYS, signer.row(), "a message, with SHA-256",
                "Create Key Pair; Activate; Get the public key; Sign (Data)", needs,
                withKey(signer.algorithm(), signer.bits(), SIGN, VERIFY, (s1, key) -> {
                    for (Scheme scheme : signer.message()) {
                        sign(s1, "Sign", key, scheme, MESSAGE);
                    }
                }));
            // [signing-platform-keys/a-digest]
            // The same with a digest that the program computed: the server does not hash it again.
            // It makes 2 checks: Platform key: RSA, PKCS#1 v1.5 and PSS | Platform key: EC P-256.
            // It sends, in KMIP 2.1, for Platform key: RSA, PKCS#1 v1.5 and PSS (in the others
            // change CryptographicAlgorithm, DigitalSignatureAlgorithm, PaddingMethod):
            //   <Operation type="Enumeration" value="Sign"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <CryptographicParameters>
            //       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
            //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
            //       <DigitalSignatureAlgorithm type="Enumeration"
            //           value="SHA_256WithRSAEncryption"/>
            //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
            //     </CryptographicParameters>
            //     <DigestedData type="ByteString" value="(32 bytes)"/>
            //   </RequestPayload>
            s.checkIf(Area.PLATFORM_KEYS, signer.row(), "a digest made here, of SHA-256",
                "Create Key Pair; Activate; Get the public key; Sign (Digested Data)", needs,
                withKey(signer.algorithm(), signer.bits(), SIGN, VERIFY, (s1, key) -> {
                    byte[] digest = Local.hashed(HashingAlgorithm.SHA_256, MESSAGE);
                    for (Scheme scheme : signer.digest()) {
                        // Without a name of the hash, the JDK wants it in what is signed.
                        byte[] given = scheme.algorithm().equals("NONEwithRSA") ? Der.sequence(
                            Der.sequence(Der.oid("2.16.840.1.101.3.4.2.1"), Der.nullValue()),
                            Der.octetString(digest)) : digest;
                        sign(s1, "Sign a digest", key, scheme, given);
                    }
                }));
        }
        // [signing-platform-keys/ed25519]
        // An Ed25519 key of the KMS signs as a private key of the platform does: OpenSSL verifies
        // the signature with the public key.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <Data type="ByteString" value="(41 bytes)"/>
        //   </RequestPayload>
        s.checkIf(Area.PLATFORM_KEYS, "Platform key: Ed25519", "a message",
            "Create Key Pair; Activate; Get the public key; Sign (Data)", needs,
            withKey(CryptographicAlgorithm.ED25519, 256, SIGN, VERIFY,
                (s1, key) -> sign(s1, "Sign", key, new Scheme("Ed25519", null), MESSAGE)));
        // [signing-platform-keys/decrypts-rsa-oaep]
        // A key of the KMS decrypts, as a private key of the platform does, what OpenSSL encrypted
        // with the public one.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Decrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <PaddingMethod type="Enumeration" value="OAEP"/>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <MaskGenerator type="Enumeration" value="MGF1"/>
        //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(bytes)"/>
        //   </RequestPayload>
        s.checkIf(Area.PLATFORM_KEYS, "Platform key: decrypts RSA-OAEP",
            "SHA-256, of what OpenSSL encrypted here with the public key",
            "Create Key Pair (RSA-2048); Activate; Get the public key; Decrypt",
            List.of("Create Key Pair", "Get", "Decrypt"),
            withKey(CryptographicAlgorithm.RSA, 2048, CryptographicUsageMask.DECRYPT, CryptographicUsageMask.ENCRYPT,
                Signing::decrypts));
        // [signing-platform-keys/a-certificate-request]
        // A key of the KMS signs a certificate request, and OpenSSL verifies it.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <DigitalSignatureAlgorithm type="Enumeration" value="ECDSAWithSHA256"/>
        //       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(bytes)"/>
        //   </RequestPayload>
        s.checkIf(Area.PLATFORM_KEYS, "Platform key: a certificate request", "PKCS#10 of a P-256 key, with SHA-256",
            "Create Key Pair; Activate; Get the public key; Sign (what the request signs)", needs,
            withKey(CryptographicAlgorithm.EC, 256, SIGN, VERIFY, Signing::requests));
        // [signing-platform-keys/a-tls-server]
        // A TLS server on this machine, whose key does not leave the KMS, ends its handshake with a
        // client.
        // It sends, in KMIP 2.1:
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <DigitalSignatureAlgorithm type="Enumeration" value="ECDSAWithSHA256"/>
        //       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(bytes)"/>
        //   </RequestPayload>
        s.checkIf(Area.PLATFORM_KEYS, "Platform key: a TLS server", "TLS 1.3 on this machine, with a P-256 key",
            "Create Key Pair; Activate; Get the public key; Sign (in the handshake)", needs,
            withKey(CryptographicAlgorithm.EC, 256, SIGN, VERIFY, Signing::serves));
    }

    /** What a check does with a pair of the server, as the library gives it. */
    @FunctionalInterface
    private interface WithKey {
        void run(Session s, KmipKey key) throws Fail;
    }

    private static int curveOf(int algorithm) {
        return algorithm == CryptographicAlgorithm.EC ? RecommendedCurve.P_256 : 0;
    }

    private static Session.Body withKey(int algorithm, int bits, int privateUsage, int publicUsage, WithKey check) {
        return s -> {
            Kit.Pair pair = Kit.keyPair(s, algorithm, bits, curveOf(algorithm), privateUsage, publicUsage);
            try (Pool pool = s.step("Make a pool", () -> Pool.open(s.options(), 1))) {
                check.run(s, s.step("Read the public key",
                    () -> KmipKey.read(pool, pair.privateId(), pair.publicId())));
            }
        };
    }

    /** What the JCA says of a step: the error of the KMS is its cause. */
    private static Fail failed(Session s, String step, Exception error) {
        Throwable last = error;
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (cause instanceof KmipException failure) {
                return Session.fail(step, s.keep(failure));
            }
            last = cause;
        }
        return Fail.wrong(step + ": " + last);
    }

    private static byte[] sign(Session s, String step, KmipKey key, Scheme scheme, byte[] data) throws Fail {
        try {
            Signature signer = Signature.getInstance(scheme.algorithm());
            signer.initSign(key.privateKey());
            if (scheme.parameters() != null) {
                signer.setParameter(scheme.parameters());
            }
            signer.update(data);
            return signer.sign();
        } catch (GeneralSecurityException e) {
            throw failed(s, step, e);
        }
    }

    private static void changedKeys(Session s) throws Fail {
        List<JwsKey> keys = new ArrayList<>();
        for (int count = 0; count < 2; count++) {
            Kit.Pair pair =
                Kit.keyPair(s, CryptographicAlgorithm.EC, 256, RecommendedCurve.P_256, SIGN, VERIFY);
            JwsKey key = Envelopes.step(s, "Read the public key", c -> JwsKey.read(c, pair.publicId(), "ES256"));
            Envelopes.step(s, "Sign", c -> key.sign(c, pair.privateId(), MESSAGE));
            keys.add(key);
        }
        JwsKey before = keys.get(0);
        JwsKey after = keys.get(1);
        Session.ensure(!before.kid().equals(after.kid()), "the two keys have the same kid");
        // Who verifies finds each by its kid, and the same one twice is there once.
        Session.ensure(JwsKey.jwkSet(List.of(before, after, before))
            .equals("{\"keys\":[" + before.jwk() + "," + after.jwk() + "]}"),
            "the set has not the two keys, once each");
    }

    private static void decrypts(Session s, KmipKey key) throws Fail {
        byte[] encrypted = Local.rsaEncrypt(key.publicKey(), HashingAlgorithm.SHA_256, MESSAGE);
        byte[] opened;
        try {
            opened = key.decrypt(encrypted,
                new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
        } catch (KmipException | GeneralSecurityException e) {
            throw failed(s, "Decrypt", e);
        }
        Session.ensure(Arrays.equals(opened, MESSAGE), "Decrypt gave something else than what was encrypted");
    }

    private static void requests(Session s, KmipKey key) throws Fail {
        byte[] toSign = Local.requestToSign(key.publicKey(), s.name());
        byte[] signature = sign(s, "Sign", key, new Scheme("SHA256withECDSA", null), toSign);
        Session.ensure(Local.isSignedRequest(Local.signedRequest(toSign, signature)),
            "the JDK does not accept the request");
    }

    // ---- TLS

    private static void serves(Session s, KmipKey key) throws Fail {
        s.note("the TLS server is of the JDK (JSSE)");
        byte[] der = Local.certificateFor(key.publicKey(), "localhost");
        String answer;
        try {
            X509Certificate certificate = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(der));
            answer = handshake(s, certificate, key);
        } catch (GeneralSecurityException | IOException e) {
            throw failed(s, "the handshake", e);
        }
        Session.ensure(answer.equals(HELLO), () -> "the TLS server says " + answer);
    }

    /** Serves one connection with {@code key}, and connects to it. */
    private static String handshake(Session s, X509Certificate certificate, KmipKey key)
            throws Fail, GeneralSecurityException, IOException {
        SSLContext serving = SSLContext.getInstance("TLS");
        serving.init(new KeyManager[] {key.keyManager(certificate)}, null, null);
        KeyStore trusted = KeyStore.getInstance(KeyStore.getDefaultType());
        trusted.load(null, null);
        trusted.setCertificateEntry("server", certificate);
        TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(trusted);
        SSLContext asking = SSLContext.getInstance("TLS");
        asking.init(null, trust.getTrustManagers(), null);
        InetAddress here = InetAddress.getLoopbackAddress();
        CompletableFuture<IOException> server;
        String answer = null;
        IOException asked = null;
        try (SSLServerSocket listener = (SSLServerSocket) serving.getServerSocketFactory()
                .createServerSocket(0, 1, here)) {
            listener.setEnabledProtocols(new String[] {"TLSv1.3"});
            listener.setSoTimeout(WAIT);
            server = CompletableFuture.supplyAsync(() -> serve(listener));
            try (SSLSocket socket = (SSLSocket) asking.getSocketFactory().createSocket()) {
                socket.connect(listener.getLocalSocketAddress(), WAIT);
                socket.setSoTimeout(WAIT);
                answer = new String(socket.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            } catch (IOException e) {
                asked = e;
            }
        }
        // Why the KMS did not sign is in the error of the server.
        IOException failure = server.join();
        if (failure != null) {
            throw failed(s, "the TLS server", failure);
        }
        if (asked != null) {
            throw asked;
        }
        return answer;
    }

    /** Answers one connection; what failed, or null. */
    private static IOException serve(SSLServerSocket listener) {
        try (SSLSocket connection = (SSLSocket) listener.accept()) {
            connection.setSoTimeout(WAIT);
            connection.getOutputStream().write(Kit.text(HELLO));
            return null;
        } catch (IOException e) {
            return e;
        }
    }
}
