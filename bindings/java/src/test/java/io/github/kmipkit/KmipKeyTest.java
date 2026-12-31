package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.CryptographicAlgorithm;
import java.io.ByteArrayOutputStream;
import java.io.NotSerializableException;
import java.io.ObjectOutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.cert.X509Certificate;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.stream.IntStream;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.ShortBufferException;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedKeyManager;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.DigestInfo;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DefaultDigestAlgorithmIdentifierFinder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/** The keys of the KMS as Java wants one (docs/platform-keys.md), verified by the providers of Java. */
class KmipKeyTest {
    private static Pool pool;

    @BeforeAll
    static void open() {
        Security.addProvider(new KmipProvider());
        TestServer server = TestServer.get();
        pool = Pool.open(server.options().port(Integer.parseInt(server.ask("signing").split(" ")[1])), 4);
    }

    @AfterAll
    static void close() {
        pool.close();
        Security.removeProvider("KMIPKit");
    }

    private static KmipKey key(int algorithm, int length) {
        try (Client client = pool.acquire()) {
            String[] pair = JwsKeyTest.pair(client, algorithm, length);
            KmipKey key = KmipKey.read(pool, pair[0], pair[1]);
            assertEquals(Id.of(pair[0]), key.privateKeyId());
            return key;
        }
    }

    private static PSSParameterSpec pss(int bits) {
        return new PSSParameterSpec("SHA-" + bits, "MGF1", new MGF1ParameterSpec("SHA-" + bits), bits / 8, 1);
    }

    /** What the KMS signs is right for the provider of Java, and of nothing else. */
    private static void signs(KmipKey key, String algorithm, PSSParameterSpec pss) throws Exception {
        for (byte[] message : List.of(new byte[0], "a message".getBytes(), new byte[(1 << 20) + 1])) {
            if (algorithm.startsWith("Ed") && message.length > 1 << 20) {
                continue; // No hash of it can be sent.
            }
            Signature signer = Signature.getInstance(algorithm);
            signer.initSign(key.privateKey());
            if (pss != null) {
                signer.setParameter(pss);
            }
            signer.update(message);
            byte[] signature = signer.sign();
            assertEquals("KMIPKit", signer.getProvider().getName());
            Signature verifier = Signature.getInstance(algorithm);
            verifier.initVerify(key.publicKey());
            if (pss != null) {
                verifier.setParameter(pss);
            }
            verifier.update(message);
            assertTrue(verifier.verify(signature), algorithm);
        }
    }

    @Test
    void javaVerifiesEveryAlgorithm() throws Exception {
        KmipKey rsa = key(CryptographicAlgorithm.RSA, 2048);
        List<KmipKey> curves = List.of(key(CryptographicAlgorithm.EC, 256), key(CryptographicAlgorithm.EC, 384),
            key(CryptographicAlgorithm.EC, 521));
        for (int bits : new int[] {256, 384, 512}) {
            signs(rsa, "SHA" + bits + "withRSA", null);
            signs(rsa, "RSASSA-PSS", pss(bits));
            for (KmipKey curve : curves) {
                signs(curve, "SHA" + bits + "withECDSA", null);
            }
        }
        KmipKey ed25519 = key(CryptographicAlgorithm.ED25519, 0);
        signs(ed25519, "Ed25519", null);
        signs(ed25519, "EdDSA", null);
    }

    /** Signs {@code given}, a message or its digest, with the KMS. */
    private static byte[] sign(KmipKey key, String algorithm, PSSParameterSpec pss, byte[] given) throws Exception {
        Signature signer = Signature.getInstance(algorithm);
        signer.initSign(key.privateKey());
        if (pss != null) {
            signer.setParameter(pss);
        }
        signer.update(given);
        byte[] signature = signer.sign();
        assertEquals("KMIPKit", signer.getProvider().getName());
        return signature;
    }

    private static boolean verifies(KmipKey key, String algorithm, PSSParameterSpec pss, byte[] given,
        byte[] signature) throws Exception {
        Signature verifier = Signature.getInstance(algorithm);
        verifier.initVerify(key.publicKey());
        if (pss != null) {
            verifier.setParameter(pss);
        }
        verifier.update(given);
        return verifier.verify(signature);
    }

    @Test
    void aDigestIsSignedAndEcdsaIsAlsoRAndS() throws Exception {
        KmipKey rsa = key(CryptographicAlgorithm.RSA, 2048);
        List<KmipKey> curves = List.of(key(CryptographicAlgorithm.EC, 256), key(CryptographicAlgorithm.EC, 384),
            key(CryptographicAlgorithm.EC, 521));
        for (int bits : new int[] {256, 384, 512}) {
            String hash = "SHA" + bits;
            byte[] message = "a message".getBytes();
            byte[] digest = MessageDigest.getInstance("SHA-" + bits).digest(message);
            // As the JDK has NONEwithRSA: what is padded, which is the DigestInfo.
            byte[] info = new DigestInfo(new AlgorithmIdentifier(
                new DefaultDigestAlgorithmIdentifierFinder().find("SHA-" + bits).getAlgorithm(), DERNull.INSTANCE),
                digest).getEncoded();
            byte[] signature = sign(rsa, "NONEwithRSA", null, info);
            assertTrue(verifies(rsa, hash + "withRSA", null, message, signature));
            assertTrue(verifies(rsa, "NONEwithRSA", null, info, signature));
            signature = sign(rsa, "NONEwithRSAandMGF1", pss(bits), digest);
            assertTrue(verifies(rsa, "RSASSA-PSS", pss(bits), message, signature));
            for (KmipKey curve : curves) {
                signature = sign(curve, "NONEwithECDSA", null, digest);
                assertTrue(verifies(curve, hash + "withECDSA", null, message, signature));
                signature = sign(curve, "NONEwithECDSAinP1363Format", null, digest);
                assertTrue(verifies(curve, hash + "withECDSAinP1363Format", null, message, signature));
            }
        }
        // R and S are short once in 128 times or so.
        for (KmipKey curve : curves) {
            for (byte number = 0; number < 100; number++) {
                byte[] message = {number};
                byte[] signature = sign(curve, "SHA256withECDSAinP1363Format", null, message);
                assertTrue(verifies(curve, "SHA256withECDSAinP1363Format", null, message, signature));
            }
        }
        // What is not a digest of one of the three hashes.
        for (int size : new int[] {0, 20, 32, 51}) {
            assertThrows(SignatureException.class, () -> sign(rsa, "NONEwithRSA", null, new byte[size]));
        }
        assertThrows(SignatureException.class, () -> sign(rsa, "NONEwithRSAandMGF1", pss(256), new byte[48]));
        assertThrows(SignatureException.class, () -> sign(curves.get(0), "NONEwithECDSA", null, new byte[20]));
    }

    /** As TLS needs it, which makes of a SignatureException the alert of the handshake. */
    @Test
    void aClosedPoolIsASignatureException() throws Exception {
        KmipKey key;
        TestServer server = TestServer.get();
        try (Pool closed = Pool.open(
                server.options().port(Integer.parseInt(server.ask("signing").split(" ")[1])), 2);
             Client client = closed.acquire()) {
            String[] pair = JwsKeyTest.pair(client, CryptographicAlgorithm.EC, 256);
            key = KmipKey.read(closed, pair[0], pair[1]);
        }
        SignatureException failed = assertThrows(SignatureException.class,
            () -> sign(key, "SHA256withECDSA", null, new byte[] {1}));
        assertEquals("the pool is closed", failed.getMessage());
    }

    @Test
    void theKeyHasNoMaterialAndTheOthersGoOnAsBefore() throws Exception {
        KmipKey key = key(CryptographicAlgorithm.RSA, 2048);
        PrivateKey remote = key.privateKey();
        assertNull(remote.getEncoded());
        assertNull(remote.getFormat());
        assertEquals("RSA private key of the KMS", remote.toString());
        assertThrows(NotSerializableException.class,
            () -> new ObjectOutputStream(new ByteArrayOutputStream()).writeObject(remote));
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(KeyPairGenerator.getInstance("RSA").generateKeyPair().getPrivate());
        assertEquals("SunRsaSign", signature.getProvider().getName());
        signature = Signature.getInstance("SHA256withRSA");
        signature.initVerify(key.publicKey());
        assertEquals("SunRsaSign", signature.getProvider().getName());
    }

    @Test
    void whatWouldNotVerifyIsRefused() throws Exception {
        KmipKey rsa = key(CryptographicAlgorithm.RSA, 2048);
        Signature signer = Signature.getInstance("RSASSA-PSS", "KMIPKit");
        signer.initSign(rsa.privateKey());
        assertThrows(SignatureException.class, signer::sign, "without parameters");
        for (PSSParameterSpec refused : List.of(
            new PSSParameterSpec("SHA-1", "MGF1", MGF1ParameterSpec.SHA1, 20, 1),
            new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, 32, 1),
            new PSSParameterSpec("SHA-256", "MGF2", MGF1ParameterSpec.SHA256, 32, 1),
            new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 20, 1))) {
            assertThrows(InvalidAlgorithmParameterException.class, () -> signer.setParameter(refused));
        }
        assertThrows(InvalidAlgorithmParameterException.class,
            () -> Signature.getInstance("SHA384withRSAandMGF1", "KMIPKit").setParameter(pss(256)));
        assertThrows(InvalidKeyException.class,
            () -> Signature.getInstance("SHA256withECDSA", "KMIPKit").initSign(rsa.privateKey()));
        assertThrows(InvalidKeyException.class,
            () -> Signature.getInstance("SHA256withRSA", "KMIPKit").initVerify(rsa.publicKey()));

        try (Client client = pool.acquire()) {
            String[] pair = JwsKeyTest.pair(client, CryptographicAlgorithm.EC, 256);
            String[] other = JwsKeyTest.pair(client, CryptographicAlgorithm.EC, 256);
            KmipException error = assertThrows(KmipException.class, () -> KmipKey.read(pool, pair[0], pair[0]));
            assertEquals(ErrorKind.CONFIGURATION, error.kind());
            // The key of another pair: the KMS signs, and it is not right.
            Signature wrong = Signature.getInstance("SHA256withECDSA");
            wrong.initSign(KmipKey.read(pool, other[0], pair[1]).privateKey());
            wrong.update(new byte[] {1});
            SignatureException failed = assertThrows(SignatureException.class, wrong::sign);
            assertEquals(ErrorKind.INVALID_RESPONSE, assertInstanceOf(KmipException.class, failed.getCause()).kind());
        }
    }

    private static OAEPParameterSpec oaep(String hash, String mask) {
        return new OAEPParameterSpec(hash, "MGF1", new MGF1ParameterSpec(mask), PSource.PSpecified.DEFAULT);
    }

    /** The JDK encrypts with the public key, and the KMS decrypts, by the same name and parameters. */
    @Test
    void anRsaKeyDecryptsWithOaep() throws Exception {
        KmipKey rsa = key(CryptographicAlgorithm.RSA, 2048);
        byte[] plain = "a data key".getBytes();
        for (String hash : List.of("SHA-1", "SHA-256", "SHA-384", "SHA-512")) {
            for (String padding : List.of("OAEPPadding", "OAEPWith" + hash + "AndMGF1Padding")) {
                // Without parameters, those of the name.
                for (OAEPParameterSpec parameters : new OAEPParameterSpec[] {null, oaep(hash, hash)}) {
                    Cipher encrypter = Cipher.getInstance("RSA/ECB/" + padding);
                    encrypter.init(Cipher.ENCRYPT_MODE, rsa.publicKey(), parameters);
                    assertEquals("SunJCE", encrypter.getProvider().getName());
                    byte[] sealed = encrypter.doFinal(plain);
                    Cipher decrypter = Cipher.getInstance("RSA/ECB/" + padding);
                    decrypter.init(Cipher.DECRYPT_MODE, rsa.privateKey(), encrypter.getParameters());
                    assertEquals("KMIPKit", decrypter.getProvider().getName());
                    decrypter.update(sealed, 0, 100);
                    assertArrayEquals(plain, decrypter.doFinal(sealed, 100, 156));
                    decrypter.init(Cipher.DECRYPT_MODE, rsa.privateKey(), parameters);
                    byte[] output = new byte[256];
                    assertEquals(plain.length, decrypter.doFinal(sealed, 0, 256, output, 0));
                    assertArrayEquals(plain, java.util.Arrays.copyOf(output, plain.length));
                    assertThrows(ShortBufferException.class, () -> decrypter.doFinal(sealed, 0, 256, plain, 0));
                    if (parameters != null) {
                        assertArrayEquals(plain, rsa.decrypt(sealed, parameters));
                    }
                }
            }
        }
        // What was encrypted may be nothing: no bytes, and not null.
        OAEPParameterSpec sha256 = oaep("SHA-256", "SHA-256");
        Cipher sealer = Cipher.getInstance("RSA/ECB/OAEPPadding");
        sealer.init(Cipher.ENCRYPT_MODE, rsa.publicKey(), sha256);
        byte[] nothing = sealer.doFinal(new byte[0]);
        assertArrayEquals(new byte[0], rsa.decrypt(nothing, sha256));
        Cipher opener = Cipher.getInstance("RSA/ECB/OAEPPadding", "KMIPKit");
        opener.init(Cipher.DECRYPT_MODE, rsa.privateKey(), sha256);
        assertEquals(0, opener.doFinal(nothing, 0, 256, new byte[256], 0));
        Cipher wrapper = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        wrapper.init(Cipher.WRAP_MODE, rsa.publicKey());
        SecretKeySpec secret = new SecretKeySpec(new byte[32], "AES");
        byte[] wrapped = wrapper.wrap(secret);
        Cipher unwrapper = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        unwrapper.init(Cipher.UNWRAP_MODE, rsa.privateKey());
        assertEquals(secret, unwrapper.unwrap(wrapped, "AES", Cipher.SECRET_KEY));
        assertThrows(InvalidKeyException.class, () -> unwrapper.unwrap(wrapped, "RSA", Cipher.PRIVATE_KEY));
        assertThrows(InvalidKeyException.class, () -> unwrapper.unwrap(new byte[256], "AES", Cipher.SECRET_KEY));
    }

    @Test
    void whatOaepDoesNotDecryptIsRefused() throws Exception {
        KmipKey rsa = key(CryptographicAlgorithm.RSA, 2048);
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPPadding", "KMIPKit");
        assertThrows(InvalidKeyException.class, () -> cipher.init(Cipher.ENCRYPT_MODE, rsa.privateKey()));
        assertThrows(InvalidKeyException.class, () -> cipher.init(Cipher.DECRYPT_MODE, rsa.publicKey()));
        // What the JVM asks with a limited policy, before the key is looked at.
        assertThrows(InvalidKeyException.class,
            () -> new OaepCipher("SHA-256").engineGetKeySize(new SecretKeySpec(new byte[32], "AES")));
        for (OAEPParameterSpec refused : List.of(oaep("SHA-224", "SHA-1"), oaep("SHA-256", "MD5"),
            new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256,
                new PSource.PSpecified(new byte[] {1})),
            new OAEPParameterSpec("SHA-256", "MGF2", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT))) {
            assertThrows(InvalidAlgorithmParameterException.class,
                () -> cipher.init(Cipher.DECRYPT_MODE, rsa.privateKey(), refused));
            assertThrows(InvalidAlgorithmParameterException.class, () -> rsa.decrypt(new byte[256], refused));
        }
        cipher.init(Cipher.DECRYPT_MODE, rsa.privateKey());
        assertThrows(IllegalBlockSizeException.class, () -> cipher.doFinal(new byte[255]));
        assertThrows(IllegalBlockSizeException.class, () -> cipher.doFinal(new byte[1 << 20]));
        BadPaddingException failed = assertThrows(BadPaddingException.class, () -> cipher.doFinal(new byte[256]));
        assertEquals(ErrorKind.SERVER, assertInstanceOf(KmipException.class, failed.getCause()).kind());
        KmipException error = assertThrows(KmipException.class,
            () -> key(CryptographicAlgorithm.EC, 256).decrypt(new byte[256], oaep("SHA-256", "SHA-256")));
        assertEquals(ErrorKind.CONFIGURATION, error.kind());
    }

    @Test
    void theNamesOfPssAreTakenInAnyCase() throws Exception {
        KmipKey rsa = key(CryptographicAlgorithm.RSA, 2048);
        byte[] message = {1, 2, 3};
        byte[] signature = sign(rsa, "RSASSA-PSS",
            new PSSParameterSpec("sha-256", "mgf1", new MGF1ParameterSpec("Sha-256"), 32, 1), message);
        assertTrue(verifies(rsa, "RSASSA-PSS", pss(256), message, signature));
    }

    /** More than the heap of the tests has, given in parts, and then a short one with the same object. */
    @Test
    void aLongMessageIsNotKept() throws Exception {
        KmipKey rsa = key(CryptographicAlgorithm.RSA, 2048);
        Signature signer = Signature.getInstance("RSASSA-PSS");
        signer.initSign(rsa.privateKey());
        signer.setParameter(pss(256));
        Signature verifier = Signature.getInstance("RSASSA-PSS");
        verifier.initVerify(rsa.publicKey());
        verifier.setParameter(pss(256));
        byte[] part = new byte[(16 << 20) + 1];
        for (int times : new int[] {40, 0}) {
            signer.update((byte) 1);
            verifier.update((byte) 1);
            for (int time = 0; time < times; time++) {
                signer.update(part);
                verifier.update(part);
            }
            if (times > 0) {
                assertThrows(InvalidAlgorithmParameterException.class, () -> signer.setParameter(pss(384)));
            }
            assertTrue(verifier.verify(signer.sign()));
        }
    }

    @Test
    void aKeyManagerWithoutATypeHasNoKey() throws Exception {
        KmipKey key = key(CryptographicAlgorithm.EC, 256);
        X509Certificate own = certificate(key, "SHA256withECDSA");
        X509ExtendedKeyManager manager = key.keyManager(own);
        assertNull(manager.chooseClientAlias(null, null, null));
        assertNull(manager.chooseClientAlias(new String[] {null, "RSA"}, null, null));
        assertNull(manager.chooseServerAlias(null, null, null));
        assertNull(manager.getServerAliases(null, null));
        assertEquals("kmipkit", manager.chooseServerAlias("EC", null, null));
        assertThrows(NullPointerException.class, () -> key.keyManager((X509Certificate[]) null));
        assertThrows(NullPointerException.class, () -> key.keyManager(own, null));
    }

    private static X509Certificate certificate(KmipKey key, String algorithm) throws Exception {
        X500Name name = new X500Name("CN=localhost");
        Date now = Date.from(Instant.now());
        return new JcaX509CertificateConverter().getCertificate(
            new JcaX509v3CertificateBuilder(name, BigInteger.ONE, new Date(now.getTime() - 3_600_000),
                new Date(now.getTime() + 3_600_000), name, key.publicKey())
                .build(new JcaContentSignerBuilder(algorithm).build(key.privateKey())));
    }

    private static SSLContext context(KmipKey own, X509Certificate certificate, X509Certificate trusted)
        throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setCertificateEntry("peer", trusted);
        TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(store);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(new KeyManager[] {own.keyManager(certificate)}, trust.getTrustManagers(), null);
        return context;
    }

    /** A handshake in which both sides sign with a key of the KMS. */
    private static void handshake(KmipKey server, String serverSigns, KmipKey client, String clientSigns,
        String version) throws Exception {
        X509Certificate serverCertificate = certificate(server, serverSigns);
        X509Certificate clientCertificate = certificate(client, clientSigns);
        try (SSLServerSocket listener = (SSLServerSocket) context(server, serverCertificate, clientCertificate)
                .getServerSocketFactory().createServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            listener.setNeedClientAuth(true);
            CompletableFuture<Object> served = CompletableFuture.supplyAsync(() -> {
                try (SSLSocket socket = (SSLSocket) listener.accept()) {
                    socket.getOutputStream().write(7);
                    return socket.getSession().getPeerCertificates()[0];
                } catch (Exception error) {
                    return error;
                }
            });
            try (SSLSocket socket = (SSLSocket) context(client, clientCertificate, serverCertificate)
                    .getSocketFactory().createSocket(InetAddress.getLoopbackAddress(), listener.getLocalPort())) {
                socket.setEnabledProtocols(new String[] {version});
                assertEquals(7, socket.getInputStream().read());
                assertEquals(version, socket.getSession().getProtocol());
                assertArrayEquals(new Object[] {serverCertificate}, socket.getSession().getPeerCertificates());
            }
            assertEquals(clientCertificate, served.get());
        }
    }

    @Test
    void tlsSignsWithTheKmsOnBothSides() throws Exception {
        KmipKey ec = key(CryptographicAlgorithm.EC, 256);
        KmipKey rsa = key(CryptographicAlgorithm.RSA, 2048);
        KmipKey ed25519 = key(CryptographicAlgorithm.ED25519, 0);
        for (String version : List.of("TLSv1.3", "TLSv1.2")) {
            handshake(ec, "SHA256withECDSA", rsa, "SHA256withRSA", version);
            handshake(rsa, "SHA256withRSA", ec, "SHA256withECDSA", version);
            handshake(ed25519, "Ed25519", ed25519, "Ed25519", version);
        }
        assertThrows(IllegalArgumentException.class, () -> ec.keyManager(certificate(rsa, "SHA256withRSA")));
    }

    @Test
    void aCertificateRequestIsSignedByTheKms() throws Exception {
        KmipKey key = key(CryptographicAlgorithm.RSA, 2048);
        for (String algorithm : List.of("SHA256withRSA", "SHA256withRSAandMGF1")) {
            PKCS10CertificationRequest request = new JcaPKCS10CertificationRequestBuilder(
                new X500Name("CN=web.example.com"), key.publicKey())
                .build(new JcaContentSignerBuilder(algorithm).build(key.privateKey()));
            assertTrue(request.isSignatureValid(new JcaContentVerifierProviderBuilder()
                .setProvider(new BouncyCastleProvider()).build(key.publicKey())));
        }
    }

    @Test
    void manyThreadsSignWithOneKey() {
        KmipKey key = key(CryptographicAlgorithm.EC, 256);
        IntStream.range(0, 40).parallel().forEach(number -> {
            try {
                signs(key, "SHA256withECDSA", null);
            } catch (Exception error) {
                throw new AssertionError(error);
            }
        });
    }
}
