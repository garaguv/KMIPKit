package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.RevocationReasonCode;
import io.github.kmipkit.spec.Tag;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Base64;
import java.util.List;
import org.jose4j.jwk.JsonWebKeySet;
import org.jose4j.jwk.PublicJsonWebKey;
import org.jose4j.jws.JsonWebSignature;
import org.jose4j.lang.JoseException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/** Signing tokens (docs/jwt.md), verified by jose4j from the JWK Set alone. */
class JwsKeyTest {
    private static Client client() {
        TestServer server = TestServer.get();
        return Client.connect(server.options().port(Integer.parseInt(server.ask("signing").split(" ")[1])));
    }

    /** An Active pair: its private and its public key. */
    static String[] pair(Client client, int algorithm, int length) {
        Attributes common = new Attributes().addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm);
        if (length > 0) {
            common.addInteger(Tag.CRYPTOGRAPHIC_LENGTH, length);
        }
        CreateKeyPairResponse pair = client.createKeyPair(new CreateKeyPairRequest().commonAttributes(common)
            .privateKeyAttributes(new Attributes().addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK,
                CryptographicUsageMask.SIGN | CryptographicUsageMask.DECRYPT))
            .publicKeyAttributes(new Attributes().addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.VERIFY)));
        client.activate(pair.privateKeyUniqueIdentifier()).send();
        return new String[] {pair.privateKeyUniqueIdentifier().text(), pair.publicKeyUniqueIdentifier().text()};
    }

    private static String base64url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String token(Client client, JwsKey key, String privateKey) {
        String header = "{\"alg\":\"" + key.algorithm() + "\",\"kid\":\"" + key.kid() + "\"}";
        String input = base64url(header.getBytes(StandardCharsets.UTF_8)) + "."
            + base64url("{\"sub\":\"ana\"}".getBytes(StandardCharsets.UTF_8));
        return input + "." + base64url(key.sign(client, privateKey, input.getBytes(StandardCharsets.US_ASCII)));
    }

    /** What a receiver does: the key of the kid of the token, with the algorithm that key says. */
    private static boolean verified(String jwks, String token) throws JoseException {
        JsonWebSignature signature = new JsonWebSignature();
        signature.setCompactSerialization(token);
        PublicJsonWebKey key = (PublicJsonWebKey) new JsonWebKeySet(jwks)
            .findJsonWebKey(signature.getKeyIdHeaderValue(), null, "sig", null);
        assertEquals(key.getAlgorithm(), signature.getAlgorithmHeaderValue());
        signature.setKey(key.getPublicKey());
        return signature.verifySignature();
    }

    private static void signs(Client client, String[] pair, String asked, String algorithm) throws JoseException {
        JwsKey key = JwsKey.read(client, pair[1], asked);
        assertEquals(algorithm, key.algorithm());
        String jwks = JwsKey.jwkSet(List.of(key, key));
        assertEquals("{\"keys\":[" + key.jwk() + "]}", jwks);
        String token = token(client, key, pair[0]);
        assertTrue(verified(jwks, token), () -> algorithm + ": " + token);
        String[] parts = token.split("\\.");
        String forged = parts[0] + "." + base64url("{\"sub\":\"eva\"}".getBytes(StandardCharsets.UTF_8)) + "." + parts[2];
        assertFalse(verified(jwks, forged), algorithm);
    }

    private static String register(Client client, Item object, int use) {
        int type = object.tag() == Tag.PUBLIC_KEY ? ObjectType.PUBLIC_KEY : ObjectType.PRIVATE_KEY;
        String identifier = client.register(new RegisterRequest().objectType(type).object(object)
            .attributes(new Attributes().addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, use))).uniqueIdentifier().text();
        client.activate(identifier).send();
        return identifier;
    }

    @Test
    void commonKeyErrorAfterTheServerWasAsked() {
        byte[] data = "data".getBytes(StandardCharsets.UTF_8);
        String tooLong = "a".repeat(1025);
        try (Client client = client()) {
            Id key = client.createAesKey(256)
                .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT).send().uniqueIdentifier();
            client.activate(key).send();
            KmipException read = assertThrows(KmipException.class, () -> JwsKey.read(client, key));
            KmipException wrapped = assertThrows(KmipException.class,
                () -> Byok.wrap(client, key, Cloud.AWS, "none".getBytes(StandardCharsets.UTF_8), null));
            assertEquals(ErrorKind.CONFIGURATION, read.kind());
            assertEquals(ErrorKind.CONFIGURATION, wrapped.kind());
            assertFalse(read.nothingWasSent(), read.toString());
            assertFalse(wrapped.nothingWasSent(), wrapped.toString());
            try (Envelope envelope = new Envelope(key); Envelope none = new Envelope(tooLong)) {
                byte[] sealed = envelope.seal(client, data, new byte[0]);
                KmipException rewrapped = assertThrows(KmipException.class,
                    () -> envelope.rewrap(client, sealed, tooLong));
                KmipException unsealed = assertThrows(KmipException.class,
                    () -> none.seal(client, data, new byte[0]));
                assertEquals(ErrorKind.CONFIGURATION, rewrapped.kind());
                assertEquals(ErrorKind.CONFIGURATION, unsealed.kind());
                assertFalse(rewrapped.nothingWasSent(), rewrapped.toString());
                assertFalse(unsealed.nothingWasSent(), unsealed.toString());
            }
        }
    }

    @Test
    void commonLaterRequestRefused() {
        try (Client client = client()) {
            Id key = client.createAesKey(256)
                .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT).send().uniqueIdentifier();
            client.activate(key).send();
            try (Envelope envelope = new Envelope(key)) {
                byte[] sealed = envelope.seal(client, "data".getBytes(StandardCharsets.UTF_8), new byte[0]);
                client.setRequestHook(message -> {
                    int asked = message.find(Tag.OPERATION).enumerationValue();
                    return asked == Operation.DESTROY || asked == Operation.ENCRYPT
                        ? Verdict.refuse("not now") : Verdict.send();
                });
                Item reason = Structures.revocationReason(RevocationReasonCode.SUPERSEDED);
                refusedNow(false, () -> envelope.rewrap(client, sealed, key));
                refusedNow(false, () -> client.retire(key, reason).send());
                refusedNow(true, () -> client.destroy(key).send());
            }
        }
    }

    private static void refusedNow(boolean nothingWasSent, Executable call) {
        KmipException refused = assertThrows(KmipException.class, call);
        assertEquals(ErrorKind.REFUSED, refused.kind());
        assertTrue(refused.getMessage().contains("not now"), refused.toString());
        assertEquals(nothingWasSent, refused.nothingWasSent(), refused.toString());
    }

    @Test
    void commonJwtVectors() throws IOException {
        int signed = 0;
        try (Client client = client()) {
            for (String line : Files.readAllLines(TestServer.repository().resolve("docs/jwt/vectors.txt"))) {
                String[] words = line.split(" ");
                if (line.isEmpty() || line.startsWith("#") || words[3].equals("-")) {
                    continue;
                }
                int kind = words[1].startsWith("RS") ? CryptographicAlgorithm.RSA
                    : words[1].startsWith("ES") ? CryptographicAlgorithm.ECDSA : CryptographicAlgorithm.ED25519;
                JwsKey key = JwsKey.read(client, register(client, Structures.publicKey(
                    Structures.keyBlock(KeyFormatType.X_509, Cases.unhex(words[4]), kind, 256)),
                    CryptographicUsageMask.VERIFY));
                assertEquals(words[1] + " " + words[2], key.algorithm() + " " + key.kid());
                String own = register(client, Structures.privateKey(
                    Structures.keyBlock(KeyFormatType.PKCS_8, Cases.unhex(words[3]), kind, 256)),
                    CryptographicUsageMask.SIGN);
                String made = base64url(key.sign(client, own, words[5].getBytes(StandardCharsets.US_ASCII)));
                // ECDSA signs with a random number.
                assertEquals(!words[1].startsWith("ES"), made.equals(words[6]), line);
                signed++;
            }
        }
        assertEquals(4, signed);
    }

    @Test
    void anotherLibraryVerifiesEveryAlgorithm() throws JoseException {
        try (Client client = client()) {
            signs(client, pair(client, CryptographicAlgorithm.EC, 256), null, "ES256");
            signs(client, pair(client, CryptographicAlgorithm.EC, 384), null, "ES384");
            signs(client, pair(client, CryptographicAlgorithm.EC, 521), null, "ES512");
            signs(client, pair(client, CryptographicAlgorithm.ED25519, 0), null, "EdDSA");
            signs(client, pair(client, CryptographicAlgorithm.ED448, 0), "EdDSA", "EdDSA");
            String[] rsa = pair(client, CryptographicAlgorithm.RSA, 2048);
            signs(client, rsa, null, "RS256");
            for (String algorithm : List.of("RS256", "RS384", "RS512", "PS256", "PS384", "PS512")) {
                signs(client, rsa, algorithm, algorithm);
            }
        }
    }

    @Test
    void whatWouldNotVerifyIsRefused() {
        try (Client client = client()) {
            String[] pair = pair(client, CryptographicAlgorithm.EC, 256);
            String[] other = pair(client, CryptographicAlgorithm.EC, 256);
            String[] weak = pair(client, CryptographicAlgorithm.RSA, 1024);
            KmipException error = assertThrows(KmipException.class, () -> JwsKey.read(client, pair[0]));
            assertEquals(ErrorKind.CONFIGURATION, error.kind());
            assertTrue(error.getMessage().contains("Private Key"), error.getMessage());
            for (String[] refused : List.of(new String[] {weak[1], null}, new String[] {pair[1], "HS256"})) {
                error = assertThrows(KmipException.class, () -> JwsKey.read(client, refused[0], refused[1]));
                assertEquals(ErrorKind.CONFIGURATION, error.kind());
            }
            JwsKey key = JwsKey.read(client, pair[1]);
            error = assertThrows(KmipException.class, () -> key.sign(client, other[0], new byte[] {1}));
            assertEquals(ErrorKind.INVALID_RESPONSE, error.kind());
        }
        assertEquals("{\"keys\":[]}", JwsKey.jwkSet(List.of()));
    }

    /** A server of KMIP 3.0 that names its objects by references, and takes nothing else back. */
    @Test
    void aReferenceTheServerGaveIsTakenBack() throws Exception {
        TestServer server = TestServer.get();
        ClientOptions options = server.options().port(Integer.parseInt(server.ask("references").split(" ")[1]))
            .versions(KmipVersion.V3_0);
        Item reason = Structures.revocationReason(RevocationReasonCode.CESSATION_OF_OPERATION);
        try (Pool pool = Pool.open(options, 1); AsyncPool async = AsyncPool.open(options, 1)) {
            CreateKeyPairResponse pair;
            Id key;
            try (Client client = pool.acquire()) {
                pair = client.createKeyPair(CryptographicAlgorithm.EC, 256)
                    .usage(CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY).send();
                assertEquals(IdKind.REFERENCE, pair.privateKeyUniqueIdentifier().kind());
                client.activate(pair.privateKeyUniqueIdentifier()).send();
                key = client.createAesKey(256)
                    .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT).send().uniqueIdentifier();
                client.activate(key).send();
                JwsKey.read(client, pair.publicKeyUniqueIdentifier())
                    .sign(client, pair.privateKeyUniqueIdentifier(), new byte[] {1});
                try (Envelope envelope = new Envelope(key)) {
                    assertEquals(key, envelope.key());
                    byte[] sealed = envelope.seal(client, new byte[] {1}, null);
                    assertEquals(1, envelope.accept(key).open(client, envelope.rewrap(client, sealed, key), null)[0]);
                }
            }
            KmipKey signing = KmipKey.read(pool, pair.privateKeyUniqueIdentifier(), pair.publicKeyUniqueIdentifier());
            assertEquals(pair.privateKeyUniqueIdentifier(), signing.privateKeyId());
            try (Client client = pool.acquire()) {
                assertEquals(key, client.retire(key, reason).send().uniqueIdentifier());
            }
            assertEquals(pair.privateKeyUniqueIdentifier(),
                async.retire(pair.privateKeyUniqueIdentifier(), reason).send().get().uniqueIdentifier());
        }
    }
}
