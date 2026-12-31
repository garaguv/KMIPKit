package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.ResultReason;
import java.io.IOException;
import java.nio.file.Files;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;

/** A key wrapped for a cloud (docs/byok.md), by a server that wraps for real. */
class ByokTest {
    private static final String KEK_ID = "https://v.vault.azure.net/keys/kek/1";

    /** The port of a server that wraps as {@code how} says (docs/testing.md). */
    static int server(String how) {
        return Integer.parseInt(TestServer.get().ask("wraps " + how).split(" ")[1]);
    }

    private static byte[] wrappingKey() throws IOException {
        return Files.readAllBytes(TestServer.get().file("wrapping-key.pem"));
    }

    private static String key(Client client) {
        return client.createAesKey(256, KeyPurpose.ENCRYPT).send().uniqueIdentifier().text();
    }

    @Test
    void eachCloudOpensTheKey() throws IOException {
        TestServer test = TestServer.get();
        int port = server("well");
        try (Client client = Client.connect(test.options().port(port))) {
            String key = key(client);
            for (Cloud cloud : Cloud.values()) {
                byte[] wrapped = Byok.wrap(client, key, cloud, wrappingKey(), cloud == Cloud.AZURE ? KEK_ID : null);
                assertEquals("opens yes 1", test.ask("opens " + port + " " + cloud.name().toLowerCase() + " " + key
                    + " " + HexFormat.of().formatHex(wrapped)));
            }
            byte[] wrappingKey = wrappingKey();
            for (Cloud cloud : new Cloud[] {Cloud.AWS, Cloud.AZURE}) {
                KmipException wrong = assertThrows(KmipException.class,
                    () -> Byok.wrap(client, key, cloud, wrappingKey, cloud == Cloud.AWS ? KEK_ID : null));
                assertEquals(ErrorKind.INVALID_ARGUMENT, wrong.kind());
            }
            KmipException noKey = assertThrows(KmipException.class,
                () -> Byok.wrap(client, key, Cloud.GOOGLE, new byte[] {1}));
            assertEquals(ErrorKind.CONFIGURATION, noKey.kind());
        }
    }

    @Test
    void aKmsThatDoesNotWrapIsAnErrorThatSaysWhatItLacks() throws IOException {
        refused("only-with-aes", ErrorKind.SERVER, "RSA public key");
        refused("in-clear", ErrorKind.INVALID_RESPONSE, "the key is not given");
    }

    private static void refused(String how, ErrorKind kind, String hint) throws IOException {
        int port = server(how);
        byte[] wrappingKey = wrappingKey();
        try (Client client = Client.connect(TestServer.get().options().port(port))) {
            String key = key(client);
            KmipException error = assertThrows(KmipException.class,
                () -> Byok.wrap(client, key, Cloud.AWS, wrappingKey));
            assertEquals(kind, error.kind());
            assertTrue(error.hint().contains(hint), error.hint());
            if (kind == ErrorKind.SERVER) {
                assertEquals(ResultReason.CRYPTOGRAPHIC_FAILURE, error.resultReason());
            }
        }
    }
}
