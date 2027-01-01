package io.github.kmipkit;

import static io.github.kmipkit.Cases.rows;
import static io.github.kmipkit.Cases.unhex;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Tag;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

/** The common tests ({@link CommonCasesTest}) of an AES key that two sides have from a KEM. */
class CommonKemTest {
    private static final CryptographicParameters GCM = new CryptographicParameters()
        .cryptographicAlgorithm(CryptographicAlgorithm.AES).blockCipherMode(BlockCipherMode.GCM).tagLength(16);
    private static final byte[] IV = {7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7};
    private static final byte[] ORDER = "an order".getBytes(StandardCharsets.UTF_8);

    private static int script(String script) {
        return Integer.parseInt(TestServer.get().ask("script " + script).substring("script ".length()));
    }

    private static ClientOptions to(int port, String script) {
        return TestServer.get().options().port(port)
            .version(script.startsWith("KEM") ? KmipVersion.V3_0 : KmipVersion.V2_1);
    }

    private static int sent(int port, String operation) {
        return Integer.parseInt(TestServer.get().ask("sent " + port + " " + operation).substring("sent ".length()));
    }

    /** An ML-KEM pair, active. */
    private static CreateKeyPairResponse pair(Client client) {
        CreateKeyPairResponse pair = client.send(new CreateKeyPairRequest()
            .commonAttributes(new Attributes()
                .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.ML_KEM_768))
            .privateKeyAttributes(new Attributes()
                .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.KEY_AGREEMENT))
            .publicKeyAttributes(new Attributes()
                .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.KEY_AGREEMENT)));
        client.activate(pair.publicKeyUniqueIdentifier()).send();
        client.activate(pair.privateKeyUniqueIdentifier()).send();
        return pair;
    }

    private static void talk(Client client, SharedKey sent, SharedKey got) {
        assertTrue(sent.left().isEmpty() && got.left().isEmpty());
        assertEquals(0, got.encapsulated().length);
        assertNotEquals(sent.key(), got.key());
        EncryptResponse said = client.send(new EncryptRequest().uniqueIdentifier(sent.key())
            .cryptographicParameters(GCM).ivCounterNonce(IV).data(ORDER));
        DecryptResponse heard = client.send(new DecryptRequest().uniqueIdentifier(got.key())
            .cryptographicParameters(GCM).ivCounterNonce(IV).data(said.data())
            .authenticatedEncryptionTag(said.authenticatedEncryptionTag()));
        assertArrayEquals(ORDER, heard.data());
    }

    @Test
    void commonKemKeyTheSameOnBothSides() {
        for (String[] row : rows("kem_key_the_same_on_both_sides")) {
            int port = script(row[0]);
            int bits = Integer.parseInt(row[1]);
            byte[] information = unhex(row[2]);
            try (Client client = Client.connect(to(port, row[0]));
                 AsyncPool pool = AsyncPool.open(to(port, row[0]), 1)) {
                CreateKeyPairResponse pair = pair(client);
                Id open = pair.publicKeyUniqueIdentifier();
                Id secret = pair.privateKeyUniqueIdentifier();
                SharedKey sent = client.encapsulateAesKey(open, bits, information).send();
                assertEquals(open, sent.kemKey());
                talk(client, sent, client.decapsulateAesKey(secret, sent.encapsulated(), bits, information).send());
                assertEquals(2, sent(port, "Destroy"));
                sent = pool.encapsulateAesKey(open, bits, information).send().join();
                talk(client, sent,
                    pool.decapsulateAesKey(secret, sent.encapsulated(), bits, information).send().join());
                assertEquals(4, sent(port, "Destroy"));
            }
        }
    }

    @Test
    void commonKemKeyOfFixedBytes() {
        for (String[] row : rows("kem_key_of_fixed_bytes")) {
            try (Client client = Client.connect(to(script(row[0]), row[0]))) {
                byte[] given = new byte[1088];
                Arrays.fill(given, (byte) 7);
                SharedKey got = client.decapsulateAesKey(pair(client).privateKeyUniqueIdentifier(), given,
                    Integer.parseInt(row[1]), unhex(row[2])).send();
                EncryptResponse said = client.send(new EncryptRequest().uniqueIdentifier(got.key())
                    .cryptographicParameters(GCM).ivCounterNonce(IV).data(ORDER));
                byte[] all = Arrays.copyOf(said.data(), said.data().length + 16);
                System.arraycopy(said.authenticatedEncryptionTag(), 0, all, said.data().length, 16);
                assertArrayEquals(unhex(row[3]), all);
            }
        }
    }

    @Test
    void commonKemKeySaysWhatIsLeft() {
        for (String[] row : rows("kem_key_says_what_is_left")) {
            try (Client client = Client.connect(to(script(row[0]), row[0]))) {
                SharedKeyCall<SharedKey> call =
                    client.encapsulateAesKey(pair(client).publicKeyUniqueIdentifier(), 256, ORDER);
                List<Left> left;
                if (row[1].equals("key")) {
                    left = call.send().left();
                } else {
                    ErrorValues values = assertThrows(KmipException.class, call::send).values().orElseThrow();
                    assertTrue(values.interrupted());
                    left = values.left();
                    assertEquals(left.isEmpty(), values.mayRepeat());
                }
                for (Left each : left) {
                    assertNotNull(each.object());
                    assertTrue(each.sure() && !each.why().isEmpty() && each.name().startsWith("kmipkit-kem-"));
                }
                assertEquals(row[2].equals("-") ? List.of() : List.of(ObjectType.SECRET_DATA),
                    left.stream().map(Left::objectType).toList());
            }
        }
    }

    @Test
    void commonKemKeyRefusedBeforeSending() {
        for (String[] row : rows("kem_key_refused_before_sending")) {
            int port = script(row[0]);
            int bits = Integer.parseInt(row[1]);
            byte[] information = unhex(row[2]);
            try (Client client = Client.connect(to(port, row[0]))) {
                byte[] given = new byte[Integer.parseInt(row[3])];
                assertTrue(assertThrows(KmipException.class,
                    () -> client.decapsulateAesKey("key", given, bits, information).send()).nothingWasSent());
                if (row[4].equals("both")) {
                    assertTrue(assertThrows(KmipException.class,
                        () -> client.encapsulateAesKey("key", bits, information).send()).nothingWasSent());
                }
                assertThrows(IllegalArgumentException.class,
                    () -> client.encapsulateAesKey("key", 256, unhex("6f7264657273")).usage(0));
            }
            assertEquals(0, sent(port, "Encapsulate") + sent(port, "Decapsulate"));
        }
    }
}
