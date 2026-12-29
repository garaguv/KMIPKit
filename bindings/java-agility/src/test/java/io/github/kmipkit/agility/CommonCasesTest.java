package io.github.kmipkit.agility;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.Client;
import io.github.kmipkit.CryptographicParameters;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Verdict;
import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.Tag;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

/**
 * The common tests of crypto-agility: one for each case of {@code tests/common/cases.txt}, under the same name in
 * every language (docs/testing.md#the-common-tests). Those that were here before are in the other files.
 */
class CommonCasesTest {
    /** The fields of each {@code data} line of the case {@code name}. */
    private static List<String[]> rows(String name) throws IOException {
        String list = Files.readString(TestServer.repository().resolve("tests/common/cases.txt")).replace("\r\n", "\n");
        List<String[]> rows = list.split("\ncase " + name + "\n", 2)[1].split("\ncase ", 2)[0].lines()
            .filter(line -> line.startsWith("data ")).map(line -> line.substring("data ".length()).split(" ")).toList();
        assertTrue(!rows.isEmpty(), "no data of " + name);
        return rows;
    }

    private static String utf8(String digits) {
        return new String(HexFormat.of().parseHex(digits), StandardCharsets.UTF_8);
    }

    @Test
    void commonAgilityInventoryAsItIsNow() throws IOException {
        InventoryKey key;
        try (RotationTest.Connected on = RotationTest.connected()) {
            on.make("dek", "java-common-inventory");
            key = on.guard.inventory(on.client).keys().get(0);
        }
        for (String[] row : rows("agility_inventory_as_it_is_now")) {
            InventoryKey named = new InventoryKey(key.uniqueIdentifier(), key.objectType(), List.of(utf8(row[0])),
                key.state(), key.algorithm(), key.length(), key.madeUnder(), key.policies(), key.recipe(), key.today(),
                key.due(), key.error(), key.quantumSafe());
            List<String> lines = new Inventory(List.of(named), true).csv().lines().toList();
            assertEquals(2, lines.size());
            assertTrue(lines.get(1).contains(utf8(row[1])), lines.get(1));
        }
    }

    @Test
    void commonAgilityStatusThatNeedsAPerson() throws IOException {
        for (String[] row : rows("agility_status_that_needs_a_person")) {
            String status = utf8(row[1]);
            if (row[0].equals("refused")) {
                assertThrows(AgilityException.class, () -> CentralStatus.of(status));
            } else {
                assertEquals(row[0], String.valueOf(CentralStatus.of(status).hasTrouble()), status);
            }
        }
    }

    @Test
    void commonAgilityEmptyListOfSigners(@TempDir Path folder) throws IOException {
        Files.writeString(folder.resolve("orders.yaml"), "format: 1\nname: orders\n");
        try (Source source = Source.folder(folder)) {
            Store.Builder store = Store.builder(source);
            assertThrows(IllegalArgumentException.class, () -> store.signedBy(List.of()));
        }
        CentralServer.Builder central = CentralServer.builder(folder, folder, folder, folder);
        assertThrows(IllegalArgumentException.class, () -> central.signedBy(List.of()));
        assertThrows(IllegalArgumentException.class, () -> Admin.validate(folder, null, List.of(), null));

        try (Store store = Store.of(Source.folder(folder)); Guard guard = store.guard(Mode.ENFORCE)) {
            List<Policy> policies = guard.policies();
            assertEquals(List.of("orders"), policies.stream().map(Policy::name).toList());
            policies.forEach(Policy::close);
        }
    }

    @Test
    void commonAgilityValuesOfARule() throws IOException {
        for (String[] row : rows("agility_values_of_a_rule")) {
            if (row[0].equals("taken")) {
                Policy.fromYaml(utf8(row[1])).close();
            } else {
                assertEquals(AgilityException.INVALID_POLICY, assertThrows(AgilityException.class,
                    () -> Policy.fromYaml(utf8(row[1]))).status());
            }
        }
    }

    @Test
    void commonAgilityIntervalOfARecipe() throws IOException {
        for (String[] row : rows("agility_interval_of_a_recipe")) {
            try (Policy policy = Policy.fromYaml("format: 1\nname: orders\nrecipes:\n  dek:\n"
                    + "    object_type: Symmetric Key\n    rotate_every: " + row[0] + " days\n")) {
                assertEquals(Long.parseLong(row[1]), policy.recipe("dek").rotateEvery().toSeconds());
            }
        }
    }

    @Test
    void commonAgilityPageOfSizeZero() {
        try (RotationTest.Connected on = RotationTest.connected()) {
            Id made = on.make("dek", "java-common-page");
            assertTrue(on.guard.inventory(on.client, 0).keys().stream()
                .anyMatch(key -> key.uniqueIdentifier().equals(made)));
        }
    }

    @Test
    void commonAgilityLaterRequestRefused() {
        try (RotationTest.Connected on = RotationTest.connected()) {
            Id made = on.make("dek", "java-common-refused");
            for (boolean every : new boolean[] {false, true}) {
                on.before = message -> every || message.find(Tag.OPERATION).enumerationValue() == Operation.RE_KEY
                    ? Verdict.refuse("not now") : null;
                KmipException refused = assertThrows(KmipException.class,
                    () -> on.guard.rotate(on.client, "dek", "java-common-refused"));
                assertEquals(ErrorKind.REFUSED, refused.kind());
                assertTrue(refused.getMessage().contains("not now"), refused.toString());
                assertEquals(every, refused.nothingWasSent(), refused.toString());
            }
            on.before = null;
            assertEquals(made, on.guard.key(on.client, "java-common-refused"));
        }
    }

    private static boolean taken(Path folder, Map<String, KeyPair> pairs, String trusted, String signer,
            String serial) throws IOException {
        Path policies = folder.resolve("policies");
        try (SigningKey signing = SigningKey.fromPem(AgilityTest.pem("PRIVATE KEY",
                 pairs.get(signer).getPrivate().getEncoded()).getBytes(StandardCharsets.US_ASCII));
             TrustedKey one = trusted(pairs.get("one"));
             TrustedKey two = trusted(pairs.get("two"))) {
            Files.writeString(policies.resolve("orders.yaml"),
                signing.sign("format: 1\nname: orders\nserial: " + serial + "\n"));
            try (Store store = Store.builder(Source.folder(policies))
                    .signedBy(trusted.equals("both") ? List.of(one, two) : List.of(two))
                    .rememberSerials(folder.resolve("serials.json")).build()) {
                store.guard(Mode.ENFORCE).close();
                return true;
            } catch (AgilityException refused) {
                assertTrue(refused.getMessage().contains("older than the version"), refused.getMessage());
                return false;
            }
        }
    }

    private static TrustedKey trusted(KeyPair pair) {
        return TrustedKey.fromPem(
            AgilityTest.pem("PUBLIC KEY", pair.getPublic().getEncoded()).getBytes(StandardCharsets.US_ASCII));
    }

    @Test
    void commonAgilitySerialsOfEachKey(@TempDir Path folder) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        Map<String, KeyPair> pairs = Map.of("one", generator.generateKeyPair(), "two", generator.generateKeyPair());
        Files.createDirectory(folder.resolve("policies"));
        assertTrue(taken(folder, pairs, "both", "two", "2"));
        assertTrue(taken(folder, pairs, "both", "one", "9"));
        for (String[] row : rows("agility_serials_of_each_key")) {
            assertEquals(row[3].equals("taken"), taken(folder, pairs, row[0], row[1], row[2]), String.join(" ", row));
        }
    }

    @Test
    void commonAgilityOldKeysOfAReencryption() throws IOException {
        Item gcm = MigrationTest.gcm();
        Item ctr = new CryptographicParameters().blockCipherMode(BlockCipherMode.CTR).randomIv(true).item();
        try (MigrationTest.Connected on = new MigrationTest.Connected(TestServer.get().pairs)) {
            Encrypted kept = on.encrypted("java-common-old-keys");
            Id other = on.make("dek", "java-common-another");
            Map<String, List<OldKey>> lists = Map.of("none", List.of(), "its", List.of(new OldKey(kept.id(), gcm)),
                "other", List.of(new OldKey(other, gcm)));
            for (String[] row : rows("agility_old_keys_of_a_reencryption")) {
                boolean stream = row[1].equals("ctr");
                byte[] tag = kept.authenticatedEncryptionTag();
                tag = row[1].equals("cut") ? Arrays.copyOf(tag, 12) : tag;
                Encrypted data = new Encrypted(row[0].equals("other") ? other : kept.id(), kept.data(),
                    kept.ivCounterNonce(), stream ? null : tag,
                    kept.authenticatedEncryptionAdditionalData(), stream ? ctr : gcm);
                ReencryptOptions options =
                    new ReencryptOptions().cryptographicParameters(gcm).oldKeys(lists.get(row[2]));
                if (row[3].equals("done")) {
                    assertNotNull(on.guard.reencrypt(on.client, "dek", "java-common-old-keys", data, options));
                } else {
                    assertEquals(AgilityException.REFUSED, assertThrows(AgilityException.class,
                        () -> on.guard.reencrypt(on.client, "dek", "java-common-old-keys", data, options)).status());
                }
            }
        }
    }

    @Test
    void commonAgilityInventoryEndsInTime() throws IOException {
        Duration limit = Duration.ofMillis(100);
        try (RotationTest.Connected on = new RotationTest.Connected(TestServer.get().another("endless"))) {
            for (Executable read : List.<Executable>of(
                    () -> Inventory.read(on.client, 0, limit),
                    () -> on.guard.inventory(on.client, 0, limit),
                    () -> Certificates.list(on.client, Duration.ZERO, 0, limit))) {
                AgilityException over = assertThrows(AgilityException.class, read);
                assertEquals(ErrorKind.INVALID_RESPONSE.number(), over.status());
                assertTrue(over.getMessage().contains("the time limit of 100ms"), over.getMessage());
            }
        }
        try (RotationTest.Connected on = RotationTest.connected()) {
            for (Duration each : new Duration[] {null, Duration.ZERO, Duration.ofSeconds(-1)}) {
                assertTrue(Inventory.read(on.client, 0, each).complete());
                assertTrue(on.guard.inventory(on.client, 0, each).complete());
            }
        }
    }

    @Test
    void commonAgilityListenerWithTimesOfZero(@TempDir Path folder) throws IOException {
        Files.writeString(folder.resolve("orders.yaml"), "format: 1\nname: orders\nrules:\n"
            + "  - {rule: only-aes-256, field: Cryptographic Length, allow: [256]}\n");
        Files.writeString(folder.resolve("clients.yaml"),
            "format: 1\nclients:\n  - cn: client\n    policies: [orders]\n");
        TestServer server = TestServer.get();
        try (CentralServer central = CentralServer.builder(folder, server.file("server.pem"),
                server.file("server.key"), server.file("ca.pem")).address("127.0.0.1:0")
                .timeout(Duration.ZERO).messageTimeout(Duration.ZERO).acceptTimeout(Duration.ZERO).start();
            Store store = Store.of(Source.central(server.connection(central.port())));
            Guard guard = store.guard(Mode.ENFORCE)) {
            assertEquals(1, guard.policies().size());
        }
    }

    @Test
    void commonAgilityListenerThatThrows() {
        AtomicInteger told = new AtomicInteger();
        try (Policy policy = Policy.fromYaml("format: 1\nname: orders\nrules:\n"
                + "  - {rule: only-aes-256, field: Cryptographic Length, allow: [256]}\n");
            Guard guard = Guard.of(policy, Mode.WARN);
            Client client = Client.connect(TestServer.get().options().requestHook(guard.hook()))) {
            guard.onFinding(finding -> {
                told.incrementAndGet();
                throw new IllegalStateException("the listener fails");
            });
            assertNotNull(client.send(AgilityTest.aes(128)).uniqueIdentifier());
        }
        assertEquals(1, told.get());
    }
}
