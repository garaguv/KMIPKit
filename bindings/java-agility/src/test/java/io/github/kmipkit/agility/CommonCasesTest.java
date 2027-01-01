package io.github.kmipkit.agility;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.AsyncPool;
import io.github.kmipkit.Batch;
import io.github.kmipkit.BatchResults;
import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.CryptographicParameters;
import io.github.kmipkit.DecryptRequest;
import io.github.kmipkit.DecryptResponse;
import io.github.kmipkit.Encoding;
import io.github.kmipkit.EncryptRequest;
import io.github.kmipkit.EncryptResponse;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.GetAttributesRequest;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.Kmip;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.Left;
import io.github.kmipkit.LocateRequest;
import io.github.kmipkit.Profile;
import io.github.kmipkit.ReKeyRequest;
import io.github.kmipkit.Receipt;
import io.github.kmipkit.Request;
import io.github.kmipkit.Retry;
import io.github.kmipkit.SignRequest;
import io.github.kmipkit.SignatureVerifyRequest;
import io.github.kmipkit.Transport;
import io.github.kmipkit.Vendor;
import io.github.kmipkit.Verdict;
import io.github.kmipkit.spec.BlockCipherMode;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.State;
import io.github.kmipkit.spec.Tag;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

/**
 * The common tests of crypto-agility: one for each case of {@code tests/common/cases.txt}, under the same name in
 * every language (docs/testing.md#the-common-tests). Those that were here before are in the other files.
 */
class CommonCasesTest {
    /** The fields of each {@code data} line of the case {@code name}. */
    static List<String[]> rows(String name) throws IOException {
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
    void commonAgilityReportsAsJson() throws IOException {
        for (String[] row : rows("agility_reports_as_json")) {
            KmipVersion version = row[0].equals("2.1") ? KmipVersion.V2_1 : KmipVersion.V3_0;
            try (Policy policy = Policy.fromYaml(utf8(row[1]))) {
                KmsReport report = policy.checkAnswer(
                    Item.decode(Encoding.TTLV, HexFormat.of().parseHex(row[2])), version);
                assertEquals(Json.read(utf8(row[3])), Json.read(report.json()));
            }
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
    void commonAgilityPolicySignedByAnOlderVersion() throws IOException {
        for (String[] row : rows("agility_policy_signed_by_an_older_version")) {
            String signed = new String(HexFormat.of().parseHex(row[1]), StandardCharsets.UTF_8);
            try (TrustedKey trusted = TrustedKey.fromPem(HexFormat.of().parseHex(row[0]));
                 Policy policy = Policy.fromSignedYaml(signed, List.of(trusted))) {
                assertEquals("payments", policy.name());
            }
        }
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
    void commonAgilityKeyOrCreateFinds() throws Exception {
        String name = "java-common-finds";
        TestServer server = TestServer.get();
        try (MigrationTest.Connected on = new MigrationTest.Connected(server.port);
                AsyncPool pool = AsyncPool.open(server.options(), 1)) {
            KeyInUse key = new KeyInUse(on.make("dek", name), false, List.of());
            assertEquals(key, on.guard.keyOrCreate(on.client, "dek", name));
            assertEquals(key, on.guard.keyOrCreateAsync(pool, "dek", name).get(30, TimeUnit.SECONDS));
            assertEquals(key, byHand(on.guard.keyOrCreateSteps(on.client.version(), "dek", name), on.client));
        }
    }

    @Test
    void commonAgilityKeyOrCreateMakes() {
        String name = "java-common-makes";
        try (MigrationTest.Connected on = new MigrationTest.Connected(TestServer.get().port)) {
            KeyInUse made = on.guard.keyOrCreate(on.client, "dek", name);
            assertEquals(new KeyInUse(made.key(), true, List.of()), made);
            // By its name an Active one is found.
            assertEquals(made.key(), on.guard.key(on.client, name));
            assertEquals(new KeyInUse(made.key(), false, List.of()), on.guard.keyOrCreate(on.client, "dek", name));
        }
    }

    @Test
    void commonAgilityKeyOrCreateSeveral() {
        String name = "java-common-several";
        try (MigrationTest.Connected on = new MigrationTest.Connected(TestServer.get().forgets)) {
            Set<Id> both = Set.of(on.make("dek", name), on.make("dek", name));
            AgilityException why =
                assertThrows(AgilityException.class, () -> on.guard.keyOrCreate(on.client, "dek", name));
            assertEquals(AgilityException.SEVERAL, why.status());
            assertEquals(2, why.several().size());
            assertEquals(both, Set.copyOf(why.several()));
            assertEquals(List.of(), why.left());
        }
    }

    @Test
    void commonAgilityKeyOrCreateDuringAMigration() {
        String name = "java-common-half";
        try (MigrationTest.Connected on = new MigrationTest.Connected(TestServer.get().port)) {
            Id waits = on.make("dek", name + Guard.MIGRATING_SUFFIX);
            AgilityException why =
                assertThrows(AgilityException.class, () -> on.guard.keyOrCreate(on.client, "dek", name));
            assertEquals(AgilityException.UNFINISHED, why.status());
            assertNull(why.unfinished().named());
            assertEquals(List.of(waits), why.unfinished().waiting());
            assertEquals(AgilityException.NOT_FOUND,
                assertThrows(AgilityException.class, () -> on.guard.key(on.client, name)).status());
        }
    }

    @Test
    void commonAgilityKeyOrCreateStopped() {
        String name = "java-common-stopped";
        try (MigrationTest.Connected on = new MigrationTest.Connected(TestServer.get().port)) {
            Steps<KeyInUse> steps = on.guard.keyOrCreateSteps(on.client.version(), "dek", name);
            for (boolean made = false; !made;) {
                Steps.Step asked = steps.next().get(0);
                Request<?> request = asked.request();
                made = request instanceof CreateRequest;
                assertEquals(made, asked.sendOnce());
                steps.answer(on.client.sendRaw(request));
            }
            assertEquals(1, steps.next().size());
            steps.close();
            AgilityException why = assertThrows(AgilityException.class, steps::result);
            assertEquals(AgilityException.INTERRUPTED, why.status());
            assertTrue(why.mayRepeat());
            assertEquals(1, why.left().size());
            Left left = why.left().get(0);
            assertTrue(left.sure() && left.name().equals(name));
            assertEquals(new KeyInUse(left.object(), false, List.of()), on.guard.keyOrCreate(on.client, "dek", name));
        }
    }

    @Test
    void commonAgilityKeyOrCreateAtOnce() throws IOException {
        String name = "java-common-at-once";
        for (String[] row : rows("agility_key_or_create_at_once")) {
            TestServer server = TestServer.get();
            try (MigrationTest.Connected on = new MigrationTest.Connected(row[0].equals("once") ? server.port : server.forgets)) {
                List<Steps<KeyInUse>> both = List.of(on.guard.keyOrCreateSteps(on.client.version(), "dek", name),
                    on.guard.keyOrCreateSteps(on.client.version(), "dek", name));
                List<Steps<KeyInUse>> going = new ArrayList<>(both);
                while (!going.isEmpty()) {
                    going.removeIf(steps -> {
                        List<Steps.Step> asked = steps.next();
                        if (asked.isEmpty()) {
                            return true;
                        }
                        try {
                            steps.answer(on.client.sendRaw(asked.get(0).request()));
                        } catch (KmipException why) {
                            steps.fail(why); // The name that the other gave first.
                        }
                        return false;
                    });
                }
                if (row[0].equals("once")) {
                    KeyInUse one = both.get(0).result();
                    assertEquals(new KeyInUse(one.key(), !one.created(), List.of()), both.get(1).result());
                    assertEquals(List.of(), one.left());
                    continue;
                }
                List<AgilityException> failures = both.stream()
                    .map(steps -> assertThrows(AgilityException.class, steps::result)).toList();
                // Two that are equal would be refused.
                Set<Id> made = Set.of(failures.get(0).left().get(0).object(), failures.get(1).left().get(0).object());
                for (AgilityException why : failures) {
                    assertEquals(AgilityException.SEVERAL, why.status());
                    assertEquals(2, why.several().size());
                    assertEquals(made, Set.copyOf(why.several()));
                    assertEquals(1, why.left().size());
                    assertTrue(why.left().get(0).sure());
                }
            }
        }
    }

    /** Of no case: an Error after the Create is thrown as it is, with what is left, and not in a circle. */
    @Test
    void anErrorAfterTheCreateHasWhatIsLeft() {
        String name = "java-error-after-create";
        AssertionError error = new AssertionError("not an answer");
        boolean[] made = {false};
        try (MigrationTest.Connected on = new MigrationTest.Connected(TestServer.get().port)) {
            assertSame(error, assertThrows(AssertionError.class, () -> Steps.run(on.guard,
                on.client.version().number(), request -> {
                    if (made[0]) {
                        throw error;
                    }
                    made[0] = request instanceof CreateRequest;
                    return on.client.sendRaw(request);
                }, on.client::batch, Steps.KEY_OR_CREATE, "dek", name, null)));
            AgilityException why = assertInstanceOf(AgilityException.class, error.getSuppressed()[0]);
            assertEquals(1, why.left().size());
            assertNull(why.getCause());
        }
    }

    @Test
    void commonAgilityKeyOrCreateAfterALostAnswer() throws Exception {
        String name = "java-common-lost";
        Retry retry = new Retry(2, Duration.ofMillis(1), 1, Duration.ofMillis(1), List.of(Operation.CREATE));
        for (String[] row : rows("agility_key_or_create_after_a_lost_answer")) {
            int port = Integer.parseInt(TestServer.get().say("script " + row[0], "script"));
            try (MigrationTest.Connected on = new MigrationTest.Connected(port);
                    AsyncPool pool = AsyncPool.open(TestServer.get().options().port(port).retry(retry), 1)) {
                CompletableFuture<KeyInUse> task = on.guard.keyOrCreateAsync(pool, "dek", name);
                if (row[1].equals("found")) {
                    KeyInUse found = task.get(30, TimeUnit.SECONDS);
                    assertEquals(1, found.left().size());
                    Left left = found.left().get(0);
                    assertTrue(!found.created() && !left.sure() && left.object() == null);
                    assertEquals(name, left.name());
                } else {
                    Throwable failure =
                        assertThrows(ExecutionException.class, () -> task.get(30, TimeUnit.SECONDS)).getCause();
                    if (row[1].equals("refused")) {
                        assertEquals(ErrorKind.SERVER, assertInstanceOf(KmipException.class, failure).kind());
                    } else {
                        AgilityException why = assertInstanceOf(AgilityException.class, failure);
                        assertEquals(AgilityException.INTERRUPTED, why.status());
                        assertEquals(Integer.valueOf(row[2]), why.during());
                        assertEquals(row[4].equals("yes"), why.mayRepeat());
                        assertEquals(1, why.left().size());
                        Left left = why.left().get(0);
                        assertEquals(row[3].equals("yes"), left.sure());
                        assertEquals(left.sure(), left.object() != null);
                        assertEquals(name, left.name());
                        assertEquals(ObjectType.SYMMETRIC_KEY, left.objectType());
                        assertTrue(assertInstanceOf(KmipException.class, why.getCause()).isConnectionFailure());
                    }
                }
            }
            assertEquals("1", TestServer.get().say("sent " + port + " Create", "sent"));
        }
    }

    @Test
    void commonAgilityNewKeyIsAskedForOnce() throws Exception {
        String name = "java-common-once";
        Item ctr = new CryptographicParameters().blockCipherMode(BlockCipherMode.CTR).randomIv(true).item();
        Retry retry = new Retry(2, Duration.ofMillis(1), 1, Duration.ofMillis(1),
            List.of(Operation.RE_KEY, Operation.DECRYPT, Operation.ENCRYPT));
        for (String[] row : rows("agility_new_key_is_asked_for_once")) {
            int port = Integer.parseInt(TestServer.get().say("script " + row[0], "script"));
            try (MigrationTest.Connected on = new MigrationTest.Connected(port);
                    AsyncPool pool = AsyncPool.open(TestServer.get().options().port(port).retry(retry), 1)) {
                Id old = on.make("dek", name);
                CompletableFuture<Rotated> rotated = on.guard.rotateAsync(pool, "dek", name, null);
                if (row[1].equals("ReKey")) {
                    lost(rotated);
                } else {
                    rotated.get(30, TimeUnit.SECONDS);
                    lost(on.guard.reencryptAsync(pool, "dek", name,
                        new Encrypted(old, new byte[6], new byte[16], null, null, ctr),
                        new ReencryptOptions().cryptographicParameters(ctr).oldKeys(List.of(new OldKey(old, ctr)))));
                }
            }
            assertEquals("1", TestServer.get().say("sent " + port + " " + row[1], "sent"));
        }
    }

    private static void lost(CompletableFuture<?> task) {
        Throwable why = assertThrows(ExecutionException.class, () -> task.get(30, TimeUnit.SECONDS)).getCause();
        assertInstanceOf(KmipException.class, why);
    }

    @Test
    void commonAgilityMigrationPlanChangesNothing() {
        String name = "java-common-plan";
        try (MigrationTest.Connected on = new MigrationTest.Connected(TestServer.get().pairs)) {
            Id old = on.old("signing", name);
            AtomicInteger requests = new AtomicInteger();
            MigrationPlan plan = planned(on, name, requests, 0);
            MigrationPlan without = planned(on, name, new AtomicInteger(), requests.get());
            assertNull(without.certificates());
            assertEquals(List.of(plan.replaced(), plan.replacement(), true),
                List.of(without.replaced(), without.replacement(), without.trial()));
            assertEquals(new PlannedKey(old, CryptographicAlgorithm.ECDSA, 256, CryptographicUsageMask.SIGN,
                State.ACTIVE), plan.replaced());
            assertEquals(new PlannedKey(null, CryptographicAlgorithm.ED25519, 256, CryptographicUsageMask.SIGN, null),
                plan.replacement());
            assertEquals(State.ACTIVE, plan.replacedPublic().state());
            assertEquals(CryptographicUsageMask.VERIFY, plan.replacementPublic().usage());
            assertEquals(List.of("signing", name, false, List.of(), 0, true), List.of(plan.recipe(), plan.name(),
                plan.goesOn(), plan.certificates(), plan.otherOperation(), plan.trial()));
            assertTrue(plan.toString().contains(name));
            assertEquals(old, on.guard.key(on.client, name));
            assertNotNull(on.migrate("signing", name));
            assertNull(on.guard.planMigration(on.client, "signing", name));
        }
    }

    /** The plan, whose request number {@code fails}, from 1, has an error of the server for an answer. */
    private static MigrationPlan planned(MigrationTest.Connected on, String name, AtomicInteger requests, int fails) {
        Steps<MigrationPlan> steps = on.guard.planMigrationSteps(on.client.version(), "signing", name);
        for (List<Steps.Step> asked = steps.next(); !asked.isEmpty(); asked = steps.next()) {
            Request<?> request = asked.get(0).request();
            assertTrue(request instanceof LocateRequest || request instanceof GetAttributesRequest);
            boolean last = requests.incrementAndGet() == fails;
            try {
                steps.answer(on.client.sendRaw(
                    last ? new GetAttributesRequest().uniqueIdentifier("nobody") : request));
            } catch (KmipException why) {
                steps.fail(why);
            }
        }
        return steps.result();
    }

    @Test
    void commonAgilityMigrationTriesTheNewPair() throws IOException {
        try (MigrationTest.Connected on = new MigrationTest.Connected(TestServer.get().pairs)) {
            for (String[] row : rows("agility_migration_tries_the_new_pair")) {
                String name = "java-common-trial-" + row[0];
                Id old = on.old("signing", name);
                Steps<Rotated> steps = on.guard.migrateSteps(on.client.version(), "signing", name,
                    new MigrateOptions(!row[0].equals("off")));
                int tried = 0;
                Item first = null;
                for (List<Steps.Step> asked = steps.next(); !asked.isEmpty(); asked = steps.next()) {
                    Request<?> request = asked.get(0).request();
                    boolean verifies = request instanceof SignatureVerifyRequest;
                    tried += verifies || request instanceof SignRequest ? 1 : 0;
                    if (row[0].equals("fails") && request instanceof SignRequest) {
                        steps.fail(new IllegalStateException("not today"));
                        continue;
                    }
                    boolean again = verifies && first != null && row[0].equals("same");
                    Item answer = again ? first : on.client.sendRaw(request);
                    first = verifies ? answer : first;
                    steps.answer(answer);
                }
                boolean well = row[1].equals("none");
                List<RotationProblem.Kind> kinds = well ? List.of()
                    : List.of(RotationProblem.Kind.of(row[1].replace('-', ' ')), RotationProblem.Kind.NAME_NOT_MOVED);
                assertEquals(kinds, steps.result().problems().stream().map(RotationProblem::kind).toList(), row[0]);
                assertEquals(Integer.parseInt(row[2]), tried, row[0]);
                assertEquals(!well, old.equals(on.guard.key(on.client, name)), row[0]);
            }
        }
    }

    @Test
    void commonAgilityStepThatIsSentOnce() {
        String name = "java-common-sent-once";
        try (MigrationTest.Connected on = new MigrationTest.Connected(TestServer.get().port)) {
            on.make("dek", name);
            Steps<Rotated> steps = on.guard.rotateSteps(on.client.version(), "dek", name, null);
            int rekeys = 0;
            for (List<Steps.Step> asked = steps.next(); !asked.isEmpty(); asked = steps.next()) {
                Request<?> request = asked.get(0).request();
                boolean reads = request instanceof LocateRequest || request instanceof GetAttributesRequest;
                assertEquals(!reads, asked.get(0).sendOnce());
                rekeys += request instanceof ReKeyRequest ? 1 : 0;
                steps.answer(on.client.sendRaw(request));
            }
            assertEquals(1, rekeys);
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

    /** Does the task to its end with {@code client}. */
    static <T> T byHand(Steps<T> steps, Client client) {
        for (List<Steps.Step> asked = steps.next(); !asked.isEmpty(); asked = steps.next()) {
            if (asked.size() == 1) {
                try {
                    steps.answer(client.sendRaw(asked.get(0).request()));
                } catch (KmipException why) {
                    steps.fail(why); // The server may have to refuse it.
                }
                continue;
            }
            try (Batch batch = client.batch()) {
                List<Consumer<BatchResults>> answers = new ArrayList<>();
                for (Steps.Step step : asked) {
                    Receipt<?> added;
                    if (step.request() instanceof DecryptRequest decrypt) {
                        Receipt<DecryptResponse> receipt = batch.add(decrypt);
                        answers.add(results -> steps.answer(results.get(receipt)));
                        added = receipt;
                    } else {
                        Receipt<EncryptResponse> receipt = batch.add((EncryptRequest) step.request());
                        answers.add(results -> steps.answer(results.get(receipt)));
                        added = receipt;
                    }
                    if (step.ephemeral()) {
                        batch.ephemeral(added);
                    }
                }
                BatchResults results = batch.send();
                answers.forEach(answer -> answer.accept(results));
            }
        }
        return steps.result();
    }

    @Test
    void commonAgilityTaskARequestAtATime() {
        String name = "java-common-steps";
        try (MigrationTest.Connected on = new MigrationTest.Connected(TestServer.get().pairs)) {
            KmipVersion version = on.client.version();
            Encrypted kept = on.encrypted(name);
            Steps<Rotated> steps = on.guard.rotateSteps(version, "dek", name, null);
            assertThrows(IllegalStateException.class, () -> steps.answer(MigrationTest.gcm()));
            List<Steps.Step> first = steps.next();
            assertThrows(IllegalStateException.class, steps::next);
            assertThrows(IllegalStateException.class, steps::result);
            steps.answer(on.client.sendRaw(first.get(0).request()));
            Rotated rotated = byHand(steps, on.client);
            assertEquals(List.of(), rotated.problems());
            Id newer = on.guard.key(on.client, name);
            assertEquals(newer, rotated.created().uniqueIdentifier());
            assertTrue(!newer.equals(kept.id()));

            Encrypted again = byHand(on.guard.reencryptSteps(version, "dek", name, kept,
                new ReencryptOptions().cryptographicParameters(MigrationTest.gcm())), on.client);
            assertEquals(newer, again.id());
            assertEquals(kept.data().length, again.data().length);

            Steps<Inventory> listing = Inventory.readSteps(version, 0, null);
            List<Steps.Step> asked = listing.next();
            for (; !(asked.get(0).request() instanceof GetAttributesRequest); asked = listing.next()) {
                listing.answer(on.client.sendRaw(asked.get(0).request()));
            }
            listing.fail(new IllegalStateException("not today"));
            Inventory listed = byHand(listing, on.client);
            assertTrue(listed.complete());
            assertEquals(List.of("not today"),
                listed.keys().stream().map(InventoryKey::error).filter(Objects::nonNull).toList());

            Steps<Rotated> failed = on.guard.rotateSteps(version, "dek", name, null);
            assertEquals(1, failed.next().size());
            IllegalStateException why = new IllegalStateException("not today");
            failed.fail(why);
            assertEquals(List.of(), failed.next());
            assertEquals(why, assertThrows(IllegalStateException.class, failed::result));

            Steps<Rotated> closed = on.guard.rotateSteps(version, "dek", name, null);
            closed.next();
            closed.close();
            assertEquals(List.of(), closed.next());
            assertThrows(CancellationException.class, closed::result);
            assertEquals(newer, on.guard.key(on.client, name));

            // What needs no guard, and what a task gives when there is nothing to do.
            assertTrue(byHand(Inventory.readSteps(version, 0, null), on.client).complete());
            assertTrue(byHand(Certificates.listSteps(version, Duration.ZERO, 0, null), on.client).complete());
            assertNull(byHand(on.guard.migrateSteps(version, "dek", name), on.client));
            assertNull(byHand(on.guard.rotateIfDueSteps(version, "dek", name, null), on.client));
            assertEquals(List.of("dek"), byHand(on.guard.inventorySteps(version, 0, null), on.client).keys()
                .stream().filter(key -> key.uniqueIdentifier().equals(newer)).map(InventoryKey::recipe).toList());

            Steps<Id> begun;
            try (Policy policy = Policy.fromYaml(AgilityTest.POLICY); Guard guard = Guard.of(policy, Mode.ENFORCE)) {
                begun = guard.keySteps(version, name);
            }
            assertEquals(newer, byHand(begun, on.client));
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

    /** What starts a central server that gives the policy payments, of its folder, to the program "client". */
    private static CentralServer.Builder central(Path folder, int serial) throws IOException {
        put(folder, serial);
        Files.writeString(folder.resolve("clients.yaml"),
            "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n");
        TestServer server = TestServer.get();
        return CentralServer.builder(folder, server.file("server.pem"), server.file("server.key"),
            server.file("ca.pem")).address("127.0.0.1:0");
    }

    private static void put(Path folder, int serial) throws IOException {
        Files.writeString(folder.resolve("payments.yaml"), "format: 1\nname: payments\nserial: " + serial
            + "\nrules:\n  - {rule: only-aes-256, field: Cryptographic Length, allow: [256]}\n");
    }

    private static long serial(Guard guard) {
        List<Policy> policies = guard.policies();
        try {
            return policies.isEmpty() ? 0 : policies.get(0).serial();
        } finally {
            policies.forEach(Policy::close);
        }
    }

    private static void until(BooleanSupplier happened) throws InterruptedException {
        for (int times = 0; times < 1000; times++) {
            if (happened.getAsBoolean()) {
                return;
            }
            Thread.sleep(10);
        }
        throw new AssertionError("it did not happen in 10 seconds");
    }

    @Test
    void commonAgilityCentralThatLooksAtWhoComes(@TempDir Path folder) throws IOException {
        TestServer server = TestServer.get();
        Path none = server.file("ca.crl");
        Path withClient = server.file("revoked.crl");
        String elsewhere = "kms.example.com";
        Map<CentralServer.Builder, Boolean> cases = new LinkedHashMap<>();
        cases.put(central(folder, 1).crlFile(none).serverNames(List.of(elsewhere, "client")).allowCommonName(true), true);
        cases.put(central(folder, 1).serverNames(List.of("client")), false);
        cases.put(central(folder, 1).serverNames(List.of(elsewhere)), false);
        cases.put(central(folder, 1).crlFile(withClient), false);
        cases.put(central(folder, 1).crlPem(Files.readAllBytes(none)), true);
        cases.put(central(folder, 1).crlPem(Files.readAllBytes(withClient)), false);
        Path authorities = server.file("ca.pem");
        cases.put(central(folder, 1).caFile(null).caFiles(authorities).crlFiles(none), true);
        cases.put(central(folder, 1).caFile(null).caFiles(authorities).crlFiles(withClient), false);
        cases.put(central(folder, 1).maxMessageItems(2), false);
        for (Map.Entry<CentralServer.Builder, Boolean> each : cases.entrySet()) {
            try (CentralServer central = each.getKey().start();
                Store store = Store.of(Source.central(server.connection(central.port())))) {
                if (each.getValue()) {
                    try (Guard guard = store.guard(Mode.ENFORCE)) {
                        assertEquals(1, serial(guard));
                    }
                } else {
                    assertEquals(AgilityException.UNAVAILABLE,
                        assertThrows(AgilityException.class, () -> store.guard(Mode.ENFORCE)).status());
                }
            }
        }
    }

    @Test
    void commonAgilityVendorOfTheProgram() throws Exception {
        Connection vendor = new Connection(new ClientOptions().host("kms.example.com")
            .vendor(Vendor.of("Acme KMS")));
        Connection profile = new Connection("kms.example.com").profile("Common KMS", "1.0.0")
            .identityFiles(Path.of("client.pem"), Path.of("client.key"));
        assertTrue(assertThrows(AgilityException.class, () -> Source.central(vendor)).getMessage()
            .contains("Acme KMS"));
        assertTrue(assertThrows(AgilityException.class, () -> Source.central(profile)).getMessage()
            .contains("Common KMS"));
        Kmip.loadVendor(TestServer.repository().resolve("vendors/example.yaml"));
        Profile.loadText("format: 1\nproduct: Common KMS\nversions: [1.0.0]\nsource: by hand\nsettings: []\n");
        Source.central(vendor).close();
        Source.central(profile).close();
        assertEquals("Cosmian KMS", LoadingTest.measured());
    }

    @Test
    void commonAgilityLogOfTheProgram(@TempDir Path folder) throws IOException {
        Files.writeString(folder.resolve("broken.yaml"), "format: 1\nname: broken\nrules: 7\n");
        List<LogRecord> told = new CopyOnWriteArrayList<>();
        Handler keeps = new Handler() {
            @Override
            public void publish(LogRecord line) {
                if (line.getMessage().contains("broken.yaml")) {
                    told.add(line);
                }
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        Logger logger = Logger.getLogger("io.github.kmipkit.agility");
        logger.addHandler(keeps);
        try {
            Kmip.enableLogging(System.Logger.Level.WARNING);
            central(folder, 1).start().close();
            Kmip.disableLogging();
            assertTrue(!told.isEmpty());
            assertEquals(java.util.logging.Level.WARNING, told.get(0).getLevel());
            told.clear();
            central(folder, 1).start().close();
            assertEquals(List.of(), told);
        } finally {
            Kmip.disableLogging();
            logger.removeHandler(keeps);
        }
    }

    /** A transport of the program: another client carries its messages. */
    private record Through(Client client) implements Transport {
        @Override
        public byte[] exchange(byte[] request) {
            return client.exchange(request);
        }

        @Override
        public void close() {
            client.close();
        }
    }

    @Test
    void commonAgilityStoreWithAClientOfTheProgram(@TempDir Path folder) throws Exception {
        AtomicInteger gets = new AtomicInteger();
        AtomicInteger asked = new AtomicInteger();
        try (CentralServer central = central(folder, 1).every(Duration.ofMillis(50)).start()) {
            ClientOptions plain = TestServer.get().options().port(central.port());
            ClientOptions both = TestServer.get().options().port(central.port())
                .trace(event -> {
                    if ("Get".equals(event.operation())) {
                        gets.incrementAndGet();
                    }
                })
                .requestHook(message -> {
                    asked.incrementAndGet();
                    return Verdict.send();
                });
            // A function that gives a client, and the options themselves.
            List<Source> sources = List.of(Source.central(() -> new Connection(Client.connect(both))),
                Source.central(new Connection(both)));
            int serial = 1;
            for (Source source : sources) {
                gets.set(0);
                asked.set(0);
                try (Store store = Store.of(source); Guard guard = store.guard(Mode.ENFORCE)) {
                    assertEquals(serial, serial(guard));
                    assertEquals(1, gets.get());
                    assertTrue(asked.get() > 1);
                    until(() -> central.clients().stream().anyMatch(ClientReport::listening));
                    int next = ++serial;
                    put(folder, next);
                    until(() -> serial(guard) == next);
                }
            }
            for (boolean refuses : new boolean[] {false, true}) {
                Source source = Source.kmip(() -> {
                    Client under = Client.connect(plain);
                    Client over = Client.over(new Through(under), under.version());
                    if (refuses) {
                        over.setRequestHook(message -> message.child(Tag.BATCH_ITEM).child(Tag.OPERATION)
                            .enumerationValue() == Operation.GET
                                ? Verdict.refuse("no Get today") : Verdict.send());
                    }
                    return new Connection(over);
                }, List.of("payments"));
                try (Store store = Store.of(source)) {
                    if (refuses) {
                        String why = assertThrows(AgilityException.class, () -> store.guard(Mode.ENFORCE)).getMessage();
                        assertTrue(why.contains("no Get today"), why);
                    } else {
                        try (Guard guard = store.guard(Mode.ENFORCE)) {
                            assertEquals(3, serial(guard));
                        }
                    }
                }
            }
            // To the program it is closed; and one that is closed is not taken.
            Client kept = Client.connect(plain);
            for (int times = 0; times < 2; times++) {
                try (Store store = Store.of(Source.kmip(() -> new Connection(kept), List.of("payments")))) {
                    if (times == 0) {
                        try (Guard guard = store.guard(Mode.ENFORCE)) {
                            assertTrue(kept.isClosed());
                            kept.close();
                            store.refresh();
                            assertEquals(3, serial(guard));
                        }
                    } else {
                        String why = assertThrows(AgilityException.class, () -> store.guard(Mode.ENFORCE)).getMessage();
                        assertTrue(why.contains("closed"), why);
                    }
                }
            }
            assertThrows(IllegalStateException.class, () -> Source.central(new Connection(kept)));
        }
    }

    @Test
    void commonAgilityDefaultsByName() throws IOException {
        Map<String, Object> values = Map.ofEntries(
            Map.entry("every", CentralServer.DEFAULT_EVERY.toMillis()),
            Map.entry("ping", CentralServer.DEFAULT_PING.toMillis()),
            Map.entry("handshakes", CentralServer.DEFAULT_HANDSHAKES),
            Map.entry("handshakes_per_address", CentralServer.DEFAULT_HANDSHAKES_PER_ADDRESS),
            Map.entry("handshake_timeout", CentralServer.DEFAULT_HANDSHAKE_TIMEOUT.toMillis()),
            Map.entry("max_connections", CentralServer.DEFAULT_MAX_CONNECTIONS),
            Map.entry("max_connections_per_client", CentralServer.DEFAULT_MAX_CONNECTIONS_PER_CLIENT),
            Map.entry("max_message_size", CentralServer.DEFAULT_MAX_MESSAGE_SIZE),
            Map.entry("reconnect_shortest", Store.DEFAULT_RECONNECT_SHORTEST.toMillis()),
            Map.entry("reconnect_longest", Store.DEFAULT_RECONNECT_LONGEST.toMillis()),
            Map.entry("shortest_interval", Store.SHORTEST_INTERVAL.toMillis()),
            Map.entry("clients_file", CentralServer.CLIENTS_FILE),
            Map.entry("state_folder", CentralServer.STATE_FOLDER),
            Map.entry("status_file", CentralServer.STATUS_FILE));
        List<String[]> rows = rows("agility_defaults_by_name");
        assertEquals(values.size(), rows.size());
        for (String[] row : rows) {
            assertEquals(row[1], String.valueOf(values.get(row[0])), row[0]);
        }
    }
}
