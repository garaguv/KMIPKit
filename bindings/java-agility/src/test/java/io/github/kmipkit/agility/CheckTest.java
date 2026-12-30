package io.github.kmipkit.agility;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.AsyncPool;
import io.github.kmipkit.Client;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipLibraryException;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.QueryRequest;
import io.github.kmipkit.Verdict;
import io.github.kmipkit.spec.Tag;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * What a KMS can do of a policy: asked by the program, by a central server
 * and through its state folder.
 */
class CheckTest {
    private static final String ASKED = """
        format: 1
        name: asked
        recipes:
          dek:
            object_type: Symmetric Key
            attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
          signing:
            object_type: Key Pair
            attributes: {Cryptographic Algorithm: ML-DSA-65}
        """;

    private static final Duration LONG = Duration.ofSeconds(10);

    /**
     * The fake server does not say what it is: AES is not known, and KMIP
     * 2.1 does not have ML-DSA-65.
     */
    private static void check(KmsReport report) {
        assertEquals(KmipVersion.V2_1, report.version());
        assertNull(report.measured());
        assertEquals(List.of("dek", "signing"), report.recipes().stream().map(RecipeCheck::recipe).toList());
        assertEquals(List.of(Capability.UNKNOWN, Capability.NO),
            report.recipes().stream().map(RecipeCheck::can).toList());
        assertTrue(report.recipes().stream().noneMatch(recipe -> recipe.why().isEmpty()));
    }

    @Test
    void whetherAKmsCanMakeTheKeys(@TempDir Path folder) throws Exception {
        TestServer server = TestServer.get();
        Connection kms = server.connection(server.port);
        Connection gone = server.connection(1); // nothing listens there
        try (Policy policy = Policy.fromYaml(ASKED); Client client = Client.connect(server.options())) {
            check(policy.check(client));
            // The request passes the hook of the client, and its error is the client's.
            client.setRequestHook(message -> Verdict.refuse("not now"));
            assertEquals(ErrorKind.REFUSED,
                assertThrows(KmipLibraryException.class, () -> policy.check(client)).kind());
        }
        try (CentralServer central = server.central(folder);
             Store store = Store.of(Source.central(server.connection(central.port())));
             Guard guard = store.guard(Mode.ENFORCE)) {
            assertNotNull(guard);
            // The program listens a moment after its first guard is made.
            List<CheckAnswer> answers = central.check(ASKED, "client", LONG);
            for (int tries = 0; tries < 100
                    && answers.get(0).outcome().state() == CheckOutcome.State.NOT_CONNECTED; tries++) {
                Thread.sleep(100);
                answers = central.check(ASKED, "client", LONG);
            }
            assertEquals(CheckOutcome.State.NO_CONNECTIONS, answers.get(0).outcome().state());
            assertFalse(answers.get(0).hasTrouble());

            store.checkWith("main", kms);
            store.checkWith("gone", gone);
            Path state = folder.resolve(".state");
            for (List<CheckAnswer> asked : List.of(central.check(ASKED, "cli*", LONG),
                    Admin.checkWithServer(state, ASKED, "*", LONG))) {
                assertEquals(1, asked.size());
                CheckAnswer answer = asked.get(0);
                assertEquals("client", answer.cn());
                assertTrue(answer.connection() > 0 && answer.hasTrouble());
                assertEquals(CheckOutcome.State.CHECKED, answer.outcome().state());
                assertEquals(List.of("main", "gone"),
                    answer.outcome().connections().stream().map(KmsCheck::name).toList());
                check(answer.outcome().connections().get(0).report());
                assertNull(answer.outcome().connections().get(0).error());
                assertNull(answer.outcome().connections().get(1).report());
                assertEquals("could not connect, or the connection was lost",
                    answer.outcome().connections().get(1).error());
            }
            // A function gives the connection of each check: the host, and whether there is one.
            String secret = "hunter2";
            List<Callable<Connection>> turns = List.of(() -> gone, () -> kms, () -> {
                throw new IllegalStateException(secret);
            });
            AtomicInteger calls = new AtomicInteger();
            AtomicInteger ended = new AtomicInteger();
            CountDownLatch slow = new CountDownLatch(1);
            store.checkWith("gone", () -> {
                int turn = calls.getAndIncrement();
                if (turn < turns.size()) {
                    return turns.get(turn).call();
                }
                slow.countDown();
                Thread.sleep(500);
                ended.incrementAndGet();
                return kms;
            });
            // Not what the program says of it: that is its own.
            for (String error : new String[] {"could not connect, or the connection was lost", null,
                "the connection's settings are not valid"}) {
                CheckAnswer answer = central.check(ASKED, "client", LONG).get(0);
                assertEquals(error, answer.outcome().connections().get(1).error());
                assertFalse(answer.toString().contains(secret));
            }
            // Replaced while it runs: that waits, and it is called no more.
            central.check(ASKED, "client", Duration.ofMillis(100));
            assertTrue(slow.await(10, TimeUnit.SECONDS));
            assertEquals(0, ended.get());
            store.checkWith("gone", gone);
            assertEquals(1, ended.get());

            assertEquals(List.of(), central.check(ASKED, "nobody", Duration.ZERO));

            AgilityException invalid = assertThrows(AgilityException.class,
                () -> central.check("format: 2\n", "*", LONG));
            assertEquals(AgilityException.INVALID_POLICY, invalid.status());
            assertEquals(1, invalid.line());
            assertEquals(AgilityException.FAILED, assertThrows(AgilityException.class,
                () -> Admin.checkWithServer(state, "format: 2\n", "*", Duration.ofSeconds(2))).status());

            // What cannot cross is refused before C is called.
            Duration negative = Duration.ofSeconds(-1);
            assertThrows(IllegalArgumentException.class, () -> central.check(ASKED, "*", negative));
            assertThrows(IllegalArgumentException.class,
                () -> Admin.checkWithServer(state, ASKED, "*", negative));
            assertThrows(NullPointerException.class, () -> central.check(ASKED, "*", null));
            assertThrows(IllegalArgumentException.class, () -> central.check(ASKED, "*\0", LONG));
            assertThrows(IllegalArgumentException.class, () -> store.checkWith("main\0", kms));
        }
    }

    /** The answer of a Query the program sent itself says the same. */
    @Test
    void anAnswerTheProgramHas() throws Exception {
        TestServer server = TestServer.get();
        Policy policy = Policy.fromYaml(ASKED);
        try (policy; Client client = Client.connect(server.options());
             AsyncPool pool = AsyncPool.open(server.options(), 1)) {
            Item answer = pool.sendRaw(new QueryRequest().queryFunctions(Policy.CHECK_ASKS)).join();
            KmsReport report = policy.checkAnswer(answer, pool.version());
            check(report);
            assertEquals(policy.check(client), report);
            assertEquals(report, policy.checkAsync(pool).get(30, TimeUnit.SECONDS));
            // The version is that of the call.
            assertEquals(KmipVersion.V3_0, policy.checkAnswer(answer, KmipVersion.V3_0).version());
            assertThrows(AgilityException.class,
                () -> policy.checkAnswer(Item.text(Tag.NAME_VALUE, "x"), KmipVersion.V2_1));
            policy.close();
            assertThrows(IllegalStateException.class, () -> policy.checkAnswer(answer, KmipVersion.V2_1));
            assertThrows(IllegalStateException.class, () -> policy.checkAsync(pool));
        }
    }

    @Test
    void whatANewerLibraryAnswersIsNotLost() {
        List<CheckAnswer> answers = CheckAnswer.all("""
            [{"cn": "a", "connection": null, "trouble": true, "outcome": {"state": "asleep", "since": [-3, {}, []]}},
             {"cn": "b", "connection": 7, "trouble": false, "outcome": {"state": "checked", "connections": [
               {"name": "main", "vendor": "\\u00e1\\n\\"\\\\/", "server": null, "product": null, "server_version": null,
                "kmip": "4.1", "measured": {"product": "P", "version": "1"},
                "recipes": [{"recipe": "dek", "can": "maybe", "why": "who knows"}]}]}}]
            """);
        assertEquals(new CheckAnswer("a", null,
            new CheckOutcome(CheckOutcome.State.OTHER, List.of(), null), true), answers.get(0));
        assertEquals(7, answers.get(1).connection());
        assertEquals(new KmsReport("\u00e1\n\"\\/", null, null, null, null, new MeasuredOn("P", "1"),
            List.of(new RecipeCheck("dek", Capability.UNKNOWN, "who knows"))),
            answers.get(1).outcome().connections().get(0).report());
        assertEquals(Map.of(), Json.read(" {} "));
        for (String broken : List.of("", "{", "[1,", "\"a", "{\"a\" 1}", "[] []", "\"\\u12", "nothing")) {
            assertEquals(AgilityException.INTERNAL,
                assertThrows(AgilityException.class, () -> Json.read(broken)).status(), broken);
        }
    }

    @Test
    void theReportsAreWrittenAsTheLibraryDoes() {
        String answers = """
            [{"cn": "a", "connection": null, "trouble": true, "outcome": {"state": "not connected"}},
             {"cn": "b", "connection": 1, "trouble": true, "outcome": {"state": "invalid", "why": "a \\"rule\\""}},
             {"cn": "c", "connection": 7, "trouble": false, "outcome": {"state": "checked", "connections": [
               {"name": "gone", "error": "no\\nway"},
               {"name": "main", "vendor": "v", "server": null, "product": null, "server_version": null,
                "kmip": "2.1", "measured": {"product": "P", "version": "1"},
                "recipes": [{"recipe": "dek", "can": "no", "why": "w"}]}]}}]
            """;
        assertEquals(Json.read(answers),
            CheckAnswer.all(answers).stream().map(answer -> Json.read(answer.json())).toList());
        String clients = """
            [{"number": 1, "identity": "CN=a", "address": null, "connected": false, "listening": false,
              "policies": null, "deliveries": []},
             {"number": 2, "identity": "CN=b", "address": "127.0.0.1:1", "connected": true, "listening": true,
              "policies": ["p"], "deliveries": [
                {"policy": "p", "object": "p-1", "answer": "applied", "why": null},
                {"policy": "q", "object": "q-1", "answer": "refused", "why": "old"}]}]
            """;
        assertEquals(Json.read(clients),
            ClientReport.all(clients).stream().map(client -> Json.read(client.json())).toList());
    }

    /** The words are those of {@code crates/kmipkit-agility/src/check.rs}. */
    @Test
    void everyWordOfTheLibraryIsKnown() {
        for (CheckOutcome.State state : CheckOutcome.State.values()) {
            String word = state.name().toLowerCase(java.util.Locale.ROOT).replace('_', ' ');
            assertEquals(new CheckOutcome(state, List.of(), "w"), CheckAnswer.all("[{\"cn\":\"a\",\"connection\":null,"
                + "\"trouble\":true,\"outcome\":{\"state\":\"" + word + "\",\"why\":\"w\"}}]").get(0).outcome());
        }
        assertEquals(
            new KmsReport("v", "s", "p", "1", KmipVersion.V3_0, new MeasuredOn("m", "2"), List.of(
                new RecipeCheck("a", Capability.YES, "w"), new RecipeCheck("b", Capability.NO, "w"),
                new RecipeCheck("c", Capability.UNKNOWN, "w"))),
            KmsReport.of((Map<?, ?>) Json.read("""
                {"vendor": "v", "server": "s", "product": "p", "server_version": "1", "kmip": "3.0",
                 "measured": {"product": "m", "version": "2"}, "recipes": [
                   {"recipe": "a", "can": "yes", "why": "w"}, {"recipe": "b", "can": "no", "why": "w"},
                   {"recipe": "c", "can": "unknown", "why": "w"}]}
                """)));
    }
}
