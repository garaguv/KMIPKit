package io.github.kmipkit.agility;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.Client;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Request;
import io.github.kmipkit.RequestHook;
import io.github.kmipkit.Verdict;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.State;
import io.github.kmipkit.spec.Tag;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.IntFunction;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/**
 * Keys by name, their rotation and the inventory, with the client of the
 * core's package: what is asked, what fails, and that no failure after the
 * <em>Re-key</em> loses the new key.
 */
class RotationTest {
    private static final String POLICY = """
        format: 1
        name: orders
        serial: 1
        recipes:
          dek:
            object_type: Symmetric Key
            rotate_every: 90 days
            attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
          short:
            object_type: Symmetric Key
            attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 128}
          signing:
            object_type: Key Pair
            attributes: {Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}
        """;

    /**
     * A guard and a client of it, whose hook keeps the operation of each
     * request, and runs {@code before} first if there is one.
     */
    static final class Connected implements AutoCloseable {
        final Guard guard;
        final Client client;
        final List<Integer> sent = new ArrayList<>();
        RequestHook before;

        Connected(int port) {
            try (Policy policy = Policy.fromYaml(POLICY)) {
                guard = Guard.of(policy, Mode.ENFORCE);
            }
            client = Client.connect(TestServer.get().options().port(port).requestHook(this::judge));
        }

        private Verdict judge(Item message) {
            if (before != null) {
                Verdict verdict = before.check(message);
                if (verdict != null) {
                    return verdict;
                }
            }
            sent.add(message.find(Tag.OPERATION).enumerationValue());
            return guard.hook().check(message);
        }

        /** An Active key, or pair, of {@code recipe}: its identifier. */
        Id make(String recipe, String name) {
            Created made = guard.createKey(client, recipe, name);
            client.activate(made.uniqueIdentifier()).send();
            if (made.publicKey() != null) {
                client.activate(made.publicKey()).send();
            }
            sent.clear();
            return made.uniqueIdentifier();
        }

        void date(Id id, int tag, Duration ago) {
            client.setAttribute(id, Item.dateTime(tag, Instant.now().minus(ago).getEpochSecond())).send();
        }

        @Override
        public void close() {
            client.close();
            guard.close();
        }
    }

    static Connected connected() {
        return new Connected(TestServer.get().port);
    }

    @Test
    void aKeyIsRotatedAndFoundByItsName() {
        try (Connected on = connected()) {
            Id old = on.make("dek", "java-orders");
            assertEquals(old, on.guard.key(on.client, "java-orders"));
            assertNull(on.guard.rotateIfDue(on.client, "dek", "java-orders"));

            on.sent.clear();
            Rotated rotated = on.guard.rotate(on.client, "dek", "java-orders");
            Id id = rotated.created().uniqueIdentifier();
            assertNotEquals(old, id);
            assertEquals(old, rotated.replaced().uniqueIdentifier());
            assertEquals(State.ACTIVE, rotated.state());
            assertEquals(State.ACTIVE, rotated.replacedState());
            assertNull(rotated.publicState());
            assertNull(rotated.created().publicKey());
            assertEquals(List.of(), rotated.problems());
            assertEquals(1, on.sent.stream().filter(sent -> sent == Operation.RE_KEY).count());
            assertEquals(id, on.guard.key(on.client, "java-orders"));

            // Old enough, it is due.
            on.date(id, Tag.INITIAL_DATE, Duration.ofDays(100));
            Rotated due = on.guard.rotateIfDue(on.client, "dek", "java-orders");
            assertEquals(id, due.replaced().uniqueIdentifier());

            // With an Offset the name leads to no Active key until it passes.
            Rotated later = on.guard.rotate(on.client, "dek", "java-orders", Duration.ofHours(1));
            assertEquals(State.PRE_ACTIVE, later.state());
            assertEquals(List.of(), later.problems());
            AgilityException waits = assertThrows(AgilityException.class,
                () -> on.guard.key(on.client, "java-orders"));
            assertEquals(AgilityException.NOT_FOUND, waits.status());
            assertTrue(waits.getMessage().contains(later.created().uniqueIdentifier().text()), waits.getMessage());
            for (Duration wrong : List.of(Duration.ofSeconds(-1), Duration.ofSeconds(1L << 32))) {
                assertThrows(IllegalArgumentException.class,
                    () -> on.guard.rotate(on.client, "dek", "java-orders", wrong));
            }
        }
    }

    @Test
    void aPairIsRotatedWholeAndMarkedAgain() {
        try (Connected on = new Connected(TestServer.get().pairs)) {
            on.make("signing", "java-signer");
            // Another version in force: the mark of both new keys is modified.
            try (Policy policy = Policy.fromYaml(POLICY.replace("serial: 1", "serial: 2"))) {
                on.guard.setPolicy(policy);
            }
            Rotated rotated = on.guard.rotate(on.client, "signing", "java-signer");
            assertEquals(List.of(), rotated.problems());
            assertEquals(1, on.sent.stream().filter(sent -> sent == Operation.RE_KEY_KEY_PAIR).count());
            assertEquals(2, on.sent.stream().filter(sent -> sent == Operation.MODIFY_ATTRIBUTE).count());
            assertEquals(List.of(State.ACTIVE, State.ACTIVE, State.ACTIVE, State.ACTIVE), List.of(rotated.state(),
                rotated.publicState(), rotated.replacedState(), rotated.replacedPublicState()));
            Id publicKey = rotated.created().publicKey();
            assertNotEquals(rotated.replaced().publicKey(), publicKey);
            assertEquals(publicKey, on.guard.key(on.client, "java-signer" + Guard.PUBLIC_SUFFIX));
            Inventory inventory = on.guard.inventory(on.client);
            assertEquals(InventoryKey.MadeUnder.IN_FORCE, one(inventory, publicKey).madeUnder());
            assertEquals(InventoryKey.MadeUnder.OTHER,
                one(inventory, rotated.replaced().uniqueIdentifier()).madeUnder());
        }
    }

    /** What the library writes of its own JSON. */
    private static String exported(String json, int format) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment out = arena.allocate(ValueLayout.ADDRESS);
            Native.check(arena, error -> (int) Native.INVENTORY_EXPORT.invokeExact(
                Native.c(arena, json), format, out, error));
            return Native.owned(out.get(ValueLayout.ADDRESS, 0));
        }
    }

    private static InventoryKey one(Inventory inventory, Id id) {
        List<InventoryKey> found = inventory.keys().stream()
            .filter(key -> key.uniqueIdentifier().equals(id)).toList();
        assertEquals(1, found.size());
        return found.get(0);
    }

    private static void fails(int status, Executable task) {
        AgilityException failed = assertThrows(AgilityException.class, task);
        assertEquals(status, failed.status(), failed.getMessage());
    }

    @Test
    void eachKindOfError() {
        // A server which takes a name twice.
        try (Connected on = new Connected(TestServer.get().forgets)) {
            fails(AgilityException.NOT_FOUND, () -> on.guard.key(on.client, "java-nobody"));
            on.make("dek", "java-twice");
            on.make("dek", "java-twice");
            fails(AgilityException.SEVERAL, () -> on.guard.key(on.client, "java-twice"));
            Id id = on.make("short", "java-errors");
            fails(AgilityException.NOT_AS_RECIPE, () -> on.guard.rotate(on.client, "dek", "java-errors"));
            fails(AgilityException.REFUSED, () -> on.guard.rotate(on.client, "nothing", "java-errors"));
            on.date(id, Tag.PROTECT_STOP_DATE, Duration.ofMinutes(1));
            fails(AgilityException.EXPIRED, () -> on.guard.rotate(on.client, "short", "java-errors"));
            assertFalse(on.sent.contains(Operation.RE_KEY));
            // In the future by more than a clock may be wrong.
            Id early = on.make("dek", "java-early");
            on.date(early, Tag.INITIAL_DATE, Duration.ofDays(-1));
            fails(AgilityException.NOT_KNOWN, () -> on.guard.rotateIfDue(on.client, "dek", "java-early"));
            assertThrows(IllegalArgumentException.class, () -> on.guard.key(on.client, "a\0b"));
        }
    }

    @Test
    void noFailureAfterTheReKeyLosesTheNewKey() {
        try (Connected on = connected()) {
            int before = 0;
            int after = 0;
            for (int number = 0;; number++) {
                String name = "java-stopped-" + number;
                on.make("dek", name);
                int from = number;
                on.before = message -> on.sent.size() >= from ? Verdict.refuse("the program stopped") : null;
                try {
                    Rotated rotated = on.guard.rotate(on.client, "dek", name);
                    assertNotNull(rotated.created().uniqueIdentifier());
                    if (rotated.problems().isEmpty()) {
                        break;
                    }
                    after++;
                    assertEquals(RotationProblem.Kind.UNREAD, rotated.problems().get(0).kind());
                    assertTrue(rotated.problems().get(0).message().contains("the program stopped"));
                } catch (KmipException refused) {
                    before++;
                    assertEquals(ErrorKind.REFUSED, refused.kind());
                    assertFalse(on.sent.contains(Operation.RE_KEY));
                } finally {
                    on.before = null;
                }
            }
            assertTrue(before >= 2 && after >= 2, before + ", " + after);
        }
    }

    /** A rotation in which {@code act} runs before the request that follows the Re-key. */
    private static Rotated during(Connected on, String name, Runnable act) {
        on.make("dek", name);
        on.before = message -> {
            if (on.sent.contains(Operation.RE_KEY)) {
                act.run();
            }
            return null;
        };
        return on.guard.rotate(on.client, "dek", name);
    }

    @Test
    void whatTheProgramClosesOrThrowsUnderWay() throws InterruptedException {
        try (Connected on = connected()) {
            // Closed, the guard refuses the rest; the rotation has its own.
            Rotated rotated = during(on, "java-guard", on.guard::close);
            assertNotNull(rotated.created().uniqueIdentifier());
            assertTrue(rotated.problems().get(0).message().contains("closed"), rotated.problems().toString());
        }
        try (Connected on = connected()) {
            Rotated rotated = during(on, "java-hook", () -> {
                throw new AssertionError("of the program");
            });
            assertNotNull(rotated.created().uniqueIdentifier());
            assertFalse(rotated.problems().isEmpty());
        }
        try (Connected on = connected()) {
            // Another thread closes the client, which waits for this request
            // and may let another one by.
            Thread closes = new Thread(on.client::close);
            Rotated rotated = during(on, "java-client", () -> {
                if (closes.getState() == Thread.State.NEW) {
                    closes.start();
                }
                while (closes.getState() == Thread.State.RUNNABLE) {
                    Thread.onSpinWait();
                }
            });
            assertNotNull(rotated.created().uniqueIdentifier());
            closes.join();
            assertTrue(on.client.isClosed());
        }
        Connected on = connected();
        on.close();
        // Before anything is sent, what is closed says so.
        assertThrows(IllegalStateException.class, () -> on.guard.key(on.client, "java-closed"));
    }

    /** Not what the library makes of it: no key with the name, or an inventory whose keys could not be read. */
    @Test
    void anErrorIsNotTakenForAnotherFailure() {
        try (Connected on = connected()) {
            on.make("dek", "java-error-one");
            on.make("dek", "java-error-two");
            AssertionError error = new AssertionError("of the machine");
            List<Integer> sent = new ArrayList<>();
            // The second request of `operation` throws it.
            IntFunction<Function<Request<?>, Item>> second = operation -> request -> {
                sent.add(request.operation());
                if (request.operation() == operation && Collections.frequency(sent, operation) == 2) {
                    throw error;
                }
                return on.client.sendRaw(request);
            };
            int version = on.client.version().number();
            for (int kind : List.of(Steps.KEY, Steps.ROTATE, Steps.INVENTORY)) {
                sent.clear();
                int during = kind == Steps.INVENTORY ? Operation.GET_ATTRIBUTES : Operation.LOCATE;
                assertSame(error, assertThrows(AssertionError.class, () -> Steps.run(on.guard, version,
                    second.apply(during), on.client::batch, kind, "dek", "java-error-nobody", null)));
                assertEquals(during, sent.get(sent.size() - 1));
            }
            // After the Re-key, the new key is told.
            Function<Request<?>, Item> after = request -> {
                if (on.sent.contains(Operation.RE_KEY)) {
                    throw error;
                }
                return on.client.sendRaw(request);
            };
            on.sent.clear();
            Rotated rotated = Rotated.of(Steps.run(on.guard, version, after, on.client::batch, Steps.ROTATE, "dek",
                "java-error-one", null).json());
            assertNotNull(rotated.created().uniqueIdentifier());
            assertTrue(rotated.problems().get(0).message().contains("of the machine"));
        }
    }

    @Test
    void theInventory() {
        try (Connected on = connected()) {
            Id mine = on.make("dek", "java-inventory");
            Inventory whole = on.guard.inventory(on.client);
            assertTrue(whole.complete());
            InventoryKey key = one(whole, mine);
            assertEquals(ObjectType.SYMMETRIC_KEY, key.objectType());
            assertEquals(State.ACTIVE, key.state());
            assertEquals(CryptographicAlgorithm.AES, key.algorithm());
            assertEquals(256, key.length());
            assertEquals(true, key.quantumSafe());
            assertEquals(List.of("java-inventory"), key.names());
            assertEquals("dek", key.recipe());
            assertEquals(false, key.due());
            assertNull(key.error());
            assertEquals(InventoryKey.MadeUnder.IN_FORCE, key.madeUnder());
            assertEquals(new RulesToday(RulesToday.Answer.ALLOWED, null, null, null), key.today());
            assertEquals("orders", key.policies().get(0).name());
            assertEquals(1, key.policies().get(0).serial());
            on.sent.clear();
            assertEquals(whole, on.guard.inventory(on.client, 1));
            assertEquals(new Inventory(whole.keys(), true), whole);
            assertEquals(new Inventory(whole.keys(), true).hashCode(), whole.hashCode());
            assertTrue(on.sent.stream().filter(sent -> sent == Operation.LOCATE).count() > whole.keys().size());
            assertThrows(IllegalArgumentException.class, () -> on.guard.inventory(on.client, -1));
            assertTrue(whole.csv().startsWith("unique_identifier,object_type,names,"));
            assertTrue(whole.csv().contains("," + "java-inventory,Active,AES,256,yes,"));
            assertTrue(whole.cbom().contains("\"specVersion\": \"1.6\""));
            assertTrue(whole.cbom().contains("\"bom-ref\": \"key:" + mine + "\""));
            // What is written is the keys there are now: those of a server as it said them, and what a
            // program left out or changed.
            assertEquals(exported(whole.json(), 1), whole.csv());
            assertEquals(exported(whole.json(), 2), whole.cbom());
            InventoryKey changed = new InventoryKey(mine, key.objectType(), List.of("an \"other\" \u00e9"),
                State.COMPROMISED, key.algorithm(), key.length(), key.madeUnder(), key.policies(), key.recipe(),
                key.today(), key.due(), key.error(), key.quantumSafe());
            List<String> lines = new Inventory(List.of(changed), true, whole.json()).csv().lines().toList();
            assertEquals(2, lines.size());
            assertTrue(lines.get(1).contains(",\"an \"\"other\"\" \u00e9\",Compromised,AES,256,yes,"), lines.get(1));

            try (Policy stricter = Policy.fromYaml("""
                    format: 1
                    name: orders
                    rules:
                      - rule: no-aes
                        operations: [Create]
                        field: Cryptographic Algorithm
                        deny: AES
                    """)) {
                on.guard.setPolicy(stricter);
            }
            key = one(on.guard.inventory(on.client), mine);
            assertEquals(InventoryKey.MadeUnder.OTHER, key.madeUnder());
            assertEquals(RulesToday.Answer.REFUSED, key.today().answer());
            assertEquals("orders no-aes", key.today().policy() + " " + key.today().rule());
            assertNotNull(key.today().why());

            // Without a list there is no inventory: the client's own error.
            on.before = message -> Verdict.refuse("no more");
            assertTrue(assertThrows(KmipException.class, () -> on.guard.inventory(on.client))
                .getMessage().contains("no more"));
        }
    }

    /** Words and numbers this package does not know, and a key added. */
    @Test
    void aNewerLibraryIsRead() {
        String half = "{\"unique_identifier\":\"a\",\"public_key\":null,\"state\":99,\"public_state\":null}";
        Rotated rotated = Rotated.of((Map<?, ?>) Json.read("{\"created\":" + half + ",\"replaced\":" + half
            + ",\"problems\":[{\"kind\":\"new\",\"message\":\"m\"}],\"x\":1}"));
        assertEquals(99, rotated.state());
        assertEquals(RotationProblem.Kind.OTHER, rotated.problems().get(0).kind());
        InventoryKey key = Inventory.of("""
            {"complete":false,"keys":[{"unique_identifier":"a","object_type":77,"names":[],"state":null,
            "algorithm":2147483649,"length":null,"made_under":"new",
            "policies":[{"name":"n","version":"v","serial":18446744073709551615}],
            "recipe":null,"today":{"rules":"new"},"due":null,"error":"why"}]}""").keys().get(0);
        assertEquals(0x80000001, key.algorithm());
        assertNull(key.quantumSafe());
        assertEquals(InventoryKey.MadeUnder.UNKNOWN, key.madeUnder());
        assertSame(RulesToday.Answer.UNKNOWN, key.today().answer());
        assertNull(key.due());
        assertEquals("18446744073709551615", Long.toUnsignedString(key.policies().get(0).serial()));
    }

    /** The words are those of {@code crates/kmipkit-agility/src/steps.rs}: the names, in lower case. */
    @Test
    void everyWordOfTheLibraryIsKnown() {
        String half = "{\"unique_identifier\":\"a\",\"public_key\":null,\"state\":null,\"public_state\":null}";
        for (RotationProblem.Kind kind : RotationProblem.Kind.values()) {
            Rotated rotated = Rotated.of((Map<?, ?>) Json.read("{\"created\":" + half + ",\"replaced\":" + half
                + ",\"problems\":[{\"kind\":\"" + word(kind) + "\",\"message\":\"m\"}]}"));
            assertEquals(List.of(new RotationProblem(kind, "m")), rotated.problems());
        }
        for (InventoryKey.MadeUnder mark : InventoryKey.MadeUnder.values()) {
            for (RulesToday.Answer rules : RulesToday.Answer.values()) {
                if (mark == InventoryKey.MadeUnder.NOT_ASKED || rules == RulesToday.Answer.NOT_ASKED) {
                    // No word says it: CertificatesTest has the inventory without policies.
                    continue;
                }
                Inventory inventory = Inventory.of("""
                    {"complete":true,"keys":[{"unique_identifier":"a","object_type":2,"names":["n"],"state":2,
                    "algorithm":3,"length":256,"made_under":"%s","policies":[{"name":"p","version":"v","serial":4}],
                    "recipe":"r","today":{"rules":"%s","policy":"p","rule":"r","why":"w"},"due":true,"error":null}]}
                    """.formatted(word(mark), word(rules)));
                assertTrue(inventory.complete());
                InventoryKey key = inventory.keys().get(0);
                assertEquals(mark, key.madeUnder());
                assertEquals(new RulesToday(rules, "p", "r", "w"), key.today());
                assertEquals(List.of(new MarkedPolicy("p", "v", 4)), key.policies());
                assertEquals(true, key.due());
            }
        }
    }

    private static String word(Enum<?> value) {
        return value.name().toLowerCase(java.util.Locale.ROOT).replace('_', ' ');
    }

    private static void set(Arena arena, MemorySegment step, String field, byte[] value) {
        step.set(ValueLayout.ADDRESS, Native.offset(Native.STEP, field),
            arena.allocateFrom(ValueLayout.JAVA_BYTE, value));
        step.set(ValueLayout.JAVA_LONG, Native.offset(Native.STEP, field + "_len"), value.length);
    }

    @Test
    void aRequestThisPackageDoesNotKnow() {
        try (Arena arena = Arena.ofConfined()) {
            byte[] items = Item.structure(Tag.ATTRIBUTES).encode(io.github.kmipkit.Encoding.TTLV);
            MemorySegment step = arena.allocate(Native.STEP);
            step.set(ValueLayout.JAVA_INT, Native.offset(Native.STEP, "operation"), 0x7f);
            set(arena, step, "items", items);
            set(arena, step, "fields", items);
            fails(AgilityException.INTERNAL, () -> Steps.request(step));
            // A request it knows, with a field it does not.
            set(arena, step, "fields", Item.structure(Tag.REQUEST_PAYLOAD, Item.bytes(Tag.DATA, new byte[1]),
                Item.enumeration(Tag.OBJECT_TYPE, 2), Item.text(Tag.COMMENT, "new"))
                .encode(io.github.kmipkit.Encoding.TTLV));
            for (int operation : List.of(Operation.CREATE, Operation.CREATE_KEY_PAIR, Operation.ENCRYPT,
                    Operation.DECRYPT, Operation.SIGN, Operation.SIGNATURE_VERIFY)) {
                step.set(ValueLayout.JAVA_INT, Native.offset(Native.STEP, "operation"), operation);
                fails(AgilityException.INTERNAL, () -> Steps.request(step));
            }
            // One it knows, of a type it does not.
            step.set(ValueLayout.JAVA_INT, Native.offset(Native.STEP, "operation"), Operation.ENCRYPT);
            for (int tag : List.of(Tag.DATA, Tag.IV_COUNTER_NONCE)) {
                set(arena, step, "fields", Item.structure(Tag.REQUEST_PAYLOAD, Item.integer(tag, 1))
                    .encode(io.github.kmipkit.Encoding.TTLV));
                fails(AgilityException.INTERNAL, () -> Steps.request(step));
            }
            // No Maximum Items is not a limit of 0.
            step.set(ValueLayout.JAVA_INT, Native.offset(Native.STEP, "operation"), Operation.LOCATE);
            set(arena, step, "fields", items);
            assertNull(((io.github.kmipkit.LocateRequest) Steps.request(step)).maximumItems());
        }
    }

    /** Of several requests in one message only Encrypt and Decrypt are known: with another, nothing is sent. */
    @Test
    void aRequestThisPackageDoesNotKnowInAMessageOfSeveral() {
        List<Item> messages = new ArrayList<>();
        try (Arena arena = Arena.ofConfined();
             Client client = Client.connect(TestServer.get().options().requestHook(message -> {
                 messages.add(message);
                 return io.github.kmipkit.Verdict.send();
             }))) {
            messages.clear();
            byte[] none = Item.structure(Tag.ATTRIBUTES).encode(io.github.kmipkit.Encoding.TTLV);
            MemorySegment step = arena.allocate(Native.STEP);
            step.set(ValueLayout.JAVA_INT, Native.offset(Native.STEP, "operation"), Operation.ACTIVATE);
            set(arena, step, "items", none);
            set(arena, step, "fields", none);
            step.set(ValueLayout.ADDRESS, Native.offset(Native.STEP, "unique_identifier"), arena.allocateFrom("k"));
            fails(AgilityException.INTERNAL,
                () -> Steps.together(step, Steps.Sender.of(client), sent -> { }));
            assertEquals(List.of(), messages);
        }
    }
}
