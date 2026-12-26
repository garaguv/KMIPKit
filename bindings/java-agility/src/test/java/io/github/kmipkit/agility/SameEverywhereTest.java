package io.github.kmipkit.agility;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.AsyncPool;
import io.github.kmipkit.Client;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.Tag;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.TimeUnit;
import java.util.function.IntPredicate;
import org.junit.jupiter.api.Test;

/** What every language does the same: the same failures, and nothing lost. */
class SameEverywhereTest {
    private static Policy only(String recipe) {
        return Policy.fromYaml(
            "format: 1\nname: payments\nrecipes:\n  " + recipe + ":\n    object_type: Key Pair\n");
    }

    /**
     * Each version of the policies has one of the two recipes, and none of
     * them says to sign with both: a change between the two keys does not mix
     * them.
     */
    @Test
    void twoVersionsOfThePoliciesDoNotSignTogether() {
        try (MigrationTest.Connected on = new MigrationTest.Connected(TestServer.get().pairs)) {
            on.make("signing", "java-versions-one");
            on.make("classic", "java-versions-two");
            on.put(only("signing"));
            on.before = message -> {
                on.put(only("classic"));
                return null;
            };
            AgilityException refused = assertThrows(AgilityException.class, () -> on.guard.signDual(on.client,
                List.of(new SignWith("signing", "java-versions-one"), new SignWith("classic", "java-versions-two")),
                new byte[] {1}));
            assertEquals(AgilityException.REFUSED, refused.status(), refused.getMessage());
            assertFalse(on.sent.contains(Operation.SIGN));
        }
    }

    /** A server of KMIP 3.0 that names what it finds by reference wants it back so. */
    @Test
    void aReferenceStaysOne() throws Exception {
        int port = TestServer.get().another("references");
        try (Policy policy = Policy.fromYaml("""
                format: 1
                name: orders
                recipes:
                  dek:
                    object_type: Symmetric Key
                    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
                """);
             Guard guard = Guard.of(policy, Mode.ENFORCE);
             Client client = Client.connect(TestServer.get().options().port(port).versions(KmipVersion.V3_0))) {
            String made = guard.createKey(client, "dek", "orders").uniqueIdentifier();
            client.activate(made).send();
            assertEquals(made, guard.key(client, "orders"));
        }
    }

    /** Two recipes whose names C would cut into one. */
    @Test
    void aNameHasNoZeroCharacter() {
        AgilityException refused = assertThrows(AgilityException.class,
            () -> Policy.fromYaml("format: 1\nname: \"a\\0b\"\n"));
        assertEquals(AgilityException.INVALID_POLICY, refused.status());
        assertTrue(refused.getMessage().contains("zero character"), refused.getMessage());
    }

    /**
     * Each listener asks for a change of the other's, while both run and other threads wait for each
     * of them to end, to change it: none waits for the other.
     */
    @Test
    void twoListenersDoNotWaitForEachOther() throws Exception {
        CyclicBarrier both = new CyclicBarrier(2);
        List<CompletableFuture<Integer>> said = List.of(new CompletableFuture<>(), new CompletableFuture<>());
        try (Policy policy = Policy.fromYaml("""
                format: 1
                name: orders
                rules:
                  - {rule: only-aes-256, field: Cryptographic Length, allow: [256]}
                """)) {
            List<Guard> guards = List.of(Guard.of(policy, Mode.WARN), Guard.of(policy, Mode.WARN));
            for (int index = 0; index < 2; index++) {
                Guard own = guards.get(index);
                Guard other = guards.get(1 - index);
                CompletableFuture<Integer> answer = said.get(index);
                own.onFinding(finding -> {
                    try {
                        Thread.ofPlatform().daemon().start(() -> own.onFinding(null));
                        Thread.sleep(200);
                        both.await(10, TimeUnit.SECONDS);
                        other.onFinding(null);
                        answer.complete(0);
                    } catch (AgilityException refused) {
                        answer.complete(refused.status());
                    } catch (Exception failed) {
                        answer.completeExceptionally(failed);
                    }
                });
                Client client = Client.connect(
                    TestServer.get().options().requestHook(own.hook()));
                Thread.ofPlatform().daemon().start(() -> {
                    try (client) {
                        client.createSymmetricKey(CryptographicAlgorithm.AES, 128).send();
                    }
                });
            }
            for (CompletableFuture<Integer> answer : said) {
                assertEquals(AgilityException.INVALID_ARGUMENT, answer.get(10, TimeUnit.SECONDS));
            }
            guards.forEach(Guard::close);
        }
    }

    /** Cancels a rotation of {@code name} while the request that {@code at} chooses is on its way. */
    private static CompletableFuture<Rotated> cancelled(RotationTest.Connected on, String name, IntPredicate at)
            throws Exception {
        CountDownLatch reached = new CountDownLatch(1);
        CountDownLatch go = new CountDownLatch(1);
        AsyncPool pool = AsyncPool.open(TestServer.get().options().requestHook(message -> {
            if (at.test(message.find(Tag.OPERATION).enumerationValue())) {
                reached.countDown();
                try {
                    go.await(20, TimeUnit.SECONDS);
                } catch (InterruptedException why) {
                    throw new IllegalStateException(why);
                }
            }
            return on.guard.hook().check(message);
        }), 1);
        try (pool) {
            CompletableFuture<Rotated> rotation = on.guard.rotateAsync(pool, "dek", name, null);
            assertTrue(reached.await(20, TimeUnit.SECONDS));
            assertFalse(rotation.cancel(true));
            assertFalse(rotation.isDone());
            go.countDown();
            rotation.handle((rotated, why) -> null).get(30, TimeUnit.SECONDS);
            return rotation;
        }
    }

    /** A rotation that is cancelled sends nothing more, and gives the new key if there is one. */
    @Test
    void aCancelledRotationDoesNotLoseTheNewKey() throws Exception {
        try (RotationTest.Connected on = RotationTest.connected()) {
            String old = on.make("dek", "java-cancelled");
            CompletableFuture<Rotated> early = cancelled(on, "java-cancelled", asked -> asked == Operation.LOCATE);
            assertTrue(early.isCancelled());
            assertThrows(CancellationException.class, early::join);
            assertEquals(old, on.guard.key(on.client, "java-cancelled"));

            Rotated rotated = cancelled(on, "java-cancelled", asked -> asked == Operation.RE_KEY).join();
            assertEquals(old, rotated.replaced().uniqueIdentifier());
            assertFalse(rotated.problems().isEmpty());
            on.client.get(rotated.created().uniqueIdentifier()).send();
        }
    }
}
