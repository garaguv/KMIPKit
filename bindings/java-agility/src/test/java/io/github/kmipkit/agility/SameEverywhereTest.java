package io.github.kmipkit.agility;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.AsyncPool;
import io.github.kmipkit.Client;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.EventKind;
import io.github.kmipkit.Id;
import io.github.kmipkit.IdKind;
import io.github.kmipkit.KmipVersion;
import io.github.kmipkit.RequestHook;
import io.github.kmipkit.Verdict;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.Tag;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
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
    void commonAgilityTwoPoliciesDoNotSignTogether() {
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

    /** The links of a server of KMIP 3.0 may say the name of the object they lead to. */
    @Test
    void commonAgilityLinkByName() throws Exception {
        int port = TestServer.get().another("links-by-name");
        try (Client client = Client.connect(TestServer.get().options().port(port).version(KmipVersion.V3_0))) {
            Id web = Certificates.list(client, Duration.ZERO).certificates().stream()
                .filter(one -> one.names().contains("web")).findFirst().orElseThrow().uniqueIdentifier();
            Id made = Certificates.renew(client, web, new RenewOptions()).created().uniqueIdentifier();
            Renewed again = Certificates.renew(client, web, new RenewOptions());
            assertEquals(List.of(), again.problems());
            assertEquals(made, again.created().uniqueIdentifier());
            assertEquals(made, again.replaced().replacedBy());
            assertEquals(again.replaced().publicKey(), again.created().publicKey());
        }
    }

    /** A server of KMIP 3.0 that names what it finds by reference wants it back so. */
    @Test
    void commonAgilityReferenceStaysOne() throws Exception {
        int port = TestServer.get().another("references");
        try (Policy policy = Policy.fromYaml("""
                format: 1
                name: orders
                recipes:
                  dek:
                    object_type: Symmetric Key
                    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
                  signing:
                    object_type: Key Pair
                    attributes: {Cryptographic Algorithm: ECDSA, Cryptographic Length: 256}
                """);
             Guard guard = Guard.of(policy, Mode.ENFORCE);
             Client client = Client.connect(TestServer.get().options().port(port).version(KmipVersion.V3_0))) {
            Id key = guard.createKey(client, "dek", "orders").uniqueIdentifier();
            assertEquals(IdKind.REFERENCE, key.kind());
            client.activate(key).send();
            assertEquals(key, guard.key(client, "orders"));
            Encrypted kept = Encrypted.of(
                client.encrypt(key, new byte[] {1}).parameters(MigrationTest.gcm()).send(), null, null);
            assertEquals(key, kept.id());
            Rotated rotated = guard.rotate(client, "dek", "orders");
            assertEquals(key, rotated.replaced().uniqueIdentifier());
            assertEquals(guard.key(client, "orders"), rotated.created().uniqueIdentifier());
            // The public key of a pair is found by a link, and named as the pair is.
            Created pair = guard.createKey(client, "signing", "contracts");
            client.activate(pair.uniqueIdentifier()).send();
            client.activate(pair.publicKey()).send();
            rotated = guard.rotate(client, "signing", "contracts");
            assertEquals(pair.publicKey(), rotated.replaced().publicKey());
            assertEquals(IdKind.REFERENCE, rotated.created().publicKey().kind());
            assertEquals(List.of(), rotated.problems());
            assertTrue(guard.inventory(client).keys().stream()
                .allMatch(one -> one.uniqueIdentifier().kind() == IdKind.REFERENCE));
            Id web = Certificates.list(client, Duration.ZERO).certificates().stream()
                .filter(one -> one.names().contains("web")).findFirst().orElseThrow().uniqueIdentifier();
            Renewed renewed = Certificates.renew(client, web, new RenewOptions());
            assertEquals(web, renewed.replaced().uniqueIdentifier());
            assertEquals(IdKind.REFERENCE, renewed.created().uniqueIdentifier().kind());
            // A key the program names so arrives so: the server wants no other.
            String made = key.text();
            String other = guard.createKey(client, "dek", "others").uniqueIdentifier().text();
            Function<Function<String, Id>, String> refused = name -> {
                AgilityException why = assertThrows(AgilityException.class, () -> guard.verifyDual(client,
                    new byte[] {1}, List.of(new KeySignature(name.apply(made), new byte[] {1}, null),
                        new KeySignature(name.apply(other), new byte[] {2}, null))));
                assertEquals(AgilityException.NOT_VERIFIED, why.status(), why.getMessage());
                return why.getMessage();
            };
            assertTrue(refused.apply(Id::of).contains("given as a reference"));
            assertTrue(refused.apply(Id::reference).contains("of one kind"));
            // The text may be of a server: the message says only its kind.
            assertEquals("publicKey is an identifier or a reference, not a NAME",
                assertThrows(IllegalArgumentException.class,
                    () -> new KeySignature(Id.name("orders"), new byte[] {1}, null)).getMessage());
        }
    }

    /** Two recipes whose names C would cut into one. */
    @Test
    void commonAgilityNameWithAZero() {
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
        return cancelled(TestServer.get().port, on.guard.hook(), at, true,
            pool -> on.guard.rotateAsync(pool, "dek", name, null));
    }

    /**
     * Cancels what {@code start} begins while the request that {@code at} chooses is on its way,
     * which is waited for if it {@code makes} an object, and only then.
     */
    private static <T> CompletableFuture<T> cancelled(int port, RequestHook hook, IntPredicate at, boolean makes,
            Function<AsyncPool, CompletableFuture<T>> start) throws Exception {
        CountDownLatch reached = new CountDownLatch(1);
        CountDownLatch go = new CountDownLatch(1);
        CountDownLatch started = new CountDownLatch(1);
        // An answer that has already come when the task goes on to its next request would have the hook
        // of that one run, and wait, in the thread that has to cancel: none is given until it is free.
        AsyncPool pool = AsyncPool.open(TestServer.get().options().port(port).trace(event -> {
            if (event.kind() == EventKind.CALL) {
                try {
                    started.await(20, TimeUnit.SECONDS);
                } catch (InterruptedException why) {
                    throw new IllegalStateException(why);
                }
            }
        }).requestHook(message -> {
            if (at.test(message.find(Tag.OPERATION).enumerationValue())) {
                reached.countDown();
                try {
                    go.await(20, TimeUnit.SECONDS);
                } catch (InterruptedException why) {
                    throw new IllegalStateException(why);
                }
            }
            return hook.check(message);
        }), 1);
        try (pool) {
            CompletableFuture<T> task = start.apply(pool);
            started.countDown();
            assertTrue(reached.await(20, TimeUnit.SECONDS));
            assertEquals(!makes, task.cancel(true));
            assertEquals(!makes, task.isDone());
            go.countDown();
            task.handle((given, why) -> null).get(30, TimeUnit.SECONDS);
            return task;
        }
    }

    /** The {@code number}th request of {@code operation}. */
    private static IntPredicate nth(int number, int operation) {
        AtomicInteger asked = new AtomicInteger();
        return each -> each == operation && asked.incrementAndGet() == number;
    }

    /** Not as half an inventory, nor as a key that is not there. */
    @Test
    void aCancelledTaskEndsAsCancelled() throws Exception {
        int port = TestServer.get().port;
        try (RotationTest.Connected on = RotationTest.connected()) {
            on.make("dek", "java-cancelled-read");
            RequestHook hook = on.guard.hook();
            IntPredicate reading = asked -> asked == Operation.GET_ATTRIBUTES;
            assertTrue(cancelled(port, hook, reading, false, pool -> on.guard.inventoryAsync(pool, 0)).isCancelled());
            assertTrue(cancelled(port, hook, reading, false, pool -> Inventory.readAsync(pool, 0)).isCancelled());
            assertTrue(cancelled(TestServer.get().certificates(), hook, reading, false,
                pool -> Certificates.listAsync(pool, Duration.ZERO, 0)).isCancelled());
            assertTrue(cancelled(port, hook, nth(1, Operation.LOCATE), false,
                pool -> on.guard.keyAsync(pool, "java-nobody")).isCancelled());
            // Whatever the request on its way fails with: here it is the second Locate, which only says more.
            AtomicInteger asked = new AtomicInteger();
            assertTrue(cancelled(port, message -> {
                if (asked.incrementAndGet() == 2) {
                    throw new IllegalStateException("the hook failed");
                }
                return hook.check(message);
            }, nth(2, Operation.LOCATE), true,
                pool -> on.guard.rotateAsync(pool, "dek", "java-nobody", null)).isCancelled());
        }
    }

    /** A renewal that is cancelled asks for nothing more: it has one problem, and not one for each thing not read. */
    @Test
    void aCancelledRenewalDoesNotLoseTheNewCertificate() throws Exception {
        int port = TestServer.get().certificates();
        try (Client client = Client.connect(TestServer.get().options().port(port))) {
            Id old = Certificates.list(client, Duration.ZERO, 0).certificates().stream()
                .filter(one -> one.names().contains("web")).findFirst().orElseThrow().uniqueIdentifier();
            AtomicBoolean made = new AtomicBoolean();
            Renewed renewed = cancelled(port, message -> Verdict.send(), asked -> {
                made.compareAndSet(false, asked == Operation.RE_CERTIFY);
                return made.get() && asked == Operation.GET_ATTRIBUTES;
            }, true, pool -> Certificates.renewAsync(pool, old, new RenewOptions())).join();
            assertEquals(1, renewed.problems().size(), renewed.problems().toString());
            assertEquals(renewed.created().uniqueIdentifier(),
                Certificates.renew(client, old).created().uniqueIdentifier());
        }
    }

    /** The Query names no key: it is cancelled too, and not only what waits for it. */
    @Test
    void commonAgilityCancelledCheckEndsItsRequest() throws Exception {
        CountDownLatch reached = new CountDownLatch(1);
        CountDownLatch go = new CountDownLatch(1);
        CompletableFuture<ErrorKind> ended = new CompletableFuture<>();
        AsyncPool pool = AsyncPool.open(TestServer.get().options().requestHook(message -> {
            reached.countDown();
            try {
                go.await(20, TimeUnit.SECONDS);
            } catch (InterruptedException why) {
                throw new IllegalStateException(why);
            }
            return Verdict.send();
        }).trace(event -> {
            if (event.kind() == EventKind.CALL) {
                ended.complete(event.errorKind());
            }
        }), 1);
        try (pool) {
            Policy policy = only("signing");
            CompletableFuture<KmsReport> check = policy.checkAsync(pool);
            assertTrue(reached.await(20, TimeUnit.SECONDS));
            assertTrue(check.cancel(true));
            assertTrue(check.isCancelled());
            policy.close();
            go.countDown();
            assertEquals(ErrorKind.CANCELLED, ended.get(20, TimeUnit.SECONDS));
        }
    }

    /** A rotation that is cancelled sends nothing more, and gives the new key if there is one. */
    @Test
    void commonAgilityCancelledRotationKeepsTheNewKey() throws Exception {
        try (RotationTest.Connected on = RotationTest.connected()) {
            Id old = on.make("dek", "java-cancelled");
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
