package io.github.kmipkit.agility;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.AsyncPool;
import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.Event;
import io.github.kmipkit.EventKind;
import io.github.kmipkit.TraceContext;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;

/**
 * The same tasks over an asynchronous pool: what they give, and that the
 * caller has its thread back meanwhile.
 */
class AsyncTest {
    private static final Duration MONTH = Duration.ofDays(30);

    private static AsyncPool pool(Guard guard, int port) {
        return AsyncPool.open(TestServer.get().options().port(port).requestHook(guard.hook()), 2);
    }

    /** What {@code task} gives: a task that never ends fails the test. */
    private static <T> T given(CompletableFuture<T> task) throws Exception {
        return task.get(30, TimeUnit.SECONDS);
    }

    private static void fails(int status, CompletableFuture<?> task) {
        Throwable why = assertThrows(ExecutionException.class, () -> given(task)).getCause();
        assertEquals(status, assertInstanceOf(AgilityException.class, why).status(), why.getMessage());
    }

    private static List<String> ids(Inventory inventory) {
        return inventory.keys().stream().map(InventoryKey::uniqueIdentifier).toList();
    }

    @Test
    void keysOverAPool() throws Exception {
        try (RotationTest.Connected on = RotationTest.connected()) {
            Guard guard = on.guard;
            AsyncPool pool = pool(guard, TestServer.get().port);
            try (pool) {
                String old = given(guard.createKeyAsync(pool, "dek", "java-async")).uniqueIdentifier();
                on.client.activate(old).send();
                assertEquals(old, given(guard.keyAsync(pool, "java-async")));
                assertNull(given(guard.rotateIfDueAsync(pool, "dek", "java-async", null)));

                Rotated rotated = given(guard.rotateAsync(pool, "dek", "java-async", null));
                assertEquals(List.of(), rotated.problems());
                assertEquals(old, rotated.replaced().uniqueIdentifier());
                assertEquals(guard.key(on.client, "java-async"), rotated.created().uniqueIdentifier());

                Inventory inventory = given(guard.inventoryAsync(pool, 1));
                assertTrue(inventory.complete());
                assertEquals(ids(guard.inventory(on.client)), ids(inventory));
                assertEquals(ids(Inventory.read(on.client)), ids(given(Inventory.readAsync(pool, 0))));
                fails(AgilityException.NOT_FOUND, guard.rotateAsync(pool, "dek", "java-async-nobody", null));
                // A recipe the policies do not have fails what is returned: nothing is thrown here.
                CompletableFuture<?> unknown = guard.createKeyAsync(pool, "no-such-recipe", "java-async-none");
                assertInstanceOf(AgilityException.class,
                    assertThrows(ExecutionException.class, () -> given(unknown)).getCause());
            }
            // At once, as every call of a closed pool.
            assertThrows(IllegalStateException.class, () -> guard.keyAsync(pool, "java-async"));
        }
    }

    /** The hook holds the first request: the call has returned all the same. */
    @Test
    void theCallerIsNotBlocked() throws Exception {
        CountDownLatch held = new CountDownLatch(1);
        try (RotationTest.Connected on = RotationTest.connected()) {
            on.make("dek", "java-async-held");
            ClientOptions options = TestServer.get().options().requestHook(message -> {
                try {
                    held.await(20, TimeUnit.SECONDS);
                } catch (InterruptedException why) {
                    throw new IllegalStateException(why);
                }
                return on.guard.hook().check(message);
            });
            try (AsyncPool pool = AsyncPool.open(options, 1)) {
                CompletableFuture<Rotated> rotation = on.guard.rotateAsync(pool, "dek", "java-async-held", null);
                assertFalse(rotation.isDone());
                held.countDown();
                assertEquals(List.of(), given(rotation).problems());
            }
        }
    }

    @Test
    void migrationOverAPool() throws Exception {
        try (MigrationTest.Connected on = MigrationTest.connected()) {
            Guard guard = on.guard;
            Encrypted kept = on.encrypted("java-async-data");
            String old = on.old("dek", "java-async-old");
            on.make("signing", "java-async-one");
            on.make("classic", "java-async-two");
            try (AsyncPool pool = pool(guard, TestServer.get().pairs)) {
                assertNotNull(given(guard.createKeyAsync(pool, "signing", "java-async-pair")).publicKey());
                Rotated migrated = given(guard.migrateAsync(pool, "dek", "java-async-old"));
                assertEquals(List.of(), migrated.problems());
                assertEquals(old, migrated.replaced().uniqueIdentifier());
                assertNull(given(guard.migrateAsync(pool, "dek", "java-async-old")));

                // Several requests in one message.
                Encrypted moved = given(
                    guard.reencryptAsync(pool, "dek", "java-async-data", kept,
                        new ReencryptOptions().cryptographicParameters(MigrationTest.gcm())));
                assertEquals(guard.key(on.client, "java-async-data"), moved.uniqueIdentifier());
                on.reads(moved);

                byte[] text = "contract".getBytes(StandardCharsets.UTF_8);
                List<KeySignature> signed = given(guard.signDualAsync(pool,
                    List.of(new SignWith("signing", "java-async-one"), new SignWith("classic", "java-async-two")),
                    text));
                for (SignatureCheck check : given(guard.verifyDualAsync(pool, text, signed, new VerifyOptions()))) {
                    assertEquals(SignatureCheck.State.VALID, check.state());
                }
                fails(AgilityException.NOT_VERIFIED,
                    guard.verifyDualAsync(pool, new byte[] {1}, signed, new VerifyOptions()));
            }
        }
    }

    @Test
    void certificatesOverAPool() throws Exception {
        ClientOptions options = TestServer.get().options().port(TestServer.get().certificates());
        try (Client client = Client.connect(options); AsyncPool pool = AsyncPool.open(options, 1)) {
            CertificateInventory found = given(Certificates.listAsync(pool, MONTH, 0));
            assertEquals(3, found.certificates().size());
            assertEquals(Certificates.list(client, MONTH).certificates(), found.certificates());
            String old = found.certificates().stream().filter(one -> one.names().contains("web"))
                .findFirst().orElseThrow().uniqueIdentifier();
            Renewed renewed = given(Certificates.renewAsync(pool, old, new RenewOptions()));
            assertEquals(List.of(), renewed.problems());
            assertEquals(old, renewed.replaced().uniqueIdentifier());
            assertTrue(renewed.created().names().contains("web"));
        }
    }

    /** A trace that keeps a text of the thread, as one of OpenTelemetry keeps its context. */
    private static final class Kept implements Consumer<Event>, TraceContext {
        final ThreadLocal<String> now = new ThreadLocal<>();
        final List<String> calls = new CopyOnWriteArrayList<>();

        @Override
        public void accept(Event event) {
            if (event.kind() == EventKind.CALL) {
                calls.add(String.valueOf(now.get()));
            }
        }

        @Override
        public Object current() {
            return String.valueOf(now.get());
        }

        @Override
        public Scope enter(Object made) {
            String before = now.get();
            now.set((String) made);
            return () -> now.set(before);
        }
    }

    /** Every request of a task, those after the first too, is told as where the task was started. */
    @Test
    void everyRequestOfATaskIsOfWhereItWasStarted() throws Exception {
        try (RotationTest.Connected on = RotationTest.connected()) {
            on.make("dek", "java-async-traced");
            Kept kept = new Kept();
            try (AsyncPool pool = pool(on.guard, TestServer.get().port)) {
                pool.setTrace(kept);
                kept.now.set("task");
                CompletableFuture<Rotated> rotation = on.guard.rotateAsync(pool, "dek", "java-async-traced", null);
                kept.now.remove();
                assertEquals(List.of(), given(rotation).problems());
            }
            assertTrue(kept.calls.size() > 1, kept.calls.toString());
            assertEquals(List.of("task"), kept.calls.stream().distinct().toList());
        }
    }
}
