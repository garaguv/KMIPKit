package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.QueryFunction;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.types.CredentialUsernameAndPassword;
import java.lang.ref.WeakReference;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/** A client kept from an asynchronous pool (tests/c/abi.c, test_async_client). */
class AsyncClientTest {
    private static final QueryRequest QUERY =
        new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS));

    private static void allBack(AsyncPool pool) throws InterruptedException {
        for (int i = 0; i < 3000 && pool.inUse() != 0; i++) {
            Thread.sleep(10);
        }
        assertEquals(0, pool.inUse());
        // Every connection can be had again.
        List<CompletableFuture<AsyncClient>> all =
            java.util.stream.IntStream.range(0, pool.size()).mapToObj(i -> pool.get()).toList();
        all.forEach(client -> assertFalse(client.join().isClosed()));
        assertEquals(pool.size(), pool.inUse());
        all.forEach(client -> client.join().close());
    }

    @Test
    void oneConnectionForSeveralRequests() throws Exception {
        TestServer server = TestServer.get();
        AtomicInteger traced = new AtomicInteger();
        try (AsyncPool pool = AsyncPool.open(server.options().poolWait(Duration.ofMillis(50)), 1)) {
            AsyncClient kept = pool.get().join();
            assertEquals(1, pool.inUse());
            assertEquals(1, kept.size());
            assertEquals(pool.version(), kept.version());
            assertTrue(kept.toString().startsWith("AsyncClient["), kept.toString());
            // What is changed on it is its own.
            kept.setTrace(event -> traced.incrementAndGet());
            kept.addCredential(new CredentialUsernameAndPassword().username("eva").password("hunter2").item());
            CompletableFuture<QueryResponse> first = kept.query(QUERY);
            CompletableFuture<QueryResponse> second = kept.query(QUERY);
            assertFalse(first.join().operations().isEmpty());
            assertFalse(second.join().operations().isEmpty());
            try (Batch batch = kept.batch()) {
                Receipt<QueryResponse> asked = batch.add(QUERY);
                assertTrue(batch.sendAsync().join().succeeded(asked));
            }
            assertTrue(kept.previewRequest(QUERY).contains("Credential"));
            assertFalse(pool.previewRequest(QUERY).contains("Credential"));
            assertTrue(traced.get() > 0);

            // The only connection is taken, for the pool and for the client.
            assertEquals(ErrorKind.POOL_TIMEOUT, failure(pool.get()).kind());
            assertEquals(ErrorKind.INVALID_ARGUMENT, failure(kept.get()).kind());

            kept.close();
            kept.close();
            assertTrue(kept.isClosed());
            assertEquals("AsyncClient[closed]", kept.toString());
            assertInstanceOf(IllegalStateException.class,
                assertThrows(CompletionException.class, () -> kept.query(QUERY).join()).getCause());
            int before = traced.get();
            pool.query(QUERY).join();
            assertEquals(before, traced.get());
            allBack(pool);
        }
    }

    private static KmipException failure(CompletableFuture<?> future) {
        return assertInstanceOf(KmipException.class,
            assertThrows(CompletionException.class, future::join).getCause());
    }

    @Test
    void aClientNobodyWaitsForGoesBack() throws Exception {
        TestServer server = TestServer.get();
        LinkedBlockingQueue<Runnable> held = new LinkedBlockingQueue<>();
        try (AsyncPool pool = AsyncPool.open(server.options(), 2, held::add)) {
            // It has arrived, and the future does not have it yet.
            CompletableFuture<AsyncClient> late = pool.get();
            Runnable complete = held.take();
            assertEquals(1, pool.inUse());
            assertTrue(late.cancel(true));
            complete.run();
            assertEquals(0, pool.inUse());
        }
        try (AsyncPool pool = AsyncPool.open(server.options(), 2)) {
            for (int turn = 0; turn < 200; turn++) {
                CompletableFuture<AsyncClient> asked = pool.get();
                if (turn % 2 == 0) {
                    Thread.sleep(0, turn * 1000);
                }
                if (!asked.cancel(true)) {
                    asked.join().close();
                }
            }
            allBack(pool);
        }
    }

    @Test
    void aForgottenClientGoesBack() throws Exception {
        try (AsyncPool pool = AsyncPool.open(TestServer.get().options(), 1)) {
            WeakReference<AsyncClient> lost = forget(pool);
            for (int i = 0; i < 200 && (lost.get() != null || pool.inUse() != 0); i++) {
                System.gc();
                Thread.sleep(20);
            }
            assertNull(lost.get());
            allBack(pool);
        }
    }

    private static WeakReference<AsyncClient> forget(AsyncPool pool) {
        AsyncClient client = pool.get().join();
        client.setTrace(event -> client.isClosed());
        client.query(QUERY).join();
        return new WeakReference<>(client);
    }

    /** From the library's thread too; and closing the pool closes those it lent. */
    @Test
    void itClosesOnTheLibrarysThreadAndWithItsPool() {
        TestServer server = TestServer.get();
        AsyncPool pool = AsyncPool.open(server.options(), 2, Runnable::run);
        AsyncClient first = pool.get().join();
        first.query(QUERY).thenRun(first::close).join();
        assertTrue(first.isClosed());
        AsyncClient second = pool.get().join();
        CompletableFuture<QueryResponse> underWay = second.query(QUERY);
        pool.close();
        assertTrue(second.isClosed());
        assertFalse(underWay.join().operations().isEmpty());
    }
}
