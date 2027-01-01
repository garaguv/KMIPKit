package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.AsynchronousIndicator;
import io.github.kmipkit.spec.HashingAlgorithm;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ForkJoinPool;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/** Cancelling what is several requests, on each kind of thread: it ends, and says what was done. */
@Timeout(60)
class CancelTest {
    private static final Duration OFTEN = Duration.ofMillis(5);

    private static ClientOptions to(String script) {
        int port = Integer.parseInt(TestServer.get().ask("script " + script).substring("script ".length()));
        return TestServer.get().options().port(port).version(KmipVersion.V2_1);
    }

    /** The value of a key that the server of {@code options} makes later. */
    private static byte[] asked(ClientOptions options) {
        try (Client client = Client.connect(options)) {
            return assertThrows(KmipException.class, () -> client.createAesKey(256, KeyPurpose.ENCRYPT)
                .asynchronous(AsynchronousIndicator.OPTIONAL).send()).correlationValue();
        }
    }

    /** A thread whose queue has a task that waits for the same future: to wait must not run it there. */
    @Test
    void onAThreadThatHasATaskWaitingForIt() throws Exception {
        ClientOptions options = to("Create:Defers:100000");
        byte[] value = asked(options);
        ForkJoinPool one = new ForkJoinPool(1);
        try (AsyncPool pool = AsyncPool.open(options, 1)) {
            CompletableFuture<PollResponse> future = pool.waitFor(value, null).every(OFTEN).send();
            boolean cancelled = one.submit(() -> {
                CompletableFuture.supplyAsync(future::join, one);
                return future.cancel(true);
            }).get(20, TimeUnit.SECONDS);
            assertTrue(cancelled);
            assertArrayEquals(value, Cases.cancelled(future).correlationValue());
        } finally {
            one.shutdownNow();
        }
    }

    /** There it cannot wait: the library would never say it. */
    @Test
    void onTheThreadOfTheLibrary() throws Exception {
        ClientOptions options = to("Create:Defers:100000");
        byte[] value = asked(options);
        CountDownLatch chained = new CountDownLatch(1);
        Executor there = task -> {
            try {
                chained.await(20, TimeUnit.SECONDS);
            } catch (InterruptedException stopped) {
                Thread.currentThread().interrupt();
            }
            task.run();
        };
        try (AsyncPool pool = AsyncPool.open(options, 2, there)) {
            CompletableFuture<PollResponse> future = pool.waitFor(value, null).every(OFTEN).send();
            CompletableFuture<Boolean> cancelled = pool.send(new QueryRequest()).thenApply(answer -> {
                assertTrue(Upcalls.onLibraryThread());
                return future.cancel(true);
            });
            chained.countDown();
            assertTrue(cancelled.get(20, TimeUnit.SECONDS));
            assertTrue(future.isCancelled());
        }
    }

    @Test
    void twiceAtOnce() throws Exception {
        ClientOptions options = to("Create:Defers:100000");
        byte[] value = asked(options);
        try (AsyncPool pool = AsyncPool.open(options, 1)) {
            for (int turn = 0; turn < 20; turn++) {
                CompletableFuture<PollResponse> future = pool.waitFor(value, null).every(OFTEN).send();
                CyclicBarrier both = new CyclicBarrier(2);
                CompletableFuture<Boolean> other = new CompletableFuture<>();
                Thread.ofPlatform().daemon().start(() -> {
                    try {
                        both.await(20, TimeUnit.SECONDS);
                        other.complete(future.cancel(true));
                    } catch (Exception failure) {
                        other.completeExceptionally(failure);
                    }
                });
                both.await(20, TimeUnit.SECONDS);
                assertTrue(future.cancel(true));
                assertTrue(other.get(20, TimeUnit.SECONDS));
                assertArrayEquals(value, Cases.cancelled(future).correlationValue());
            }
        }
    }

    @Test
    void withTheThreadInterrupted() {
        ClientOptions options = to("Create:Defers:100000");
        byte[] value = asked(options);
        try (AsyncPool pool = AsyncPool.open(options, 1)) {
            CompletableFuture<PollResponse> future = pool.waitFor(value, null).every(OFTEN).send();
            Thread.currentThread().interrupt();
            boolean cancelled = future.cancel(true);
            assertTrue(Thread.interrupted(), "it stays interrupted");
            assertTrue(cancelled);
            assertArrayEquals(value, Cases.cancelled(future).correlationValue());
        }
    }

    /** What the library ended waits here until the test runs it, once {@code holds}. */
    private static final class Held implements Executor {
        final BlockingQueue<Runnable> waiting = new LinkedBlockingQueue<>();
        volatile boolean holds;

        @Override
        public void execute(Runnable task) {
            if (holds) {
                waiting.add(task);
            } else {
                task.run();
            }
        }

        Runnable next() throws InterruptedException {
            Runnable task = waiting.poll(20, TimeUnit.SECONDS);
            assertNotNull(task, "the library did not answer");
            return task;
        }
    }

    /** The server gives the answer to a <em>Poll</em> once: one that had come is not thrown away. */
    @Test
    void anAnswerThatHadComeIsKept() throws Exception {
        ClientOptions options = to("Create:Defers:0");
        byte[] value = asked(options);
        Held held = new Held();
        try (AsyncPool pool = AsyncPool.open(options, 1, held)) {
            held.holds = true;
            CompletableFuture<PollResponse> future = pool.waitFor(value, null).every(OFTEN).send();
            Runnable delivery = held.next();
            assertFalse(future.cancel(true));
            assertTrue(future.isDone() && !future.isCancelled());
            assertNotNull(future.join());
            delivery.run();
            held.holds = false;
        }
    }

    /** What is chained may ask whether it was sent, on the only thread that the executor has. */
    @Test
    void whetherItWasSentIsKnownToWhatIsChained() throws Exception {
        ExecutorService one = Executors.newSingleThreadExecutor(Thread.ofPlatform().daemon().factory());
        ClientOptions deferred = to("Create:Defers:0");
        byte[] value = asked(deferred);
        try (AsyncPool waits = AsyncPool.open(deferred, 1, one);
             AsyncPool silent = AsyncPool.open(to("Query:Silent"), 1, one)) {
            List<Supplier<CompletableFuture<?>>> requests = List.of(
                () -> waits.waitFor(value, null).every(OFTEN).send(), () -> silent.send(new QueryRequest()));
            for (Supplier<CompletableFuture<?>> request : requests) {
                boolean sent = one.submit(() -> {
                    CompletableFuture<?> future = request.get();
                    // Until the library has its answer, or the server the request.
                    Thread.sleep(500);
                    CompletableFuture<Boolean> told = future.handle((answer, failure) ->
                        AsyncPool.wasSent(future).completeOnTimeout(false, 10, TimeUnit.SECONDS).join());
                    future.cancel(true);
                    return told.join();
                }).get(30, TimeUnit.SECONDS);
                assertTrue(sent);
            }
        } finally {
            one.shutdownNow();
        }
    }

    /** Nor is a part, and the parts go on; and a file that had ended is not followed by the end. */
    @Test
    void aPartThatHadEndedIsKept() throws Exception {
        Held held = new Held();
        try (AsyncPool pool = AsyncPool.open(to("Streams"), 1, held);
             AsyncClient client = pool.acquire().get(20, TimeUnit.SECONDS)) {
            HashRequest sha256 = new HashRequest()
                .cryptographicParameters(new CryptographicParameters().hashingAlgorithm(HashingAlgorithm.SHA_256));
            AsyncParts<HashResponse> parts = client.hashParts(sha256);
            held.holds = true;
            CompletableFuture<Void> added = parts.add(new byte[] {1});
            Runnable delivery = held.next();
            assertFalse(added.cancel(true));
            assertTrue(added.isDone() && !added.isCancelled());
            delivery.run();
            held.holds = false;
            assertEquals(32, parts.finish().get(20, TimeUnit.SECONDS).data().length);

            AsyncParts<HashResponse> file = client.hashParts(sha256);
            held.holds = true;
            CompletableFuture<HashResponse> whole = file.file(Path.of("pom.xml"));
            delivery = held.next();
            assertTrue(whole.cancel(true));
            assertTrue(whole.isCancelled());
            delivery.run();
            assertEquals(List.of(), List.copyOf(held.waiting), "nothing is sent after it");
            held.holds = false;
        }
    }
}
