package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.ItemType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.spec.UniqueIdentifier;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;

/** Without waiting (tests/c/abi.c, test_async). */
class AsyncPoolTest {
    private static final int KEYS = 6;

    @AfterAll
    static void everythingCreatedWasDestroyed() {
        assertEquals(0, TestServer.get().stored());
    }

    private static CreateRequest aesKey() {
        return new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY).attributes(new Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256));
    }

    /**
     * Checking and previewing a request need no connection of the pool: they
     * work from the library's thread, inside the completion of another
     * request, while the one connection of the pool is that request's.
     */
    @Test
    void validateAndPreviewNeedNoConnection() throws Exception {
        GetRequest ask = new GetRequest().uniqueIdentifier("a-key");
        AtomicReference<AsyncPool> self = new AtomicReference<>();
        AtomicReference<Throwable> failure = new AtomicReference<>();
        List<String> previews = new CopyOnWriteArrayList<>();
        // The futures complete inside the completion, on the library's thread.
        Executor inCompletion = command -> {
            try {
                self.get().validateRequest(ask);
                previews.add(self.get().previewRequest(ask));
            } catch (Throwable thrown) {
                failure.set(thrown);
            }
            command.run();
        };
        try (AsyncPool pool = AsyncPool.open(TestServer.get().options(), 1, inCompletion)) {
            self.set(pool);
            pool.send(new DiscoverVersionsRequest()).get(30, TimeUnit.SECONDS);
        }
        assertNull(failure.get());
        assertEquals(1, previews.size());
        assertTrue(previews.get(0).contains("a-key"), previews.get(0));
    }

    @Test
    void manyRequestsInFlight() throws Exception {
        List<CompletableFuture<DestroyResponse>> destroyed = new ArrayList<>();
        CompletableFuture<GetResponse> refused;
        CompletableFuture<BatchResults> batched;
        Receipt<CreateResponse> created;
        Receipt<DestroyResponse> gone;
        try (AsyncPool pool = AsyncPool.open(TestServer.get().options(), 3)) {
            assertEquals(KmipVersion.V2_1, pool.version());
            assertEquals(3, pool.size());
            assertEquals(1, pool.idle());

            // A request is checked and read before it goes through the pool, too.
            GetRequest ask = new GetRequest().uniqueIdentifier("a-key");
            pool.validateRequest(ask);
            assertTrue(pool.previewRequest(ask).contains("a-key"));
            KmipException notIn = assertThrows(KmipException.class,
                () -> pool.validateRequest(new GetRequest().uniqueIdentifier(Id.name("a-key"))));
            assertTrue(notIn.isNotInVersion());
            assertEquals(1, pool.idle());

            // A future may give the pool more to do.
            for (int i = 0; i < KEYS; i++) {
                destroyed.add(pool.send(aesKey()).thenCompose(response ->
                    pool.send(new DestroyRequest().uniqueIdentifier(response.uniqueIdentifier()))));
            }
            refused = pool.send(new GetRequest().uniqueIdentifier("no-such-object"));

            // A batch: create a key and destroy it, the second naming the first.
            try (Batch batch = pool.batch()) {
                created = batch.add(aesKey());
                gone = batch.add(new DestroyRequest()
                    .uniqueIdentifier(Id.placeholder(UniqueIdentifier.ID_PLACEHOLDER)));
                batched = batch.sendAsync();
            }
            // The futures chained above complete before the pool is closed.
            CompletableFuture.allOf(destroyed.toArray(CompletableFuture[]::new)).get(30, TimeUnit.SECONDS);
        }
        for (CompletableFuture<DestroyResponse> future : destroyed) {
            assertTrue(future.isDone() && !future.isCompletedExceptionally());
        }
        // Closing the pool waited for every answer.
        CompletionException failure = assertThrows(CompletionException.class, refused::join);
        KmipException server = assertInstanceOf(KmipException.class, failure.getCause());
        assertEquals(ErrorKind.SERVER, server.kind());
        assertTrue(server.resultReason() != 0);
        BatchResults results = batched.get(30, TimeUnit.SECONDS);
        assertEquals(2, results.size());
        assertEquals(results.get(created).uniqueIdentifier(), results.get(gone).uniqueIdentifier());
    }

    /** A batch the pool cannot take any more keeps its requests, as the library does. */
    @Test
    void aBatchOfAClosedPoolKeepsItsRequests() {
        AsyncPool pool = AsyncPool.open(TestServer.get().options(), 1);
        try (Batch batch = pool.batch()) {
            batch.add(new DiscoverVersionsRequest());
            pool.close();
            CompletionException failure = assertThrows(CompletionException.class, batch.sendAsync()::join);
            assertInstanceOf(IllegalStateException.class, failure.getCause());
            assertEquals("Batch[1 requests]", batch.toString());
        } finally {
            pool.close();
        }
    }

    /**
     * A raw send through the pool gives the payload as the server sent it:
     * the attribute the server of the test writes against KMIP (a Short Unique
     * Identifier as a Text String) is there, whether nobody, the call or the
     * pool's settings say to keep such attributes apart.
     */
    @Test
    void aRawSendGivesThePayloadWhole() throws Exception {
        String id;
        try (Client client = Client.connect(TestServer.get().options())) {
            id = ClientTest.createKey(client, "java-async-raw");
        }
        GetAttributesRequest attributesOf = new GetAttributesRequest().uniqueIdentifier(id);
        Call keep = new Call().unreadableAttributes(UnreadableAttributes.KEEP);
        try (AsyncPool kept = AsyncPool.open(TestServer.get().options()
                .unreadableAttributes(UnreadableAttributes.KEEP), 1);
             AsyncPool pool = AsyncPool.open(TestServer.get().options(), 2)) {
            List<CompletableFuture<Item>> payloads = List.of(
                pool.sendRaw(attributesOf),
                pool.sendRaw(attributesOf, keep),
                kept.sendRaw(attributesOf));
            for (CompletableFuture<Item> payload : payloads) {
                Item item = payload.get(30, TimeUnit.SECONDS);
                assertEquals(Tag.RESPONSE_PAYLOAD, item.tag());
                Item shortId = item.child(Tag.ATTRIBUTES).child(Tag.SHORT_UNIQUE_IDENTIFIER);
                assertEquals(ItemType.TEXT_STRING, shortId.type());
            }
            // A typed answer does set it apart.
            assertEquals(1, kept.send(attributesOf).get(30, TimeUnit.SECONDS)
                .unreadAttributes().size());
            // A refusal of the server is an error as always.
            CompletionException refused = assertThrows(CompletionException.class,
                () -> pool.sendRaw(new GetRequest().uniqueIdentifier("no-such-object")).join());
            assertEquals(ErrorKind.SERVER, assertInstanceOf(KmipException.class, refused.getCause()).kind());
            Item got = pool.sendRaw(new GetRequest().uniqueIdentifier(id)).get(30, TimeUnit.SECONDS);
            assertEquals(ObjectType.SYMMETRIC_KEY, got.child(Tag.OBJECT_TYPE).enumerationValue());
            pool.send(new DestroyRequest().uniqueIdentifier(id)).get(30, TimeUnit.SECONDS);
        }
    }

    /** KmipException.from looks only into the wrappers of futures. */
    @Test
    void aFailureIsUnwrappedFromTheWrappersOfFutures() {
        KmipException error = new KmipException(ErrorKind.SERVER, "refused");
        assertSame(error, KmipException.from(error).orElseThrow());
        assertSame(error, KmipException.from(new CompletionException(error)).orElseThrow());
        assertSame(error, KmipException.from(new ExecutionException(error)).orElseThrow());
        assertSame(error,
            KmipException.from(new CompletionException(new ExecutionException(error))).orElseThrow());
        assertFalse(KmipException.from(new IllegalStateException(error)).isPresent());
        assertFalse(KmipException.from(new CompletionException(new IllegalStateException("closed"))).isPresent());
        assertFalse(KmipException.from(new CompletionException((Throwable) null)).isPresent());
        assertFalse(KmipException.from(null).isPresent());
        class Wrapping extends CompletionException {
            private static final long serialVersionUID = 1L;
        }
        Wrapping first = new Wrapping();
        Wrapping second = new Wrapping();
        first.initCause(second);
        second.initCause(first);
        assertFalse(KmipException.from(first).isPresent());
    }

    @Test
    void aRequestTheLibraryCannotReadFailsTheFutureAtOnce() {
        try (AsyncPool pool = AsyncPool.open(TestServer.get().options(), 1)) {
            CompletableFuture<GetResponse> wrong = pool.send(new GetRequest().uniqueIdentifier("x"),
                new Call().asynchronous(77));
            assertTrue(wrong.isCompletedExceptionally());
            assertEquals(0, pool.inFlight());
        }
    }

    /** A future ends, and not on the library's thread, whatever an executor that does not take it throws. */
    @Test
    void anExecutorThatRefusesDoesNotHoldThePool() throws Exception {
        GetRequest ask = new GetRequest().uniqueIdentifier("no-such-object");
        for (RuntimeException thrown : List.of(new java.util.concurrent.RejectedExecutionException("full"),
                new IllegalStateException("no"))) {
            java.util.concurrent.CountDownLatch chained = new java.util.concurrent.CountDownLatch(1);
            Executor refusing = completion -> {
                try {
                    // What is chained below is so before the future completes.
                    chained.await(10, TimeUnit.SECONDS);
                } catch (InterruptedException nobodyDoes) {
                    Thread.currentThread().interrupt();
                }
                throw thrown;
            };
            AsyncPool pool = AsyncPool.open(TestServer.get().options(), 1, refusing);
            CompletableFuture<Throwable> second = pool.send(ask)
                .handle((response, failure) -> KmipException.from(
                    assertThrows(ExecutionException.class, () -> pool.send(ask).get(10, TimeUnit.SECONDS))).orElseThrow());
            chained.countDown();
            assertInstanceOf(KmipServerException.class, second.get(20, TimeUnit.SECONDS));
            pool.close();
        }
    }

    /** A second close, while the first waits for an answer, waits too. */
    @Test
    void everyCloseWaitsForTheAnswers() throws Exception {
        CompletableFuture<byte[]> answer = new CompletableFuture<>();
        AtomicReference<byte[]> asked = new AtomicReference<>();
        AsyncPool pool = AsyncPool.over(request -> {
            asked.set(request.clone());
            return answer;
        }, KmipVersion.V2_1);
        CompletableFuture<QueryResponse> query = pool.send(new QueryRequest().queryFunctions(List.of(1)));
        List<Thread> closing = new ArrayList<>();
        for (int i = 0; i < 2; i++) {
            closing.add(Thread.ofPlatform().daemon().start(pool::close));
            Thread.sleep(300);
        }
        for (Thread one : closing) {
            assertTrue(one.isAlive(), "it returned while a request was in flight");
        }
        answer.complete(Kmip.respond(new Handler(), asked.get()).reply());
        for (Thread one : closing) {
            one.join(10_000);
            assertFalse(one.isAlive(), "it did not return");
        }
        query.get(10, TimeUnit.SECONDS);
    }

    @Test
    void closingFromTheLibrarysThreadIsRefused() throws Exception {
        // The attempt is made by the executor, which the pool calls on its
        // own thread to complete each future. A stage added to the future
        // would not do: if the answer came first, it would run on this
        // thread instead.
        AtomicReference<AsyncPool> opened = new AtomicReference<>();
        CompletableFuture<Throwable> refused = new CompletableFuture<>();
        Executor closing = completion -> {
            try {
                opened.get().close();
                refused.complete(null);
            } catch (IllegalStateException expected) {
                refused.complete(expected);
            }
            completion.run();
        };
        AsyncPool pool = AsyncPool.open(TestServer.get().options(), 1, closing);
        opened.set(pool);
        try {
            pool.send(new GetRequest().uniqueIdentifier("no-such-object"));
            assertInstanceOf(IllegalStateException.class, refused.get(30, TimeUnit.SECONDS));
        } finally {
            pool.close();
        }
    }
}
