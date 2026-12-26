package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.QueryFunction;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/**
 * What a function the library calls (a trace, a transport, a handler) may not
 * do to the object it runs under, and what closing waits for: the C objects
 * must never be freed while a call of the library uses them.
 */
class ReentryTest {
    private static final QueryRequest QUERY =
        new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS));

    /** A client whose transport answers with {@code handler}, on this thread. */
    private static Client loopBack(Handler handler) {
        return Client.over(request -> Kmip.respond(handler, request).reply(), KmipVersion.V3_0);
    }

    /** Runs {@code body}, keeping what it throws. */
    private static void attempt(List<Throwable> thrown, Runnable body) {
        try {
            body.run();
        } catch (Throwable failure) {
            thrown.add(failure);
        }
    }

    private static void allRefused(List<Throwable> thrown) {
        assertFalse(thrown.isEmpty(), "the function was not called");
        for (Throwable failure : thrown) {
            assertInstanceOf(IllegalStateException.class, failure, failure.toString());
        }
    }

    @Test
    void aTraceCannotCloseOrUseItsClient() {
        List<Throwable> thrown = new CopyOnWriteArrayList<>();
        try (Client client = loopBack(new Handler())) {
            client.setTrace(event -> {
                attempt(thrown, client::close);
                attempt(thrown, () -> client.query(QUERY));
                attempt(thrown, () -> client.setTrace(null));
            });
            client.query(QUERY);
            assertFalse(client.isClosed());
            allRefused(thrown);
            // Still a client like any other.
            client.setTrace(null);
            client.query(QUERY);
        }
    }

    @Test
    void aTransportCannotCloseOrUseItsClient() {
        List<Throwable> thrown = new CopyOnWriteArrayList<>();
        AtomicReference<Client> self = new AtomicReference<>();
        Handler handler = new Handler();
        Transport transport = request -> {
            attempt(thrown, () -> self.get().close());
            attempt(thrown, () -> self.get().version());
            return Kmip.respond(handler, request).reply();
        };
        try (Client client = Client.over(transport, KmipVersion.V3_0)) {
            self.set(client);
            client.query(QUERY);
            assertFalse(client.isClosed());
            allRefused(thrown);
        }
    }

    @Test
    void aHandlerCannotUseTheClientItAnswersFor() {
        List<Throwable> thrown = new CopyOnWriteArrayList<>();
        AtomicReference<Client> self = new AtomicReference<>();
        Handler handler = new Handler().onQuery((query, version, answer) -> {
            attempt(thrown, () -> self.get().query(QUERY));
            attempt(thrown, () -> self.get().close());
            return answer;
        });
        try (Client client = loopBack(handler)) {
            self.set(client);
            client.query(QUERY);
            allRefused(thrown);
        }
    }

    @Test
    void aTraceCannotCloseTheBatchBeingSent() {
        List<Throwable> thrown = new CopyOnWriteArrayList<>();
        try (Client client = loopBack(new Handler()); Batch batch = client.batch()) {
            Receipt<QueryResponse> receipt = batch.add(QUERY);
            client.setTrace(event -> {
                attempt(thrown, batch::close);
                attempt(thrown, () -> batch.add(QUERY));
            });
            BatchResults results = batch.send();
            assertTrue(results.get(receipt).operations().size() > 0);
            allRefused(thrown);
            client.setTrace(null);
            // The batch is whole: it can be filled and sent again.
            batch.add(QUERY);
            assertEquals(1, batch.send().size());
        }
    }

    /** A list of a request is the program's code: it may close the batch the request is added to. */
    @Test
    void aBatchClosedByTheRequestAddedIsNotUsed() {
        try (Client client = loopBack(new Handler())) {
            Batch batch = client.batch();
            QueryRequest request = new QueryRequest().queryFunctions(new java.util.AbstractList<>() {
                @Override
                public Integer get(int index) {
                    batch.close();
                    return QueryFunction.QUERY_OPERATIONS;
                }

                @Override
                public int size() {
                    return 1;
                }
            });
            assertThrows(IllegalStateException.class, () -> batch.add(request));
        }
    }

    /** A list that grows each time its size is asked is passed with the length its array has. */
    @Test
    void theLengthOfAListIsReadOnce() {
        int[] asked = {0};
        List<Object> growing = new java.util.AbstractList<>() {
            @Override
            public Object get(int index) {
                return index;
            }

            @Override
            public int size() {
                return ++asked[0];
            }
        };
        @SuppressWarnings({"unchecked", "rawtypes"})
        List<Integer> numbers = (List) growing;
        try (Marshal marshal = new Marshal()) {
            var list = marshal.allocate(Structs.KMIP_U32_LIST);
            marshal.integers(list, 0, numbers);
            assertEquals(1, list.get(java.lang.foreign.ValueLayout.JAVA_LONG, Marshal.LIST_COUNT));
        }
    }

    @Test
    void aTraceCannotCloseThePoolOfItsClientNorWaitForAnother() {
        List<Throwable> thrown = new CopyOnWriteArrayList<>();
        AtomicReference<Pool> self = new AtomicReference<>();
        ClientOptions options = TestServer.get().options().poolWait(Duration.ofSeconds(1)).trace(event -> {
            attempt(thrown, () -> self.get().close());
            attempt(thrown, () -> self.get().get());
        });
        try (Pool pool = Pool.open(options, 1)) {
            self.set(pool);
            try (Client client = pool.get()) {
                assertThrows(KmipException.class, () -> client.get(new GetRequest().uniqueIdentifier("no-such")));
            }
            allRefused(thrown);
            try (Client again = pool.get()) {
                assertEquals(KmipVersion.V2_1, again.version());
            }
        }
    }

    /** A server that connects and says nothing holds no other: the handshakes are apart. */
    @Test
    void aSilentServerHoldsNoOther() throws Exception {
        TestServer test = TestServer.get();
        try (Listener listener = Listener.bind(listenerOptions(test));
                java.net.Socket silent = new java.net.Socket("127.0.0.1", listener.port())) {
            assertEquals("127.0.0.1:" + listener.port(), listener.address());
            CompletableFuture<Client> connecting = CompletableFuture.supplyAsync(() -> Client.connect(
                test.options().port(listener.port()).versions(KmipVersion.V2_1)));
            Incoming first = listener.incoming();
            assertEquals("127.0.0.1:" + silent.getLocalPort(), first.peer());
            Incoming second = listener.incoming();
            assertFalse(second.isClosed());
            try (Connection connection = second.handshake();
                    Client server = connecting.get(30, TimeUnit.SECONDS)) {
                assertEquals(second.peer(), connection.peer());
                assertEquals(KmipVersion.V2_1, server.version());
            }
            // Its handshake closed it.
            assertTrue(second.isClosed());
            second.close();
            assertThrows(IllegalStateException.class, second::handshake);
            assertFalse(first.isClosed());
            first.close();
            assertTrue(first.isClosed());
            assertThrows(IllegalStateException.class, first::handshake);
        }
    }

    @Test
    void aHandlerKnowsWhoAsksAndCannotCloseItsConnection() throws Exception {
        TestServer test = TestServer.get();
        List<Throwable> thrown = new CopyOnWriteArrayList<>();
        List<String> peers = new CopyOnWriteArrayList<>();
        List<byte[]> certificates = new CopyOnWriteArrayList<>();
        AtomicReference<Connection> self = new AtomicReference<>();
        Handler handler = new Handler().onQuery((query, version, answer) -> {
            attempt(thrown, () -> self.get().close());
            attempt(thrown, () -> self.get().serve(new Handler()));
            peers.add(self.get().peer());
            certificates.add(self.get().peerCertificate());
            return answer;
        });
        try (Listener listener = Listener.bind(listenerOptions(test))) {
            CompletableFuture<ServeEnd> served = CompletableFuture.supplyAsync(() -> {
                try (Connection connection = listener.accept()) {
                    self.set(connection);
                    return connection.serve(handler);
                }
            });
            try (Client server = Client.connect(test.options().port(listener.port()).versions(KmipVersion.V2_1))) {
                server.query(QUERY);
            }
            assertEquals(ServeEnd.CLOSED, served.get(30, TimeUnit.SECONDS));
        }
        allRefused(thrown);
        assertTrue(peers.get(0).startsWith("127.0.0.1:"), peers.get(0));
        assertTrue(certificates.get(0).length > 100);
        // And once it is closed; the array is the caller's.
        assertTrue(self.get().isClosed());
        assertEquals(peers.get(0), self.get().peer());
        java.util.Arrays.fill(self.get().peerCertificate(), (byte) 0);
        org.junit.jupiter.api.Assertions.assertArrayEquals(certificates.get(0), self.get().peerCertificate());
    }

    static ListenerOptions listenerOptions(TestServer test) {
        return new ListenerOptions("127.0.0.1:0")
            .certificateFile(test.file("server.pem"))
            .keyFile(test.file("server.key"))
            .caFile(test.file("ca.pem"))
            .timeout(Duration.ofSeconds(10));
    }

    /**
     * Closing a listener interrupts the accept in progress, and returns only
     * once that accept, which still had the listener, has returned.
     */
    @Test
    void closingAListenerInterruptsAndWaitsForAccept() throws Exception {
        TestServer test = TestServer.get();
        Listener listener = Listener.bind(listenerOptions(test));
        AtomicReference<Object> accepted = new AtomicReference<>();
        java.util.concurrent.atomic.AtomicBoolean returnedFirst = new java.util.concurrent.atomic.AtomicBoolean();
        Thread accepting = new Thread(() -> {
            try (Connection connection = listener.accept()) {
                accepted.set(connection.toString());
            } catch (RuntimeException failure) {
                accepted.set(failure);
            }
        }, "accepting");
        accepting.setDaemon(true);
        accepting.start();
        Thread.sleep(300);
        Thread closer = new Thread(() -> {
            listener.close();
            // Its thread may still be leaving accept(), but no longer in the library.
            returnedFirst.set(Arrays.stream(accepting.getStackTrace())
                .noneMatch(frame -> frame.getMethodName().equals("kmip_listener_accept")));
        }, "closer");
        closer.setDaemon(true);
        closer.start();
        closer.join(5_000);
        accepting.join(5_000);
        assertFalse(closer.isAlive(), "close() did not return");
        assertTrue(returnedFirst.get(), "close() returned while accept() was using the listener");
        assertTrue(listener.toString().contains("closed"));
        KmipException closed = assertInstanceOf(KmipException.class, accepted.get());
        assertEquals(ErrorKind.LISTENER_CLOSED, closed.kind());
    }

    /**
     * A future chained on the library's thread sends again while the pool
     * closes: the send fails at once instead of waiting for the close, which
     * waits for that same thread.
     */
    @Test
    void closingAnAsyncPoolDoesNotWaitForItself() throws Exception {
        AsyncPool pool = AsyncPool.open(TestServer.get().options(), 2, Runnable::run);
        GetRequest missing = new GetRequest().uniqueIdentifier("no-such");
        CompletableFuture<GetResponse> chained = pool.get(missing).handle((response, failure) -> pool.get(missing))
            .thenCompose(next -> next);
        Thread closer = new Thread(pool::close, "closer");
        closer.setDaemon(true);
        closer.start();
        closer.join(10_000);
        assertFalse(closer.isAlive(), "close() waits for a send of its own thread");
        Throwable failure = assertThrows(CompletionException.class, chained::join).getCause();
        assertTrue(failure instanceof IllegalStateException || failure instanceof KmipException, failure.toString());
        // After close, sending fails in the future it returns.
        Throwable after = assertThrows(CompletionException.class, () -> pool.get(missing).join()).getCause();
        assertInstanceOf(IllegalStateException.class, after);
        assertEquals("AsyncPool[closed]", pool.toString());
    }

    /** An asynchronous pool is closed by any function but those on the thread of one, and its own hook. */
    @Test
    void onlyWhatWouldWaitForItselfCannotCloseAnAsyncPool() {
        List<Throwable> thrown = new CopyOnWriteArrayList<>();
        AsyncPool unrelated = AsyncPool.open(TestServer.get().options(), 1);
        try (Client client = loopBack(new Handler())) {
            client.setTrace(event -> attempt(thrown, unrelated::close));
            client.query(QUERY);
        }
        assertEquals(List.of(), thrown);
        assertEquals("AsyncPool[closed]", unrelated.toString());

        AsyncPool pool = AsyncPool.open(TestServer.get().options(), 1);
        pool.setRequestHook(message -> {
            attempt(thrown, pool::close);
            return Verdict.send();
        });
        // On this thread, then on the library's.
        assertTimeoutPreemptively(Duration.ofSeconds(30), () -> pool.validateRequest(QUERY));
        assertEquals(1, thrown.size());
        pool.query(QUERY).join();
        assertEquals(2, thrown.size());
        allRefused(thrown);
        pool.close();
    }

    /** What is closed between the two things its text asks of it says so. */
    @Test
    void theTextOfAClientClosedMeanwhile() throws Exception {
        CountDownLatch asked = new CountDownLatch(1);
        CountDownLatch answer = new CountDownLatch(1);
        Client client = Client.over(request -> {
            asked.countDown();
            answer.await();
            return Kmip.respond(new Handler(), request).reply();
        }, KmipVersion.V3_0);
        Thread.ofPlatform().daemon().start(() -> client.query(QUERY));
        assertTrue(asked.await(10, TimeUnit.SECONDS));
        // Both wait for the call to end, the close first.
        waiting(Thread.ofPlatform().daemon().start(client::close));
        CompletableFuture<String> text = new CompletableFuture<>();
        waiting(Thread.ofPlatform().daemon().start(() -> {
            try {
                text.complete(client.toString());
            } catch (RuntimeException failure) {
                text.completeExceptionally(failure);
            }
        }));
        answer.countDown();
        assertEquals("Client[closed]", text.get(10, TimeUnit.SECONDS));
    }

    private static void waiting(Thread thread) throws InterruptedException {
        for (int i = 0; i < 1000 && thread.getState() != Thread.State.WAITING; i++) {
            Thread.sleep(10);
        }
        assertEquals(Thread.State.WAITING, thread.getState());
    }

    /** Each get that waits for the only connection ends, though what the first was given is never closed. */
    @Test
    void closingAPoolEndsTheGetsThatWait() throws Exception {
        Pool pool = Pool.open(TestServer.get().options(), 1);
        Client lent = pool.get();
        List<CompletableFuture<Client>> waiting = new java.util.ArrayList<>();
        for (int i = 0; i < 3; i++) {
            CompletableFuture<Client> got = new CompletableFuture<>();
            waiting.add(got);
            Thread.ofPlatform().daemon().start(() -> {
                try {
                    got.complete(pool.get());
                } catch (RuntimeException failure) {
                    got.completeExceptionally(failure);
                }
            });
        }
        Thread.sleep(300);
        Thread closer = Thread.ofPlatform().daemon().start(pool::close);
        closer.join(10_000);
        assertFalse(closer.isAlive(), "close() did not return");
        assertTrue(lent.isClosed());
        for (CompletableFuture<Client> got : waiting) {
            Throwable refused = assertThrows(java.util.concurrent.ExecutionException.class,
                () -> got.get(10, java.util.concurrent.TimeUnit.SECONDS)).getCause();
            assertInstanceOf(IllegalStateException.class, refused);
            assertEquals("the pool is closed", refused.getMessage());
        }
        assertThrows(IllegalStateException.class, pool::get);
        assertEquals("Pool[closed]", pool.toString());
        pool.close();
    }
}
