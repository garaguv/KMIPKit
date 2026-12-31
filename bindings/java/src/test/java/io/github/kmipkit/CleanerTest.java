package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.ref.WeakReference;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

/** What is not closed is freed by the garbage collector, without a crash. */
class CleanerTest {
    /** The library closes the transport of a client when it frees the client, and only then. */
    @Test
    void aForgottenClientIsFreedOnceItsCallEnds() throws Exception {
        CountDownLatch asked = new CountDownLatch(1);
        CountDownLatch answer = new CountDownLatch(1);
        CountDownLatch freed = new CountDownLatch(1);
        CompletableFuture<QueryResponse> answered = new CompletableFuture<>();
        Thread.ofPlatform().daemon().start(() -> {
            try {
                answered.complete(Client.over(new Transport() {
                    @Override
                    public byte[] exchange(byte[] request) throws InterruptedException {
                        asked.countDown();
                        answer.await();
                        return Kmip.respond(new Handler(), request).reply();
                    }

                    @Override
                    public void close() {
                        freed.countDown();
                    }
                }, KmipVersion.V3_0).query(new QueryRequest().queryFunctions(List.of(1))));
            } catch (RuntimeException failure) {
                answered.completeExceptionally(failure);
            }
        });
        assertTrue(asked.await(10, TimeUnit.SECONDS));
        for (int i = 0; i < 10; i++) {
            System.gc();
            assertTrue(!freed.await(20, TimeUnit.MILLISECONDS), "it was freed during its call");
        }
        answer.countDown();
        answered.get(10, TimeUnit.SECONDS);
        for (int i = 0; i < 200 && freed.getCount() > 0; i++) {
            System.gc();
            freed.await(20, TimeUnit.MILLISECONDS);
        }
        assertTrue(freed.getCount() == 0, "it was never freed");
    }

    /** Also when their own functions refer to them. */
    @Test
    void forgottenHandlesAreFreed() throws Exception {
        TestServer server = TestServer.get();
        int registered = Upcalls.registered();
        List<WeakReference<Object>> lost = forget(server);
        for (int i = 0; i < 200 && (lost.stream().anyMatch(one -> one.get() != null)
                || Upcalls.registered() > registered); i++) {
            System.gc();
            Thread.sleep(20);
        }
        lost.forEach(one -> assertNull(one.get(), "it was not collected"));
        assertTrue(Upcalls.registered() <= registered, "its functions are still registered");
    }

    private static List<WeakReference<Object>> forget(TestServer server) {
        Client client = Client.connect(server.options());
        client.setTrace(event -> client.isClosed());
        client.setRequestHook(message -> client.isClosed() ? null : Verdict.send());
        client.batch().add(new GetRequest().uniqueIdentifier("x"));

        Object[] self = new Object[1];
        Pool pool = Pool.open(server.options().trace(event -> self[0].hashCode()), 1);
        self[0] = pool;
        Client lent = pool.acquire();
        lent.version();

        AsyncPool async = AsyncPool.open(server.options(), 1);
        async.setTrace(event -> async.inFlight());
        async.setRequestHook(message -> async.inFlight() < 0 ? null : Verdict.send());
        async.query(new QueryRequest().queryFunctions(List.of(1))).join();

        Listener listener = Listener.bind(new ListenerOptions("127.0.0.1:0")
            .certificateFile(server.file("server.pem")).keyFile(server.file("server.key"))
            .insecureAcceptAnyone(true));
        return List.of(new WeakReference<>(client), new WeakReference<>(pool), new WeakReference<>(lent),
            new WeakReference<>(async), new WeakReference<>(listener));
    }
}
