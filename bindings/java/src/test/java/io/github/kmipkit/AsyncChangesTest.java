package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.HashingAlgorithm;
import io.github.kmipkit.spec.CredentialType;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.vendors.Cosmian;
import java.lang.ref.WeakReference;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;

/** What an {@link AsyncPool} lets a program change while it is used, and the pool over a transport. */
class AsyncChangesTest {
    private static final QueryRequest QUERY = new QueryRequest();

    private static Item user(String name) {
        return Item.structure(Tag.CREDENTIAL,
            Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.USERNAME_AND_PASSWORD),
            Item.structure(Tag.CREDENTIAL_VALUE, Item.text(Tag.USERNAME, name)));
    }

    /** A request of the pool, as the echo server read it. */
    private static String written(AsyncPool pool, Call call) {
        KmipException refused = failure(pool.send(new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY)
            .attributes(new Attributes()
                .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.ENCRYPT)), call));
        assertEquals(ErrorKind.SERVER, refused.kind(), refused.toString());
        return refused.resultMessage();
    }

    private static KmipException failure(CompletableFuture<?> future) {
        return assertInstanceOf(KmipException.class,
            assertThrows(CompletionException.class, () -> future.orTimeout(30, TimeUnit.SECONDS).join()).getCause());
    }

    /** Another thread erases a request, after its answer is given: see {@link #waitFor}. */
    private static boolean erased(byte[] request) {
        return Arrays.equals(new byte[request.length], request);
    }

    private static void waitFor(String what, BooleanSupplier done) throws InterruptedException {
        for (int i = 0; i < 3000 && !done.getAsBoolean(); i++) {
            Thread.sleep(10);
        }
        assertTrue(done.getAsBoolean(), what);
    }

    @Test
    void whatIsChangedReachesTheServerInTheNextRequest() {
        AsyncPool closed;
        try (AsyncPool pool = AsyncPool.open(TestServer.get().echoOptions(Encoding.JSON), 2)) {
            closed = pool;
            assertFalse(written(pool, null).contains("anastasia"));
            pool.addCredential(user("anastasia"));
            assertTrue(written(pool, null).contains("anastasia"));
            assertTrue(pool.removeCredential(user("anastasia")));
            assertFalse(pool.removeCredential(user("anastasia")));
            assertFalse(written(pool, null).contains("anastasia"));
            assertThrows(KmipException.class, () -> pool.addCredential(null));

            assertTrue(written(pool, null).contains("\"value\":\"Encrypt\""));
            pool.setSettings(new Settings().maskNames(MaskNames.NUMBER));
            assertFalse(written(pool, null).contains("\"value\":\"Encrypt\""));
            pool.setSettings(new Settings().unreadableAttributes(UnreadableAttributes.KEEP));
            // What is not said stays as it was.
            assertEquals(MaskNames.NUMBER, pool.settings().maskNames());
            assertEquals(UnreadableAttributes.KEEP, pool.settings().unreadableAttributes());

            // The names of a vendor are written once it is told.
            Call vendors = new Call().extensionNames(ExtensionNames.BY_NAME)
                .extension(Item.structure(Cosmian.Tag.CERTIFICATE_ATTRIBUTES));
            assertFalse(written(pool, vendors).contains("CertificateAttributes"));
            pool.addVendor(Vendor.of(Cosmian.PRODUCT));
            assertTrue(written(pool, vendors).contains("CertificateAttributes"));
            assertThrows(KmipException.class, () -> pool.addVendor(Vendor.of("nobody we know")));
        }
        assertThrows(IllegalStateException.class, () -> closed.addCredential(user("ana")));
        assertThrows(IllegalStateException.class, () -> closed.setTrace(null));
    }

    @Test
    void attributesThatCannotBeReadAreKeptOnceTold() throws Exception {
        try (AsyncPool pool = AsyncPool.open(TestServer.get().options(), 1)) {
            Id id = pool.createAesKey(256, KeyPurpose.ENCRYPT).send().get(30, TimeUnit.SECONDS).uniqueIdentifier();
            try {
                GetAttributesRequest request = new GetAttributesRequest().uniqueIdentifier(id);
                failure(pool.getAttributes(request));
                pool.setSettings(new Settings().unreadableAttributes(UnreadableAttributes.KEEP));
                assertEquals(1, pool.getAttributes(request).get(30, TimeUnit.SECONDS).unreadAttributes().size());
            } finally {
                pool.destroy(new DestroyRequest().uniqueIdentifier(id)).get(30, TimeUnit.SECONDS);
            }
        }
    }

    private static final class Counter implements Consumer<Event> {
        final AtomicInteger events = new AtomicInteger();

        @Override
        public void accept(Event event) {
            events.incrementAndGet();
        }
    }

    /** Sends a request, again when it is answered, until told to stop. */
    private static CompletableFuture<DiscoverVersionsResponse> keepAsking(AsyncPool pool, CountDownLatch stop) {
        return pool.discoverVersions(new DiscoverVersionsRequest()).thenCompose(answer ->
            stop.getCount() == 0 ? CompletableFuture.completedFuture(answer) : keepAsking(pool, stop));
    }

    /** The traces replaced are let go while requests are always in flight. */
    @Test
    void theTraceChangesWhileRequestsRun() throws Exception {
        Counter first = new Counter();
        try (AsyncPool pool = AsyncPool.open(TestServer.get().options().trace(first), 2)) {
            pool.discoverVersions(new DiscoverVersionsRequest()).get(30, TimeUnit.SECONDS);
            assertTrue(first.events.get() > 0);
            CountDownLatch stop = new CountDownLatch(1);
            List<CompletableFuture<?>> asking = new ArrayList<>();
            for (int i = 0; i < 3; i++) {
                asking.add(keepAsking(pool, stop));
            }
            List<WeakReference<Counter>> replaced = new ArrayList<>();
            for (int i = 0; i < 40; i++) {
                Counter counter = new Counter();
                pool.setTrace(counter);
                replaced.add(new WeakReference<>(counter));
                Thread.sleep(1);
            }
            Counter last = new Counter();
            pool.setTrace(last);
            waitFor("the replaced traces are let go", () -> {
                System.gc();
                return replaced.stream().allMatch(reference -> reference.get() == null);
            });
            waitFor("the last trace is called", () -> last.events.get() > 0);
            stop.countDown();
            for (CompletableFuture<?> asked : asking) {
                asked.get(30, TimeUnit.SECONDS);
            }
            pool.setTrace(null);
            waitFor("nothing in flight", () -> pool.inFlight() == 0);
            int seen = last.events.get();
            int before = first.events.get();
            pool.discoverVersions(new DiscoverVersionsRequest()).get(30, TimeUnit.SECONDS);
            assertEquals(seen, last.events.get());
            assertEquals(before, first.events.get());
        }
    }

    private static final class Judge implements RequestHook {
        final AtomicInteger asked;
        final Verdict verdict;

        Judge(AtomicInteger asked, Verdict verdict) {
            this.asked = asked;
            this.verdict = verdict;
        }

        @Override
        public Verdict check(Item message) {
            asked.incrementAndGet();
            return verdict;
        }
    }

    /** Each request is judged once, whichever hook the pool had, and the replaced ones are let go. */
    @Test
    void theHookChangesWhileRequestsRun() throws Exception {
        AtomicInteger asked = new AtomicInteger();
        AsyncPool closed;
        try (AsyncPool pool = AsyncPool.open(
                TestServer.get().options().requestHook(new Judge(asked, Verdict.send())), 2)) {
            closed = pool;
            List<WeakReference<Judge>> replaced = new ArrayList<>();
            List<CompletableFuture<?>> sent = new ArrayList<>();
            CountDownLatch stop = new CountDownLatch(1);
            AtomicInteger checks = new AtomicInteger();
            // It asks the hook on its own thread, while this one replaces it.
            CompletableFuture<Void> checking = CompletableFuture.runAsync(() -> {
                while (stop.getCount() != 0) {
                    pool.validateRequest(new DiscoverVersionsRequest());
                    checks.incrementAndGet();
                }
            });
            for (int i = 0; i < 40; i++) {
                for (int j = 0; j < 4; j++) {
                    sent.add(pool.discoverVersions(new DiscoverVersionsRequest()));
                }
                Judge judge = new Judge(asked, Verdict.send());
                pool.setRequestHook(judge);
                replaced.add(new WeakReference<>(judge));
                if (i % 10 == 0) {
                    System.gc();
                }
            }
            for (CompletableFuture<?> request : sent) {
                request.get(30, TimeUnit.SECONDS);
            }
            stop.countDown();
            checking.get(30, TimeUnit.SECONDS);
            assertEquals(sent.size() + checks.get(), asked.get());

            AtomicInteger refusals = new AtomicInteger();
            pool.setRequestHook(new Judge(refusals, Verdict.refuse("not now")));
            waitFor("the replaced hooks are let go", () -> {
                System.gc();
                return replaced.stream().allMatch(reference -> reference.get() == null);
            });
            KmipException refused = failure(pool.discoverVersions(new DiscoverVersionsRequest()));
            assertEquals(ErrorKind.REFUSED, refused.kind());
            assertTrue(refused.getMessage().contains("not now"), refused.getMessage());
            pool.setRequestHook(null);
            pool.discoverVersions(new DiscoverVersionsRequest()).get(30, TimeUnit.SECONDS);
            assertEquals(1, refusals.get());
        }
        assertThrows(IllegalStateException.class, () -> closed.setRequestHook(null));
    }

    /** A pool over a transport has no options: it is given its hook later. */
    @Test
    void theHookOfAPoolOverATransport() throws Exception {
        Carried transport = new Carried();
        try (AsyncPool pool = AsyncPool.over(transport, KmipVersion.V2_1)) {
            pool.setRequestHook(message -> {
                assertThrows(IllegalStateException.class, pool::close);
                throw new UnsupportedOperationException("read only");
            });
            // It cannot close its pool, and a hook that throws refuses.
            KmipException refused = failure(pool.query(QUERY));
            assertEquals(ErrorKind.REFUSED, refused.kind());
            assertTrue(refused.getMessage().contains("read only"), refused.getMessage());
            assertEquals(0, transport.seen.size());
            pool.setRequestHook(message -> Verdict.fill(RequestHookTest.withGroup(message)));
            // The handler makes no keys: what it was sent is what counts.
            failure(pool.create(RequestHookTest.aes()));
            assertTrue(transport.seen.get(0).contains("by-policy"));
            pool.setRequestHook(null);
            failure(pool.create(RequestHookTest.aes()));
            assertFalse(transport.seen.get(1).contains("by-policy"));
        }
    }

    /** The functions of a pool that cannot be made are let go at once. */
    @Test
    void theFunctionsOfAPoolThatFailsAreLetGo() {
        AtomicInteger asked = new AtomicInteger();
        List<WeakReference<Object>> given = new ArrayList<>();
        assertThrows(KmipException.class, () -> {
            Judge judge = new Judge(asked, Verdict.send());
            Counter trace = new Counter();
            given.add(new WeakReference<>(judge));
            given.add(new WeakReference<>(trace));
            AsyncPool.open(new ClientOptions().host("localhost").port(1).requestHook(judge).trace(trace), 1);
        });
        for (int i = 0; i < 100 && given.stream().anyMatch(reference -> reference.get() != null); i++) {
            System.gc();
        }
        assertTrue(given.stream().allMatch(reference -> reference.get() == null));
    }

    /** Answers each request as told, and counts what it is asked. */
    private static class Carried implements AsyncTransport {
        final AtomicInteger closed = new AtomicInteger();
        final List<byte[]> handed = new CopyOnWriteArrayList<>();
        final List<String> seen = new CopyOnWriteArrayList<>();
        private final Handler handler = new Handler();

        byte[] respond(byte[] request) {
            return Kmip.respond(handler, request).reply();
        }

        CompletionStage<byte[]> answer(byte[] request) throws Exception {
            return CompletableFuture.completedFuture(respond(request));
        }

        @Override
        public final CompletionStage<byte[]> exchange(byte[] request) throws Exception {
            handed.add(request);
            seen.add(new String(request, java.nio.charset.StandardCharsets.ISO_8859_1));
            return answer(request);
        }

        @Override
        public void close() {
            closed.incrementAndGet();
        }
    }

    /** Data in parts and a client outlive their pool; what the transport needs does not have to. */
    @Test
    void aTransportIsClosedWithItsPoolWhateverIsKept() throws Exception {
        CryptographicParameters sha256 = new CryptographicParameters().hashingAlgorithm(HashingAlgorithm.SHA_256);
        for (String givenBack : List.of("parts, client", "client, parts", "collector")) {
            Carried transport = new Carried();
            AsyncPool pool = AsyncPool.over(transport, KmipVersion.V2_1);
            AsyncClient client = pool.acquire().join();
            AsyncParts<HashResponse> parts = client.hashParts(new HashRequest().cryptographicParameters(sha256));
            parts.add(new byte[] {1}).join();
            pool.close();
            assertEquals(1, transport.closed.get(), givenBack);
            AsyncParts<HashResponse> kept = parts;
            assertThrows(RuntimeException.class, () -> kept.finish().join());
            if (givenBack.equals("parts, client")) {
                parts.close();
                client.close();
            } else if (givenBack.equals("client, parts")) {
                client.close();
                parts.close();
            }
            Thread.sleep(20);
            assertEquals(1, transport.closed.get(), givenBack);
        }
        // Left to the collector, which chooses the order.
        Carried transport = new Carried();
        lost(transport, sha256);
        for (int i = 0; i < 500 && transport.closed.get() == 0; i++) {
            System.gc();
            Thread.sleep(10);
        }
        assertEquals(1, transport.closed.get());
    }

    /** Closing the pool waits for the thread that is in the transport, whichever that is. */
    @Test
    void aTransportThatIsAskedDoesNotCloseItsPool() throws Exception {
        AtomicReference<AsyncPool> closes = new AtomicReference<>();
        List<Throwable> refused = new CopyOnWriteArrayList<>();
        AsyncPool pool = AsyncPool.over(new Carried() {
            @Override
            public Optional<TlsDetails> tlsDetails() {
                if (closes.get() != null) {
                    refused.add(assertThrows(IllegalStateException.class, closes.get()::close));
                }
                return Optional.empty();
            }
        }, KmipVersion.V2_1);
        AsyncClient client = pool.acquire().join();
        closes.set(pool);
        CompletableFuture.runAsync(client::tlsDetails).get(20, TimeUnit.SECONDS);
        assertEquals(1, refused.size());
        closes.set(null);
        pool.close();
    }

    @Test
    void whatTheCloseOfATransportThrowsIsLogged() {
        AsyncPool other = AsyncPool.over(new Carried(), KmipVersion.V2_1);
        AsyncPool pool = AsyncPool.over(new Carried() {
            @Override
            public void close() {
                super.close();
                other.close();
            }
        }, KmipVersion.V2_1);
        java.util.logging.Logger log = java.util.logging.Logger.getLogger(Logs.LOGGER);
        List<java.util.logging.LogRecord> records = new CopyOnWriteArrayList<>();
        java.util.logging.Handler capture = SafetyTest.keepingIn(records);
        log.addHandler(capture);
        try {
            pool.close();
        } finally {
            log.removeHandler(capture);
        }
        assertEquals(List.of("the close of a transport failed"),
            records.stream().map(java.util.logging.LogRecord::getMessage).toList());
        assertInstanceOf(IllegalStateException.class, records.get(0).getThrown());
        assertTrue(pool.isClosed() && !other.isClosed());
        other.close();
    }

    private static void lost(Carried transport, CryptographicParameters sha256) {
        AsyncPool pool = AsyncPool.over(transport, KmipVersion.V2_1);
        AsyncClient client = pool.acquire().join();
        client.hashParts(new HashRequest().cryptographicParameters(sha256)).add(new byte[] {1}).join();
    }

    /** Answers when told, from the thread that tells it. */
    private static final class Held extends Carried {
        final CompletableFuture<Void> told = new CompletableFuture<>();
        final CountDownLatch asked = new CountDownLatch(1);

        @Override
        CompletionStage<byte[]> answer(byte[] request) {
            byte[] kept = request.clone();
            asked.countDown();
            return told.thenApply(nothing -> respond(kept));
        }
    }

    /** A stage of either may wait for the other. */
    @Test
    void whatSaysWhetherItWasSentMayWaitForTheRequest() throws Exception {
        Held transport = new Held();
        try (AsyncPool pool = AsyncPool.over(transport, KmipVersion.V2_1)) {
            CompletableFuture<QueryResponse> request = pool.query(QUERY);
            CompletableFuture<Boolean> sent = AsyncPool.wasSent(request);
            CompletableFuture<QueryResponse> after = sent.thenApply(was -> request.join());
            CompletableFuture<Boolean> before = request.thenApply(answer -> sent.join());
            assertTrue(transport.asked.await(30, TimeUnit.SECONDS));
            transport.told.complete(null);
            assertNotNull(after.get(30, TimeUnit.SECONDS));
            assertTrue(before.get(30, TimeUnit.SECONDS));
        }
    }

    @Test
    void cancellingAFutureAbandonsItsRequest() throws Exception {
        Held transport = new Held();
        try (AsyncPool pool = AsyncPool.over(transport, KmipVersion.V2_1)) {
            CompletableFuture<QueryResponse> underWay = pool.query(QUERY);
            assertTrue(transport.asked.await(30, TimeUnit.SECONDS));
            CompletableFuture<LocateResponse> waiting = pool.locate().send();
            assertTrue(waiting.cancel(true));
            waitFor("one in flight", () -> pool.inFlight() == 1);
            assertEquals(0, transport.closed.get());
            assertTrue(underWay.cancel(true));
            // Nobody told the answer, and closing does not wait for it.
            waitFor("none in flight", () -> pool.inFlight() == 0);
            assertThrows(java.util.concurrent.CancellationException.class, underWay::join);
            // It says which had been sent.
            assertEquals(false, AsyncPool.wasSent(waiting).get(30, TimeUnit.SECONDS));
            assertEquals(true, AsyncPool.wasSent(underWay).get(30, TimeUnit.SECONDS));
            assertEquals(false, AsyncPool.wasSent(pool.send((QueryRequest) null)).get(30, TimeUnit.SECONDS));
            assertThrows(IllegalArgumentException.class, () -> AsyncPool.wasSent(underWay.copy()));
        }
        assertEquals(1, transport.closed.get());
        assertEquals(1, transport.handed.size());
        transport.told.complete(null);
    }

    /** What is chained to a future runs in its cancel, and may wait for the request. */
    @Test
    void theRequestIsCancelledBeforeWhatWaitsForItRuns() throws Exception {
        Held transport = new Held();
        AsyncPool pool = AsyncPool.over(transport, KmipVersion.V2_1);
        CompletableFuture<QueryResponse> underWay = pool.query(QUERY);
        assertTrue(transport.asked.await(30, TimeUnit.SECONDS));
        CompletableFuture<Void> closed = underWay.handle((answer, failure) -> {
            pool.close();
            return null;
        });
        Thread cancelling = new Thread(() -> underWay.cancel(true));
        cancelling.setDaemon(true);
        cancelling.start();
        closed.get(30, TimeUnit.SECONDS);
        assertTrue(underWay.isCancelled());
        assertTrue(pool.isClosed());
    }

    /** Whichever says it first, the library or {@code cancel}. */
    @Test
    void aCancelledFutureIsAlwaysCancelled() throws Exception {
        Held transport = new Held();
        try (AsyncPool pool = AsyncPool.over(transport, KmipVersion.V2_1)) {
            CompletableFuture<QueryResponse> underWay = pool.query(QUERY);
            assertTrue(transport.asked.await(30, TimeUnit.SECONDS));
            for (int turn = 0; turn < 200; turn++) {
                CompletableFuture<LocateResponse> waiting = pool.locate().send();
                assertTrue(waiting.cancel(true));
                assertTrue(waiting.isCancelled());
                assertThrows(CancellationException.class, waiting::join);
            }
            assertTrue(underWay.cancel(true));
        }
        assertEquals(1, transport.handed.size());
    }

    /** A future the library never had does not name a pool that is freed. */
    @Test
    void aRequestThatWasNotTakenHasNothingToCancel() throws Exception {
        AsyncPool pool = AsyncPool.over(new Held(), KmipVersion.V2_1);
        CompletableFuture<QueryResponse> failed = pool.send((QueryRequest) null);
        pool.close();
        var native_ = failed.getClass().getDeclaredField("pool");
        native_.setAccessible(true);
        assertEquals(null, native_.get(failed));
        assertTrue(failed.isCompletedExceptionally());
    }

    @Test
    void aRequestInFlightKeepsTheTraceItHad() throws Exception {
        Held transport = new Held();
        Counter old = new Counter();
        Counter changed = new Counter();
        try (AsyncPool pool = AsyncPool.over(transport, KmipVersion.V2_1)) {
            pool.setTrace(old);
            CompletableFuture<QueryResponse> query = pool.query(QUERY);
            assertTrue(transport.asked.await(30, TimeUnit.SECONDS));
            int before = old.events.get();
            pool.setTrace(changed);
            for (int i = 0; i < 3; i++) {
                System.gc();
                Thread.sleep(20);
            }
            transport.told.complete(null);
            query.get(30, TimeUnit.SECONDS);
            assertTrue(old.events.get() > before);
            assertEquals(0, changed.events.get());
        }
    }

    /** The trace may change the pool, also while it closes, and may not close it. */
    @Test
    void theTraceMayChangeThePool() throws Exception {
        List<String> said = new CopyOnWriteArrayList<>();
        AsyncPool pool = AsyncPool.over(new Carried(), KmipVersion.V2_1);
        pool.setTrace(event -> {
            assertThrows(IllegalStateException.class, pool::close);
            pool.addCredential(user("ana"));
            pool.setTrace(null);
            said.add("changed");
        });
        pool.query(QUERY).get(30, TimeUnit.SECONDS);
        pool.close();
        assertFalse(said.isEmpty());
    }

    @Test
    void aPoolOverATransport() throws Exception {
        Carried later = new Carried() {
            @Override
            CompletionStage<byte[]> answer(byte[] request) {
                return CompletableFuture.supplyAsync(() -> respond(request),
                    CompletableFuture.delayedExecutor(5, TimeUnit.MILLISECONDS));
            }
        };
        for (Carried transport : List.of(new Carried(), later)) {
            for (KmipVersion version : new KmipVersion[] {null, KmipVersion.V2_1}) {
                transport.handed.clear();
                transport.closed.set(0);
                try (AsyncPool pool = AsyncPool.over(transport, version)) {
                    assertEquals(version == null ? 1 : 0, transport.handed.size());
                    assertEquals(1, pool.size());
                    assertEquals(1, pool.idle());
                    if (version != null) {
                        assertEquals(version, pool.version());
                    }
                    List<CompletableFuture<QueryResponse>> queries = new ArrayList<>();
                    for (int i = 0; i < 5; i++) {
                        queries.add(pool.query(QUERY));
                    }
                    for (CompletableFuture<QueryResponse> query : queries) {
                        query.get(30, TimeUnit.SECONDS);
                    }
                    pool.addCredential(user("anastasia"));
                    pool.query(QUERY).get(30, TimeUnit.SECONDS);
                    assertTrue(transport.seen.get(transport.seen.size() - 1).contains("anastasia"));
                    assertEquals(0, transport.closed.get());
                }
                assertEquals(1, transport.closed.get());
                // Key material included, each message was erased.
                waitFor("erased", () -> transport.handed.stream().allMatch(AsyncChangesTest::erased));
            }
        }
    }

    @Test
    void aFailedExchangeClosesTheTransport() throws InterruptedException {
        record Broken(String says, AsyncTransport answers) {}

        for (Broken broken : List.of(
            new Broken("the wire broke", request -> {
                throw new java.io.IOException("the wire broke");
            }),
            new Broken("out of wire", request -> {
                throw new StackOverflowError("out of wire");
            }),
            new Broken("no wire later", request -> CompletableFuture.supplyAsync(() -> {
                throw new IllegalStateException("no wire later");
            })),
            new Broken("CancellationException", request -> {
                CompletableFuture<byte[]> cancelled = new CompletableFuture<>();
                cancelled.cancel(false);
                return cancelled;
            }),
            new Broken("returned null", request -> null),
            new Broken("gave null", request -> CompletableFuture.completedFuture(null)),
            new Broken("", request -> {
                throw new IllegalStateException() {
                    @Override
                    public String getMessage() {
                        throw new IllegalStateException("not even a message");
                    }
                };
            }))) {
            Carried transport = new Carried() {
                @Override
                CompletionStage<byte[]> answer(byte[] request) throws Exception {
                    return broken.answers.exchange(request);
                }
            };
            AtomicInteger closedWhenTold = new AtomicInteger();
            try (AsyncPool pool = AsyncPool.over(transport, KmipVersion.V2_1)) {
                KmipException failed = failure(pool.query(QUERY).whenComplete(
                    (answer, failure) -> closedWhenTold.set(transport.closed.get())));
                assertEquals(ErrorKind.CONNECTION, failed.kind());
                assertTrue(failed.getMessage().contains(broken.says), failed.getMessage());
                assertEquals(1, closedWhenTold.get());
                assertEquals(ErrorKind.CONNECTION, failure(pool.query(QUERY)).kind());
                assertEquals(1, transport.handed.size());
            }
            assertEquals(1, transport.closed.get());
            waitFor("erased", () -> erased(transport.handed.get(0)));
            // While the version is asked.
            KmipException failed = assertThrows(KmipException.class, () -> AsyncPool.over(transport, null));
            assertTrue(failed.getMessage().contains(broken.says), failed.getMessage());
            assertEquals(2, transport.closed.get());
        }
    }

    /** One that is never answered, and one answered after the pool was closed. */
    @Test
    void anAnswerThatComesTooLateIsDropped() throws Exception {
        int registered = Upcalls.registered();
        Held transport = new Held();
        try (AsyncPool pool = AsyncPool.over(transport, KmipVersion.V2_1)) {
            KmipException late = failure(pool.send(QUERY, new Call().exchangeTimeout(Duration.ofMillis(50))));
            assertEquals(ErrorKind.TIMEOUT, late.kind());
            assertEquals(1, transport.closed.get());
            // The reply was given, and the message erased, when it was closed.
            waitFor("erased", () -> java.util.Arrays.equals(
                new byte[transport.handed.get(0).length], transport.handed.get(0)));
        }
        assertEquals(1, transport.closed.get());
        transport.told.complete(null);
        waitFor("nothing is left registered", () -> {
            System.gc();
            return Upcalls.registered() <= registered;
        });
    }

    /** An Error while a request is written is thrown, and leaves nothing registered. */
    @Test
    void anErrorThatKeepsARequestFromBeingSentLeavesNothing() {
        Request<GetResponse> broken = new Request<>() {
            @Override
            public int operation() {
                return Operation.GET;
            }

            @Override
            java.lang.foreign.MemorySegment write(Marshal marshal) {
                throw new OutOfMemoryError("none left");
            }

            @Override
            java.lang.foreign.StructLayout responseLayout() {
                return new GetRequest().responseLayout();
            }

            @Override
            GetResponse read(java.lang.foreign.MemorySegment structure) {
                throw new AssertionError("there is no answer");
            }
        };
        try (AsyncPool pool = AsyncPool.over(new Carried(), KmipVersion.V2_1)) {
            int before = Upcalls.registered();
            for (int i = 0; i < 100; i++) {
                assertThrows(OutOfMemoryError.class, () -> pool.send(broken));
            }
            // The cleaner may unregister what other tests left, never register.
            assertTrue(Upcalls.registered() <= before, "the requests that failed are registered");
        }
    }
}
