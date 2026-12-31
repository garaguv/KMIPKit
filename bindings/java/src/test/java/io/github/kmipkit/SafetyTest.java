package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.CredentialType;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.LinkType;
import io.github.kmipkit.spec.PutFunction;
import io.github.kmipkit.spec.QueryFunction;
import io.github.kmipkit.spec.ResultReason;
import io.github.kmipkit.spec.ResultStatus;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.vendors.Cosmian;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/** What the review of the binding found, each a case that failed before. */
class SafetyTest {
    private static final QueryRequest QUERY = new QueryRequest()
        .queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS, QueryFunction.QUERY_SERVER_INFORMATION));

    private static Client loopBack(Handler handler) {
        return Client.over(request -> Kmip.respond(handler, request).reply(), KmipVersion.V3_0);
    }

    private static KmipException invalid(org.junit.jupiter.api.function.Executable call) {
        KmipException failure = assertThrows(KmipException.class, call);
        assertEquals(ErrorKind.INVALID_ARGUMENT, failure.kind(), failure.toString());
        return failure;
    }

    // ---- Texts C cannot hold

    @Test
    void aTextWithANulIsRefusedNamingTheField() {
        try (Client client = loopBack(new Handler())) {
            KmipException id = invalid(() -> client.validateRequest(new GetRequest().uniqueIdentifier("a\0b")));
            assertTrue(id.getMessage().contains("GetRequest.uniqueIdentifier"), id.getMessage());
        }
        KmipException password = invalid(() -> Client.connect(
            TestServer.get().options().credential("someone", "pass\0word")));
        assertTrue(password.getMessage().contains("ClientOptions.password"), password.getMessage());
        assertFalse(password.getMessage().contains("pass\0word"), "the message shows the password");

        invalid(() -> new Attributes().addText(Tag.OBJECT_GROUP, "group\0").items());
        invalid(() -> new Attributes().addName("name\0").items());
        invalid(() -> Item.uniqueIdentifier(Tag.UNIQUE_IDENTIFIER, "id\0", KmipVersion.V2_1));
        invalid(() -> Item.link(LinkType.REPLACED_OBJECT_LINK, "id\0", KmipVersion.V2_1));
    }

    /** UTF-8 would have a question mark for it, and so name another object. */
    @Test
    void aTextWithHalfOfASurrogatePairIsRefused() {
        try (Client client = loopBack(new Handler())) {
            for (String half : List.of("a\ud83d", "\ude00a", "\ude00\ud83d")) {
                KmipException id = invalid(() -> client.validateRequest(new GetRequest().uniqueIdentifier(half)));
                assertTrue(id.getMessage().contains("GetRequest.uniqueIdentifier"), id.getMessage());
            }
            client.validateRequest(new GetRequest().uniqueIdentifier("a\ud83d\ude00"));
        }
        invalid(() -> Item.text(Tag.NAME_VALUE, "a\ud83d").encode(Encoding.TTLV));
        // Of a message only to be read, it is replaced.
        try (Marshal marshal = new Marshal()) {
            assertEquals("a?", Read.cText(marshal.cText("a\ud83d")));
        }
    }

    /** C takes them unsigned: a negative size would be no limit at all, and 65536 would be 0. */
    @Test
    void aNumberCWouldTakeForAnotherIsRefused() {
        for (org.junit.jupiter.api.function.Executable wrong : List.<org.junit.jupiter.api.function.Executable>of(
                () -> new ClientOptions().maxMessageSize(-1), () -> new ClientOptions().maxDepth(-1),
                () -> new ListenerOptions("127.0.0.1:0").maxMessageSize(-1),
                () -> new ListenerOptions("127.0.0.1:0").maxDepth(-1),
                () -> Pool.open(TestServer.get().options(), -1),
                () -> AsyncPool.open(TestServer.get().options(), -1),
                () -> Vendor.of(Cosmian.PRODUCT, 65536, 0, 0), () -> Vendor.of(Cosmian.PRODUCT, 5, 65536, 0),
                () -> Vendor.of(Cosmian.PRODUCT, 5, 0, -1))) {
            assertThrows(IllegalArgumentException.class, wrong);
        }
        assertEquals(65535, Vendor.of(Cosmian.PRODUCT, 65535, 0, 0).major());
    }

    /** What serves has the functions the handler had when it began. */
    @Test
    void aHandlerChangedWhileItServesIsNotNoticed() {
        AtomicReference<String> given = new AtomicReference<>();
        Handler handler = new Handler();
        handler.onPut(put -> given.set(put.uniqueIdentifier().text())).onMessage(version -> handler.onPut(null));
        try (Client server = loopBack(handler)) {
            PutRequest put = new PutRequest()
                .uniqueIdentifier("k").putFunction(PutFunction.NEW).object(ServeTest.symmetricKey());
            server.put(put);
            assertEquals("k", given.get());
            assertEquals(ResultReason.OPERATION_NOT_SUPPORTED,
                assertThrows(KmipException.class, () -> server.put(put)).resultReason());
        }
    }

    // ---- A handler's answer

    @Test
    void aListSetToNullInAQueryAnswerIsCleared() {
        Handler handler = new Handler().onQuery((query, version, answer) -> {
            assertFalse(answer.operations().isEmpty(), "the library's answer has operations");
            return answer.withOperations(null).withVendorIdentification("mine");
        });
        try (Client client = loopBack(handler)) {
            QueryResponse answer = client.query(QUERY);
            assertEquals("mine", answer.vendorIdentification());
            assertTrue(answer.operations() == null || answer.operations().isEmpty(),
                "operations: " + answer.operations());
        }
    }

    @Test
    void theExtensionsOfAQueryAnswerAreSent() {
        Handler handler = new Handler().onQuery((query, version, answer) -> new QueryResponse(
            answer.operations(), null, null, null, null, null, null, null, null, null, null, null, null,
            null, null, null, null, null, List.of(Item.text(0x540001, "ours")), null, null));
        try (Client client = loopBack(handler)) {
            List<Item> extensions = client.query(QUERY).extensions();
            assertEquals(1, extensions.size());
            assertEquals(0x540001, extensions.get(0).tag());
            assertEquals("ours", extensions.get(0).textValue());
        }
    }

    @Test
    void whatAHandlerThrowsStaysOnThisSide() {
        Handler handler = new Handler().onPut(put -> {
            throw new IllegalStateException("the database password is hunter2");
        });
        // What is thrown is logged here, on java.util.logging, where
        // System.Logger goes by default.
        java.util.logging.Logger log = java.util.logging.Logger.getLogger("io.github.kmipkit");
        List<java.util.logging.LogRecord> records = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.logging.Handler capture = keepingIn(records);
        log.addHandler(capture);
        try (Client server = loopBack(handler)) {
            KmipException refused = assertThrows(KmipException.class, () -> server.put(new PutRequest()
                .uniqueIdentifier("k").putFunction(PutFunction.NEW).object(ServeTest.symmetricKey())));
            assertEquals(ResultReason.GENERAL_FAILURE, refused.resultReason());
            assertEquals(Handler.UNEXPECTED, refused.resultMessage());
            assertEquals("the client failed to handle the request", refused.resultMessage(),
                "the same message as Python and Go");
            assertFalse(refused.getMessage().contains("hunter2"), refused.getMessage());
        } finally {
            log.removeHandler(capture);
        }
        assertEquals(1, records.size(), "logged once");
        assertEquals(java.util.logging.Level.SEVERE, records.get(0).getLevel());
        assertEquals("a handler failed; the request is refused", records.get(0).getMessage());
        assertEquals("the database password is hunter2", records.get(0).getThrown().getMessage());
    }

    /** A handler of java.util.logging that keeps what it is told. */
    private static java.util.logging.Handler keepingIn(List<java.util.logging.LogRecord> records) {
        return new java.util.logging.Handler() {
            @Override
            public void publish(java.util.logging.LogRecord record) {
                records.add(record);
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
    }

    @Test
    void whatATraceThrowsIsLoggedAndTheCallGoesOn() {
        java.util.logging.Logger log = java.util.logging.Logger.getLogger("io.github.kmipkit");
        List<java.util.logging.LogRecord> records = new java.util.concurrent.CopyOnWriteArrayList<>();
        java.util.logging.Handler capture = keepingIn(records);
        try (Client client = Client.connect(TestServer.get().options())) {
            client.setTrace(event -> {
                throw new IllegalStateException("the file is gone");
            });
            log.addHandler(capture);
            client.discoverVersions(new DiscoverVersionsRequest());
        } finally {
            log.removeHandler(capture);
        }
        assertFalse(records.isEmpty(), "it was not logged");
        assertEquals(java.util.logging.Level.SEVERE, records.get(0).getLevel());
        assertEquals("a trace failed; the call goes on", records.get(0).getMessage());
        assertEquals("the file is gone", records.get(0).getThrown().getMessage());
    }

    // An empty text is the server's to refuse; a null is refused here.
    @Test
    void anEmptyIdentifierIsSentAsItIs() {
        try (Client client = Client.connect(TestServer.get().options())) {
            KmipException refused = assertThrows(KmipException.class, () -> client.destroy(Id.of("")).send());
            assertTrue(refused.resultReason() != 0, "the server did not answer: " + refused);
            assertThrows(NullPointerException.class, () -> client.destroy((Id) null).send());
        }
    }

    // ---- Transports and events

    @Test
    void anErrorOfATransportIsTheFailureOfTheExchange() {
        try (Client client = Client.over(request -> {
            throw new AssertionError("the tunnel broke hard");
        }, KmipVersion.V2_1)) {
            KmipException failure = assertThrows(KmipException.class,
                () -> client.get(new GetRequest().uniqueIdentifier("x")));
            assertTrue(failure.getMessage().contains("the tunnel broke hard"), failure.getMessage());
        }
    }

    @Test
    void aTransportThatAnswersNullFailsTheExchangeSayingSo() {
        try (Client client = Client.over(request -> null, KmipVersion.V2_1)) {
            KmipException failure = assertThrows(KmipException.class,
                () -> client.get(new GetRequest().uniqueIdentifier("x")));
            assertEquals(ErrorKind.CONNECTION, failure.kind(), failure.toString());
            assertTrue(failure.getMessage().contains("Transport.exchange returned null"), failure.getMessage());
        }
    }

    @Test
    void theRequestATransportIsHandedIsErasedAfterTheExchange() {
        List<byte[]> handed = new java.util.ArrayList<>();
        Handler handler = new Handler();
        Transport keeping = request -> {
            handed.add(request);
            assertTrue(request.length > 0 && request[0] != 0, "the message is there during the exchange");
            return Kmip.respond(handler, request).reply();
        };
        Transport failing = request -> {
            handed.add(request);
            throw new java.io.IOException("the tunnel broke");
        };
        try (Client client = Client.over(keeping, KmipVersion.V3_0)) {
            client.query(QUERY);
        }
        try (Client client = Client.over(failing, KmipVersion.V3_0)) {
            assertThrows(KmipException.class, () -> client.query(QUERY));
        }
        assertEquals(2, handed.size());
        for (byte[] request : handed) {
            assertArrayEquals(new byte[request.length], request, "the request is left in memory");
        }
    }

    @Test
    void anEventOfANewerLibraryIsNotLost() {
        assertEquals(EventKind.FAILED, Event.kind(Abi.EVENT_FAILED));
        assertEquals(EventKind.OTHER, Event.kind(99));
        assertEquals(EventKind.OTHER, Event.kind(-1));
    }

    // ---- Durations and retries

    @Test
    void durationsMeanWhatTheySay() {
        assertThrows(IllegalArgumentException.class, () -> new ClientOptions().timeout(Duration.ZERO));
        assertThrows(IllegalArgumentException.class, () -> new ClientOptions().connectTimeout(Duration.ZERO));
        assertThrows(IllegalArgumentException.class, () -> new ListenerOptions("127.0.0.1:0").timeout(Duration.ZERO));
        assertEquals(0, ClientOptions.millis(null));
        assertEquals(-1, ClientOptions.millis(Duration.ofSeconds(-1)));
        assertEquals(1, ClientOptions.millis(Duration.ofNanos(1)));
        assertEquals(2, ClientOptions.millis(Duration.ofNanos(1_900_000)));
        assertEquals(2, ClientOptions.millis(Duration.ofMillis(2)));
        assertEquals(1, ClientOptions.millis(Duration.ZERO), "a pool wait of zero does not wait");
        assertEquals(Long.MAX_VALUE, ClientOptions.millis(Duration.ofSeconds(Long.MAX_VALUE)));

        assertThrows(IllegalArgumentException.class, () -> new Retry(-1, Duration.ZERO, 2, null, null));
        assertThrows(IllegalArgumentException.class, () -> new Retry(1, Duration.ofMillis(-1), 2, null, null));
        assertThrows(IllegalArgumentException.class, () -> new Retry(1, Duration.ZERO, -2, null, null));
        assertThrows(IllegalArgumentException.class,
            () -> new Retry(1, Duration.ZERO, 2, Duration.ofSeconds(-1), null));
        assertThrows(IllegalArgumentException.class, () -> new Retry(1, Duration.ZERO, 0, null, null));
        assertThrows(IllegalArgumentException.class, () -> Retry.of(0, Duration.ofMillis(1)), "no attempts");
        assertEquals(0, Retry.of(0, Duration.ZERO).attempts(), "never");
        assertThrows(IllegalArgumentException.class, () -> new ClientOptions().port(0));

        assertEquals(1, delay(Duration.ofNanos(1)), "less than a millisecond is one, not none");
        assertEquals(0, delay(Duration.ZERO));
        assertEquals(5, delay(Duration.ofMillis(5)));
        assertEquals(0, delay(new Retry(1, Duration.ofMillis(5), 2, Duration.ZERO, null)), "a longest wait of zero is none");
        assertEquals(5, delay(new Retry(1, Duration.ofMillis(5), 2, Duration.ofNanos(1), null)));

        // As long as Java can say: no ArithmeticException, and it connects.
        ClientOptions longest = TestServer.get().options()
            .timeout(Duration.ofSeconds(Long.MAX_VALUE))
            .connectTimeout(Duration.ofSeconds(Long.MAX_VALUE))
            .retry(new Retry(1, Duration.ofSeconds(Long.MAX_VALUE), 2, Duration.ofSeconds(Long.MAX_VALUE), null));
        try (Client client = Client.connect(longest)) {
            assertEquals(KmipVersion.V2_1, client.version());
        }
    }

    /** The delay of a retry, in milliseconds, as C is given it. */
    private static long delay(Duration delay) {
        return delay(Retry.of(1, delay));
    }

    private static long delay(Retry retry) {
        try (Marshal marshal = new Marshal()) {
            return retry.write(marshal)
                .get(java.lang.foreign.ValueLayout.JAVA_LONG, Layouts.offset(Structs.KMIP_RETRY, "delay_ms"));
        }
    }

    // ---- What the tests did not cover

    @Test
    void connectingIsTriedAgainOnlyWhenTold() {
        AtomicInteger retries = new AtomicInteger();
        ClientOptions nowhere = TestServer.get().options().host("127.0.0.1").port(1)
            .connectTimeout(Duration.ofSeconds(2))
            .trace(event -> {
                if (event.kind() == EventKind.RETRYING) {
                    retries.incrementAndGet();
                }
            });
        assertThrows(KmipException.class, () -> Client.connect(nowhere));
        assertEquals(0, retries.get(), "one attempt by default");
        nowhere.connectRetry(Retry.of(2, Duration.ofMillis(1)));
        assertTrue(nowhere.toString().contains("connectRetry=Retry[attempts=2"), nowhere.toString());
        assertThrows(KmipException.class, () -> Client.connect(nowhere));
        assertEquals(2, retries.get());
    }

    /** A list of one version is a question; the version given alone is not. */
    @Test
    void oneVersionInTheListIsAskedFor() {
        TestServer test = TestServer.get();
        Client.connect(test.options().versions(KmipVersion.V2_1)).close();
        // The echo server refuses Discover Versions.
        ClientOptions echo = test.options().port(test.echoPort).encoding(Encoding.JSON).versions(KmipVersion.V2_1);
        assertThrows(KmipException.class, () -> Client.connect(echo));
        Client.connect(echo.version(KmipVersion.V2_1)).close();
    }

    @Test
    void theVersionAndTheAddressAreKnownAfterClosing() {
        TestServer test = TestServer.get();
        Client client = Client.connect(test.options());
        client.close();
        assertEquals(KmipVersion.V2_1, client.version());
        AsyncPool pool = AsyncPool.open(test.options(), 1);
        pool.close();
        assertEquals(KmipVersion.V2_1, pool.version());
        Listener listener = Listener.bind(new ListenerOptions("127.0.0.1:0")
            .certificateFile(test.file("server.pem")).keyFile(test.file("server.key")).caFile(test.file("ca.pem")));
        int port = listener.port();
        String address = listener.address();
        listener.close();
        assertTrue(port > 0 && address.endsWith(":" + port), address);
        assertEquals(port, listener.port());
        assertEquals(address, listener.address());
    }

    @Test
    void optionsWithRetryAndVendors() {
        ClientOptions options = TestServer.get().options()
            .retry(new Retry(2, Duration.ofMillis(50), 2, Duration.ofSeconds(1), List.of(Operation.CREATE)))
            .signatureAlgorithms("ecdsa_secp256r1_sha256")
            .vendor(Vendor.of(Cosmian.PRODUCT, 5, 30, 0))
            .vendor(Vendor.of("cosmian"));
        assertTrue(options.toString().contains("retry=Retry[attempts=2"), options.toString());
        assertTrue(options.toString().contains("signatureAlgorithms=ecdsa_secp256r1_sha256"), options.toString());
        try (Client client = Client.connect(options)) {
            assertEquals(KmipVersion.V2_1, client.version());
            // The vendor's tag is known to the client: a field of it can be sent.
            client.validateRequest(new GetRequest().uniqueIdentifier("x"),
                new Call().extension(Item.structure(Cosmian.Tag.CERTIFICATE_ATTRIBUTES)));
        }
    }

    @Test
    void credentialsVendorsAndUnreadableAttributesOnAClient() {
        try (Client client = loopBack(new Handler())) {
            Item credential = Item.structure(Tag.CREDENTIAL,
                Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.USERNAME_AND_PASSWORD),
                Item.structure(Tag.CREDENTIAL_VALUE,
                    Item.text(Tag.USERNAME, "someone"), Item.text(Tag.PASSWORD, "hunter2")));
            client.addCredential(credential);
            String preview = client.previewRequest(QUERY);
            assertTrue(preview.contains("Credential"), preview);
            assertTrue(preview.contains("someone"), preview);
            assertFalse(preview.contains("hunter2"), preview);
            client.query(QUERY);
            // Removed once; a second time there is none, and it is not sent.
            assertTrue(client.removeCredential(credential));
            assertFalse(client.removeCredential(credential));
            assertFalse(client.previewRequest(QUERY).contains("someone"));

            assertThrows(KmipException.class, () -> client.addCredential(Item.text(Tag.USERNAME, "not a credential")));
            client.addVendor(Vendor.of(Cosmian.PRODUCT));
            assertThrows(KmipException.class, () -> client.addVendor(Vendor.of("nobody we know")));
            client.setSettings(new Settings().unreadableAttributes(UnreadableAttributes.KEEP));
            client.setSettings(new Settings().unreadableAttributes(UnreadableAttributes.FAIL));
            client.query(QUERY);
        }
    }

    /** A credential of the options is in every connection of a pool, and nothing shows its secret. */
    @Test
    void aCredentialOfAnyTypeInTheOptions() throws Exception {
        Item device = Item.structure(Tag.CREDENTIAL,
            Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.DEVICE),
            Item.structure(Tag.CREDENTIAL_VALUE,
                Item.text(Tag.DEVICE_SERIAL_NUMBER, "SN-0042"), Item.text(Tag.PASSWORD, "hunter2")));
        ClientOptions options = TestServer.get().options().credential("someone", null).credential(device);
        assertFalse(options.toString().contains("hunter2"), options.toString());
        try (Pool pool = Pool.open(options, 2); Client one = pool.acquire(); Client two = pool.acquire()) {
            for (Client client : List.of(one, two)) {
                String preview = client.previewRequest(QUERY);
                assertTrue(preview.contains("SN-0042") && preview.contains("someone"), preview);
                assertFalse(preview.contains("hunter2"), preview);
                client.query(QUERY);
            }
        }
        try (AsyncPool pool = AsyncPool.open(options, 1)) {
            assertTrue(pool.removeCredential(device));
        }
        ClientOptions wrong = TestServer.get().options().credential(Item.text(Tag.USERNAME, "not a credential"));
        KmipException refused = assertThrows(KmipException.class, () -> Client.connect(wrong));
        assertEquals(ErrorKind.INVALID_ARGUMENT, refused.kind());
    }

    @Test
    void aPendingAnswerGivesItsCorrelationValue() {
        byte[] correlation = {1, 2, 3, 4};
        Transport pending = request -> Item.structure(Tag.RESPONSE_MESSAGE,
            Item.structure(Tag.RESPONSE_HEADER,
                Item.structure(Tag.PROTOCOL_VERSION,
                    Item.integer(Tag.PROTOCOL_VERSION_MAJOR, 2), Item.integer(Tag.PROTOCOL_VERSION_MINOR, 1)),
                Item.dateTime(Tag.TIME_STAMP, Instant.now()),
                Item.integer(Tag.BATCH_COUNT, 1)),
            Item.structure(Tag.BATCH_ITEM,
                Item.enumeration(Tag.OPERATION, Operation.GET),
                Item.enumeration(Tag.RESULT_STATUS, ResultStatus.OPERATION_PENDING),
                Item.bytes(Tag.ASYNCHRONOUS_CORRELATION_VALUE, correlation)))
            .encode(Encoding.TTLV);
        try (Client client = Client.over(pending, KmipVersion.V2_1)) {
            KmipException later = assertThrows(KmipException.class,
                () -> client.get(new GetRequest().uniqueIdentifier("x")));
            assertEquals(ErrorKind.PENDING, later.kind(), later.toString());
            assertArrayEquals(correlation, later.correlationValue());
        }
    }

    @Test
    void aPoolWithNoConnectionLeftTimesOut() {
        try (Pool pool = Pool.open(TestServer.get().options().poolWait(Duration.ofMillis(200)), 1)) {
            try (Client one = pool.acquire()) {
                KmipException none = assertThrows(KmipException.class, pool::acquire);
                assertEquals(ErrorKind.POOL_TIMEOUT, none.kind());
                assertTrue(pool.tryAcquire().isEmpty());
                assertEquals(KmipVersion.V2_1, one.version());
            }
            pool.acquire().close();
        }
        // Zero does not wait, not even a millisecond.
        try (Pool pool = Pool.open(TestServer.get().options().poolWait(Duration.ZERO), 1); Client one = pool.acquire()) {
            KmipException none = assertThrows(KmipException.class, pool::acquire);
            assertTrue(none.getMessage().contains("after 0"), none.getMessage());
            assertEquals(KmipVersion.V2_1, one.version());
        }
    }

    /**
     * A trace set on a client lent by a pool lasts until it is given back,
     * as kmip_client_free says: the next borrower has the pool's again.
     */
    @Test
    void aTraceSetOnALentClientEndsWhenItIsGivenBack() {
        AtomicInteger poolTrace = new AtomicInteger();
        AtomicInteger own = new AtomicInteger();
        GetRequest missing = new GetRequest().uniqueIdentifier("no-such");
        try (Pool pool = Pool.open(TestServer.get().options().trace(event -> poolTrace.incrementAndGet()), 1)) {
            try (Client first = pool.acquire()) {
                assertThrows(KmipException.class, () -> first.get(missing));
            }
            int afterFirst = poolTrace.get();
            assertTrue(afterFirst > 0);
            try (Client second = pool.acquire()) {
                second.setTrace(event -> own.incrementAndGet());
                assertThrows(KmipException.class, () -> second.get(missing));
            }
            assertEquals(afterFirst, poolTrace.get(), "the pool's trace was told of the second borrower's calls");
            int owned = own.get();
            assertTrue(owned > 0);
            try (Client third = pool.acquire()) {
                assertThrows(KmipException.class, () -> third.get(missing));
            }
            assertTrue(poolTrace.get() > afterFirst, "the third borrower has no trace");
            assertEquals(owned, own.get(), "the second borrower's trace outlived it");
        }
    }

    /** Every object that is closed says whether it is; a connection, in ServeTest. */
    @Test
    void whatIsClosedSaysSo() {
        TestServer server = TestServer.get();
        Pool pool = Pool.open(server.options(), 1);
        AsyncPool async = AsyncPool.open(server.options(), 1);
        Envelope envelope = new Envelope("a-key");
        Listener listener = Listener.bind(new ListenerOptions("127.0.0.1:0")
            .certificateFile(server.file("server.pem")).keyFile(server.file("server.key"))
            .insecureAcceptAnyone(true));
        assertFalse(pool.isClosed() || async.isClosed() || envelope.isClosed() || listener.isClosed());
        // Whether the options of a listener ask who connects for a certificate.
        assertTrue(new ListenerOptions("127.0.0.1:0").verifiesClients());
        assertFalse(new ListenerOptions("127.0.0.1:0").insecureAcceptAnyone(true).verifiesClients());
        for (int times = 0; times < 2; times++) {
            pool.close();
            async.close();
            envelope.close();
            listener.close();
            assertTrue(pool.isClosed() && async.isClosed() && envelope.isClosed() && listener.isClosed());
        }
    }
}
