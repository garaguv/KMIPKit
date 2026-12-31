package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.AsynchronousIndicator;
import io.github.kmipkit.spec.BatchErrorContinuationOption;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.CryptographicUsageMask;
import io.github.kmipkit.spec.ItemType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.ResultReason;
import io.github.kmipkit.spec.ResultStatus;
import io.github.kmipkit.spec.Tag;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.ToIntFunction;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;

/** The client against the fake server (tests/c/abi.c, the client's part). */
class ClientTest {
    @AfterAll
    static void everythingCreatedWasDestroyed() {
        assertEquals(0, TestServer.get().stored());
    }

    /** An AES key of 256 bits called {@code name}: its identifier. */
    static String createKey(Client client, String name) {
        CreateRequest request = new CreateRequest()
            .objectType(ObjectType.SYMMETRIC_KEY)
            .attributes(new Attributes()
                .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
                .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256)
                .addMask(Tag.CRYPTOGRAPHIC_USAGE_MASK,
                    CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
                .addName(name));
        CreateResponse response = client.create(request);
        assertEquals(ObjectType.SYMMETRIC_KEY, response.objectType());
        assertEquals(IdKind.TEXT, response.uniqueIdentifier().kind());
        // The response as it arrived, in the encoding of the connection.
        assertTrue((response.rawTtlv() != null && response.rawTtlv().length > 8)
            || (response.rawJson() != null && response.rawJson().length > 8));
        return response.uniqueIdentifier().text();
    }

    static void destroy(Client client, String id) {
        assertEquals(id, client.destroy(new DestroyRequest().uniqueIdentifier(id)).uniqueIdentifier().text());
    }

    @Test
    void keyLifecycle() {
        TestServer server = TestServer.get();
        List<Event> events = new ArrayList<>();
        try (Client client = Client.connect(server.options().trace(events::add))) {
            assertEquals(KmipVersion.V2_1, client.version());
            String id = createKey(client, "java-test-key");

            GetRequest get = new GetRequest().uniqueIdentifier(id);
            GetResponse got = client.get(get);
            assertEquals(ObjectType.SYMMETRIC_KEY, got.objectType());
            assertEquals(id, got.uniqueIdentifier().text());
            assertEquals(Tag.SYMMETRIC_KEY, got.object().tag());
            byte[] material = got.object().find(Tag.KEY_MATERIAL).bytesValue();
            assertEquals(32, material.length);
            assertArrayEquals(material, client.keyBytes(got.object()));
            // The key is not printed.
            assertFalse(got.toString().contains(hex(material)), got.toString());

            // What the server refuses comes back with its reason.
            GetRequest missing = new GetRequest().uniqueIdentifier("no-such-object");
            KmipException refused = assertThrows(KmipException.class, () -> client.get(missing));
            assertEquals(ErrorKind.SERVER, refused.kind());
            assertEquals(ResultStatus.OPERATION_FAILED, refused.resultStatus());
            assertTrue(refused.resultReason() == ResultReason.ITEM_NOT_FOUND
                || refused.resultReason() == ResultReason.OBJECT_NOT_FOUND);
            assertFalse(refused.nothingWasSent());
            assertFalse(refused.isConnectionFailure());

            // A request can be checked and read before it is sent.
            client.validateRequest(get);
            String preview = client.previewRequest(get);
            assertTrue(preview.contains("Get") && preview.contains(id), preview);
            GetRequest byName = new GetRequest().uniqueIdentifier(Id.name("a-name"));
            KmipException notIn = assertThrows(KmipException.class, () -> client.validateRequest(byName));
            assertEquals(ErrorKind.INVALID_REQUEST, notIn.kind());
            assertTrue(notIn.nothingWasSent());
            assertTrue(notIn.isNotInVersion());
            assertNotNull(notIn.hint());
            assertFalse(notIn.hint().contains("::"), notIn.hint());
            assertThrows(KmipException.class, () -> client.previewRequest(byName));

            // A request is sent with more than its fields: an Asynchronous
            // Indicator and fields of a vendor, which the server must find.
            Call call = new Call()
                .asynchronous(AsynchronousIndicator.PROHIBITED)
                .extension(Item.text(0x540002, "a vendor's field"));
            KmipException unknown = assertThrows(KmipException.class, () -> client.send(get, call));
            assertEquals(ErrorKind.SERVER, unknown.kind());
            assertTrue(unknown.resultMessage().contains("0x540002"), unknown.resultMessage());
            assertFalse(unknown.isNotInVersion());
            assertTrue(lastRequest(events).contains("0x540002: (hidden)"));
            GetResponse again = client.send(get, new Call().asynchronous(AsynchronousIndicator.PROHIBITED));
            assertEquals(ObjectType.SYMMETRIC_KEY, again.objectType());
            assertTrue(lastRequest(events).contains("AsynchronousIndicator"));
            assertThrows(KmipException.class, () -> client.send(get, new Call().asynchronous(77)));

            // An attribute of a later version is refused by the library,
            // unless it is given to be sent as it is.
            CreateRequest later = new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY)
                .attributes(new Attributes().addItem(Item.text(Tag.CERTIFICATE_SUBJECT_DN, "x")));
            assertEquals(ErrorKind.INVALID_REQUEST,
                assertThrows(KmipException.class, () -> client.validateRequest(later)).kind());
            client.validateRequest(new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY)
                .attributes(new Attributes().addRaw(Item.text(Tag.CERTIFICATE_SUBJECT_DN, "x"))));

            // A value of a later version is refused unless the call says to
            // send the numbers as given.
            CreateRequest newer = new CreateRequest().objectType(ObjectType.SYMMETRIC_KEY)
                .attributes(new Attributes()
                    .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.ML_KEM_768));
            assertTrue(assertThrows(KmipException.class,
                () -> client.validateRequest(newer, new Call())).isNotInVersion());
            Call asGiven = new Call().valuesAsGiven(true);
            client.validateRequest(newer, asGiven);
            assertTrue(client.previewRequest(newer, asGiven.asynchronous(AsynchronousIndicator.OPTIONAL))
                .contains("AsynchronousIndicator"));

            // The payload of a response as it arrived, without reading it:
            // without a call, or with one (null is none).
            Item payload = client.sendRaw(get);
            assertEquals(Tag.RESPONSE_PAYLOAD, payload.tag());
            assertEquals(ObjectType.SYMMETRIC_KEY, payload.child(Tag.OBJECT_TYPE).enumerationValue());
            assertNotNull(payload.child(Tag.SYMMETRIC_KEY));
            assertEquals(payload.describe(), client.sendRaw(get, null).describe());
            assertEquals(payload.describe(), client.sendRaw(get, new Call()).describe());
            assertEquals(ErrorKind.SERVER,
                assertThrows(KmipException.class, () -> client.sendRaw(missing)).kind());
            assertEquals(ErrorKind.SERVER,
                assertThrows(KmipException.class, () -> client.sendRaw(missing, null)).kind());

            // Nothing is set apart from what a raw send gives: the attribute the
            // server of the test writes against KMIP (a Short Unique Identifier as
            // a Text String) is there, whether nobody, the call or the connection
            // says to keep such attributes apart.
            GetAttributesRequest attributesOf = new GetAttributesRequest().uniqueIdentifier(id);
            Call keep = new Call().unreadableAttributes(UnreadableAttributes.KEEP);
            for (int told = 0; told < 3; told++) {
                if (told == 2) {
                    client.setSettings(new Settings().unreadableAttributes(UnreadableAttributes.KEEP));
                }
                Item shortId = client.sendRaw(attributesOf, told == 1 ? keep : null)
                    .child(Tag.ATTRIBUTES).child(Tag.SHORT_UNIQUE_IDENTIFIER);
                assertNotNull(shortId);
                assertEquals(ItemType.TEXT_STRING, shortId.type());
            }
            // A typed answer does set it apart.
            List<Item> unread = client.getAttributes(attributesOf).unreadAttributes();
            assertEquals(1, unread.size());
            assertEquals(Tag.SHORT_UNIQUE_IDENTIFIER, unread.get(0).tag());
            client.setSettings(new Settings().unreadableAttributes(UnreadableAttributes.FAIL));

            // An operation the server does not have.
            KmipException unsupported = assertThrows(KmipException.class,
                () -> client.check(new CheckRequest().uniqueIdentifier(id)));
            assertEquals(ResultReason.OPERATION_NOT_SUPPORTED, unsupported.resultReason());
            assertNotNull(unsupported.hint());

            destroy(client, id);
        }
        assertTrue(count(events, EventKind.REQUEST) >= 5);
        assertTrue(count(events, EventKind.RESPONSE) >= 5);
        assertTrue(count(events, EventKind.FAILED) >= 2);
        for (Event event : events) {
            assertNotNull(event.text());
        }
    }

    private static String lastRequest(List<Event> events) {
        for (int index = events.size() - 1; index >= 0; index--) {
            if (events.get(index).kind() == EventKind.REQUEST) {
                return events.get(index).message();
            }
        }
        return "";
    }

    private static long count(List<Event> events, EventKind kind) {
        return events.stream().filter(event -> event.kind() == kind).count();
    }

    private static String hex(byte[] bytes) {
        StringBuilder text = new StringBuilder();
        for (byte b : bytes) {
            text.append(String.format("%02x", b));
        }
        return text.toString();
    }

    /** KMIP 3.0: identifiers are their own type, and objects have names. */
    @Test
    void kmip30() {
        TestServer server = TestServer.get();
        ClientOptions options = server.options().port(server.httpsPort).https(true).encoding(Encoding.JSON);
        try (Client client = Client.connect(options)) {
            assertEquals(KmipVersion.V3_0, client.version());
            String id = createKey(client, "java-3-0-key");
            GetRequest get = new GetRequest().uniqueIdentifier(id);
            GetResponse got = client.get(get);
            assertEquals(Id.of(id), got.uniqueIdentifier());
            assertNull(got.rawTtlv());
            assertNotNull(got.rawJson());

            GetRequest byName = new GetRequest().uniqueIdentifier(Id.name("java-3-0-key"));
            client.validateRequest(byName);
            assertTrue(client.previewRequest(byName).contains("java-3-0-key"));

            Item payload = client.sendRaw(get);
            assertEquals(ItemType.IDENTIFIER, payload.child(Tag.UNIQUE_IDENTIFIER).type());
            assertEquals(ItemType.IDENTIFIER, client.uniqueIdentifier(Tag.UNIQUE_IDENTIFIER, id).type());
            destroy(client, id);
        }
    }

    @Test
    void batch() {
        try (Client client = Client.connect(TestServer.get().options())) {
            String id = createKey(client, "java-batch-key");
            try (Batch batch = client.batch()) {
                batch.onError(BatchErrorContinuationOption.CONTINUE);
                Receipt<GetResponse> first = batch.add(new GetRequest().uniqueIdentifier(id));
                Receipt<GetResponse> second = batch.add(new GetRequest().uniqueIdentifier("no-such-object"));
                Receipt<DestroyResponse> third = batch.add(new DestroyRequest().uniqueIdentifier(id));
                assertEquals(0, first.number());
                assertEquals(2, third.number());
                BatchResults results = batch.send();
                assertEquals(3, results.size());
                assertNotNull(results.rawTtlv());
                assertNull(results.rawJson());
                assertNotNull(results.get(first).object());
                assertTrue(results.succeeded(first));
                assertFalse(results.succeeded(second));
                assertEquals(ErrorKind.SERVER, assertThrows(KmipException.class, () -> results.get(second)).kind());
                assertEquals(id, results.get(third).uniqueIdentifier().text());
                // A receipt of another batch is refused.
                try (Batch other = client.batch()) {
                    Receipt<GetResponse> foreign = other.add(new GetRequest().uniqueIdentifier(id));
                    assertThrows(IllegalArgumentException.class, () -> results.get(foreign));
                }
            }
        }
    }

    /** The client offers the groups it is told, and says which one TLS agreed on. */
    @Test
    void tlsDetails() {
        try (Client client = Client.connect(TestServer.get().options().groups("secp384r1"))) {
            TlsDetails details = client.tlsDetails().orElseThrow();
            assertEquals("TLSv1.3", details.version());
            assertTrue(details.cipherSuite().isPresent());
            assertEquals(java.util.Optional.of("secp384r1"), details.group());
            try (AsyncPool pool = AsyncPool.open(TestServer.get().options().groups("secp384r1"), 1)) {
                assertEquals(java.util.Optional.of(details), pool.tlsDetails());
            }
        }
        KmipException refused = assertThrows(KmipException.class,
            () -> Client.connect(TestServer.get().options().groups("NO-SUCH-GROUP")));
        assertEquals(ErrorKind.CONFIGURATION, refused.kind());
    }

    /** The signatures a client accepts, and the lists of revoked certificates it looks in. */
    @Test
    void whatTheServerMaySignWithAndWhetherItWasRevoked() {
        TestServer server = TestServer.get();
        Path nothing = server.file("ca.crl");
        // Its key is on P-256.
        ClientOptions good = server.options().signatureAlgorithms("ecdsa_secp256r1_sha256").crlFile(nothing);
        Client.connect(good).close();
        try (AsyncPool pool = AsyncPool.open(good, 1)) {
            assertTrue(pool.tlsDetails().isPresent());
        }
        KmipException refused = assertThrows(KmipException.class,
            () -> Client.connect(server.options().signatureAlgorithms("rsa_pss_rsae_sha256")));
        assertEquals(ErrorKind.TLS, refused.kind());
        refused = assertThrows(KmipException.class,
            () -> Client.connect(server.options().signatureAlgorithms("ed25519:NO-SUCH-NAME")));
        assertEquals(ErrorKind.CONFIGURATION, refused.kind());
        assertTrue(refused.getMessage().contains("NO-SUCH-NAME"), refused.getMessage());
        refused = assertThrows(KmipException.class,
            () -> Client.connect(server.options().crlFile(server.file("revoked.crl"))));
        assertEquals(ErrorKind.TLS, refused.kind());
        assertTrue(refused.getMessage().contains("certificate revoked"), refused.getMessage());
        refused = assertThrows(KmipException.class,
            () -> Client.connect(server.options().crlFile(server.file("no-such.crl"))));
        assertEquals(ErrorKind.CONFIGURATION, refused.kind());
    }

    /** The revocation lists in memory are as those of a file. */
    @Test
    void commonRevocationListsFromText() throws IOException {
        TestServer server = TestServer.get();
        byte[] nothing = Files.readAllBytes(server.file("ca.crl"));
        Client.connect(server.options().crlPem(nothing)).close();
        Client.connect(server.options().crlPem(nothing).crlFile(server.file("ca.crl"))).close();
        Client.connect(server.options().crlFiles(server.file("ca.crl"))).close();
        Path revoked = server.file("revoked.crl");
        for (ClientOptions options : List.of(server.options().crlPem(Files.readAllBytes(revoked)),
            server.options().crlFiles(revoked))) {
            KmipException refused = assertThrows(KmipException.class, () -> Client.connect(options));
            assertEquals(ErrorKind.TLS, refused.kind());
            assertTrue(refused.getMessage().contains("certificate revoked"), refused.getMessage());
        }
    }

    @Test
    void commonTlsSessionReused() {
        TestServer server = TestServer.get();
        int port = Integer.parseInt(server.ask("resumes").split(" ")[1]);
        ToIntFunction<ClientOptions> resumed = options -> {
            try (Client client = Client.connect(options.port(port))) {
                for (int sent = 0; sent < 3; sent++) {
                    client.discoverVersions(new DiscoverVersionsRequest());
                }
            }
            return Integer.parseInt(server.ask("resumed " + port).split(" ")[2]);
        };
        int reused = resumed.applyAsInt(server.options().connection(ConnectionMode.PER_REQUEST));
        assertTrue(reused > 0);
        assertEquals(reused, resumed.applyAsInt(
            server.options().connection(ConnectionMode.PER_REQUEST).disableTlsSessionReuse(true)));
        assertEquals(reused, resumed.applyAsInt(server.options().version(KmipVersion.V2_1)
            .certificateFile(server.file("other.pem")).keyFile(server.file("other.key"))));
    }

    @Test
    void commonServerNamedByItsCommonName() throws IOException {
        TestServer server = TestServer.get();
        int port = Integer.parseInt(server.ask("common-name").split(" ")[1]);
        ClientOptions named = server.options().host("127.0.0.1").port(port).serverName("kms.example.com");
        Client.connect(named).close();
        KmipException refused = assertThrows(KmipException.class,
            () -> Client.connect(named.requireSubjectAltName(true)));
        assertEquals(ErrorKind.TLS, refused.kind());
        assertTrue(refused.getMessage().contains("Subject Alternative Name"), refused.getMessage());
    }

    @Test
    void commonTlsCheckedWithoutConnecting() {
        TestServer server = TestServer.get();
        Path none = server.file("no-such-file");
        Path encrypted = server.file("client-encrypted.key");
        Path certificate = server.file("client.pem");
        for (var wrong : Map.<String, ClientOptions>ofEntries(
                Map.entry("ca_file", server.options().caFile(none)),
                Map.entry("certificate_file", server.options().certificateFile(none)),
                Map.entry("key_file", server.options().keyFile(server.file("server.key"))),
                Map.entry("key_passphrase", server.options().keyFile(encrypted).keyPassphrase("hunter2")),
                Map.entry("cipher_list", server.options().cipherList("NO-SUCH-CIPHER")),
                Map.entry("groups", server.options().groups("NO-SUCH-GROUP")),
                Map.entry("maximum_tls_version", server.options()
                    .minimumTlsVersion(TlsVersion.TLS_1_3).maximumTlsVersion(TlsVersion.TLS_1_2)),
                Map.entry("crl_file", server.options().crlFile(none)),
                Map.entry("crl_pem", server.options().crlPem(new byte[0]))).entrySet()) {
            KmipException checked = assertThrows(KmipException.class, wrong.getValue()::checkTls);
            assertEquals(ErrorKind.CONFIGURATION, checked.kind());
            assertEquals(wrong.getKey(), checked.values().orElseThrow().setting(), checked.getMessage());
            assertFalse(checked.getMessage().contains("hunter2"), checked.getMessage());
            // And so does connecting.
            KmipException refused = assertThrows(KmipException.class, () -> Client.connect(wrong.getValue()));
            assertEquals(checked.getMessage(), refused.getMessage());
            assertEquals(wrong.getKey(), refused.values().orElseThrow().setting());
        }
        // It needs no server, and what only the server can say is not an error.
        new ClientOptions().certificateFile(certificate).keyFile(encrypted)
            .keyPassphrase("kmipkit test passphrase").crlFile(server.file("revoked.crl")).checkTls();
    }

    /** An ephemeral Decrypt keeps its output on the server for the Encrypt after it. */
    @Test
    void ephemeral() {
        try (Client client = Client.connect(TestServer.get().options())) {
            String old = createKey(client, "java-ephemeral-old");
            String fresh = createKey(client, "java-ephemeral-new");
            client.activate(old).send();
            client.activate(fresh).send();
            byte[] secret = "secret".getBytes(java.nio.charset.StandardCharsets.UTF_8);
            byte[] ciphertext = client.encrypt(old, secret).send().data();
            try (Batch batch = client.batch()) {
                Receipt<DecryptResponse> decrypted = batch.add(
                    new DecryptRequest().uniqueIdentifier(old).data(ciphertext));
                Receipt<EncryptResponse> encrypted = batch.add(new EncryptRequest().uniqueIdentifier(fresh)
                    .data(OperationData.outputOf(io.github.kmipkit.spec.Data.DECRYPT)));
                assertEquals(batch, batch.ephemeral(decrypted));
                try (Batch other = client.batch()) {
                    assertThrows(IllegalArgumentException.class, () -> other.ephemeral(decrypted));
                }
                BatchResults results = batch.send();
                assertNull(results.get(decrypted).data());
                byte[] again = results.get(encrypted).data();
                assertArrayEquals(secret, client.decrypt(fresh, again).send().data());
            }
            Item reason = Structures.revocationReason(
                io.github.kmipkit.spec.RevocationReasonCode.CESSATION_OF_OPERATION);
            client.retire(old, reason).send();
            client.retire(fresh, reason).send();
        }
    }

    @Test
    void commonPoolSendsByItself() {
        TestServer server = TestServer.get();
        try (Pool pool = Pool.open(server.options(), 1)) {
            assertFalse(pool.send(new DiscoverVersionsRequest()).protocolVersions().isEmpty());
            assertEquals(List.of(1, 0), List.of(pool.idle(), pool.inUse()));
        }
        try (Pool pool = Pool.open(server.echoOptions(Encoding.JSON), 1)) {
            KmipException refused = assertThrows(KmipException.class,
                () -> pool.send(new GetRequest().uniqueIdentifier("a-key"),
                    new Call().clientCorrelationValue("by-the-pool")));
            assertEquals(ErrorKind.SERVER, refused.kind());
            assertTrue(refused.getMessage().contains("by-the-pool"));
            assertEquals(List.of(1, 0), List.of(pool.idle(), pool.inUse()));
        }
    }

    @Test
    void commonPoolClosedAtOnce() throws Exception {
        for (boolean waits : new boolean[] {false, true}) {
            CountDownLatch asked = new CountDownLatch(1);
            CountDownLatch goesOn = new CountDownLatch(1);
            Pool pool = Pool.open(TestServer.get().options().requestHook(message -> {
                asked.countDown();
                try {
                    assertTrue(goesOn.await(30, TimeUnit.SECONDS));
                } catch (InterruptedException interrupted) {
                    throw new IllegalStateException(interrupted);
                }
                return Verdict.send();
            }), 1);
            Client client = pool.acquire();
            CompletableFuture<DiscoverVersionsResponse> sending =
                CompletableFuture.supplyAsync(() -> client.discoverVersions(new DiscoverVersionsRequest()));
            assertTrue(asked.await(30, TimeUnit.SECONDS));
            CompletableFuture<Void> closed = CompletableFuture.completedFuture(null);
            if (waits) {
                closed = CompletableFuture.runAsync(pool::close);
                while (!pool.isClosed()) {
                    Thread.sleep(1);
                }
            } else {
                pool.closeNow();
            }
            assertTrue(pool.isClosed());
            assertThrows(IllegalStateException.class, pool::acquire);
            Thread.sleep(200);
            assertFalse(sending.isDone());
            assertEquals(!waits, closed.isDone());
            goesOn.countDown();
            assertFalse(sending.get(30, TimeUnit.SECONDS).protocolVersions().isEmpty());
            closed.get(30, TimeUnit.SECONDS);
            assertThrows(IllegalStateException.class, () -> client.discoverVersions(new DiscoverVersionsRequest()));
            pool.close();
        }
    }

    @Test
    void pool() throws Exception {
        ClientOptions options = TestServer.get().options().poolWait(Duration.ofSeconds(10));
        Client kept;
        try (Pool pool = Pool.open(options, 2)) {
            assertEquals(2, pool.size());
            ExecutorService workers = Executors.newFixedThreadPool(4);
            AtomicInteger done = new AtomicInteger();
            List<Future<?>> futures = new ArrayList<>();
            for (int worker = 0; worker < 4; worker++) {
                String name = "java-pool-key-" + worker;
                futures.add(workers.submit(() -> {
                    for (int i = 0; i < 3; i++) {
                        try (Client client = pool.acquire()) {
                            destroy(client, createKey(client, name));
                            done.incrementAndGet();
                        }
                    }
                }));
            }
            for (Future<?> future : futures) {
                future.get();
            }
            workers.shutdown();
            assertEquals(12, done.get());
            assertTrue(pool.idle() >= 1 && pool.idle() <= 2);

            Optional<Client> one = pool.tryAcquire();
            Optional<Client> two = pool.tryAcquire();
            Optional<Client> three = pool.tryAcquire();
            assertTrue(one.isPresent() && two.isPresent());
            assertTrue(three.isEmpty());
            one.get().close();
            kept = two.get();
        }
        // A client the pool lent is closed with the pool.
        assertTrue(kept.isClosed());
        assertEquals(KmipVersion.V2_1, kept.version());
    }

    @Test
    void connectionErrors() {
        TestServer server = TestServer.get();
        assertEquals(ErrorKind.INVALID_ARGUMENT,
            assertThrows(KmipException.class, () -> Client.connect(new ClientOptions())).kind());

        // Without the CA the server's certificate is not trusted.
        ClientOptions untrusting = new ClientOptions().host("localhost").port(server.port)
            .certificateFile(server.file("client.pem")).keyFile(server.file("client.key"));
        KmipException tls = assertThrows(KmipException.class, () -> Client.connect(untrusting));
        assertEquals(ErrorKind.TLS, tls.kind());
        assertTrue(tls.nothingWasSent());
        assertNotNull(tls.hint());
        // It may be in any of several files.
        Client.connect(untrusting.caFiles(server.file("client.pem"), server.file("ca.pem"))).close();

        // Nobody listens on port 1: the request never left.
        KmipException closed = assertThrows(KmipException.class, () -> Client.connect(server.options().port(1)));
        assertEquals(ErrorKind.CONNECTION, closed.kind());
        assertTrue(closed.isConnectionFailure());
        assertTrue(closed.nothingWasSent());

        // A newest TLS older than the oldest: an error, before any exchange.
        ClientOptions backwards = server.options().minimumTlsVersion(TlsVersion.TLS_1_3)
            .maximumTlsVersion(TlsVersion.TLS_1_2);
        KmipException reversed = assertThrows(KmipException.class, () -> Client.connect(backwards));
        assertEquals(ErrorKind.CONFIGURATION, reversed.kind());
        assertTrue(reversed.getMessage().contains("maximum TLS version"), reversed.getMessage());

        // An encrypted key: without its passphrase an error at once, never a
        // question on the terminal; with it, a connection.
        ClientOptions encrypted = server.options().keyFile(server.file("client-encrypted.key"));
        KmipException locked = assertThrows(KmipException.class, () -> Client.connect(encrypted));
        assertEquals(ErrorKind.CONFIGURATION, locked.kind());
        assertTrue(locked.hint().contains("ClientOptions.keyPassphrase"), locked.hint());
        encrypted.keyPassphrase("kmipkit test passphrase");
        assertFalse(encrypted.toString().contains("kmipkit test passphrase"), encrypted.toString());
        try (Client opened = Client.connect(encrypted)) {
            assertNotNull(opened.version());
        }

        // A closed client says so, whatever is asked.
        Client client = Client.connect(server.options());
        client.close();
        client.close();
        assertThrows(IllegalStateException.class, () -> client.get(new GetRequest().uniqueIdentifier("x")));
    }

    /** A path for HTTPS turns HTTPS on. */
    @Test
    void httpsPathWithoutHttps() {
        TestServer server = TestServer.get();
        try (Client client = Client.connect(server.options().port(server.httpsPort).https(false).httpsPath("/kmip"))) {
            assertEquals(KmipVersion.V3_0, client.version());
            String id = createKey(client, "java-https-path-key");
            assertNotNull(client.get(new GetRequest().uniqueIdentifier(id)).rawTtlv());
            destroy(client, id);
        }
    }

    /** Checking and previewing with a pool need no connection: nobody listens there. */
    @Test
    void aPoolChecksARequestWithoutAConnection() {
        AtomicInteger asked = new AtomicInteger();
        ClientOptions options = new ClientOptions().host("localhost").port(1)
            .versions(KmipVersion.V2_0, KmipVersion.V2_1)
            .requestHook(message -> {
                asked.incrementAndGet();
                return Verdict.send();
            });
        GetRequest ask = new GetRequest().uniqueIdentifier("a-key");
        Pool pool = Pool.open(options, 1);
        try (pool) {
            pool.validateRequest(ask);
            assertTrue(pool.previewRequest(ask).contains("a-key"));
            assertEquals(2, asked.get());
            KmipException notIn = assertThrows(KmipException.class,
                () -> pool.validateRequest(new GetRequest().uniqueIdentifier(Id.name("a-key"))));
            assertTrue(notIn.isNotInVersion());
            assertEquals(0, pool.idle());
        }
        assertThrows(IllegalStateException.class, () -> pool.validateRequest(ask));
    }

    @Test
    void optionsShowWhatTlsAndThePoolWereTold() {
        String shown = new ClientOptions().host("h").cipherList("A").cipherSuites("B").groups("C")
            .minimumTlsVersion(TlsVersion.TLS_1_2).maximumTlsVersion(TlsVersion.TLS_1_3)
            .maxMessageSize(1000).maxDepth(9).poolWait(Duration.ofSeconds(3)).toString();
        for (String each : List.of("cipherList=A", "cipherSuites=B", "groups=C", "minimumTlsVersion=",
            "maximumTlsVersion=", "maxMessageSize=1000", "maxDepth=9", "poolWait=PT3S")) {
            assertTrue(shown.contains(each), shown);
        }
    }

    @Test
    void optionsDoNotShowSecrets() {
        ClientOptions options = new ClientOptions().host("h").credential("user", "hunter2")
            .keyPem("-----BEGIN PRIVATE KEY-----".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertFalse(options.toString().contains("hunter2"), options.toString());
        assertFalse(options.toString().contains("PRIVATE"), options.toString());
        options.httpsPath("/kmip?token=hunter2");
        assertTrue(options.toString().contains("httpsPath=/kmip,"), options.toString());
        assertFalse(options.toString().contains("hunter2"), options.toString());
    }

    @Test
    void aTextOfTheServerStaysOnItsLine() {
        String sent = "a\nb\r\t\u001b[0m\u2028\\";
        String shown = "a\\nb\\r\\t\\u{1b}[0m\\u{2028}\\\\";
        assertEquals("ActivateRequest[uniqueIdentifier=" + shown + "]",
            new ActivateRequest().uniqueIdentifier(sent).toString());
        assertEquals("[" + shown + ", REFERENCE:" + shown + "]", Show.value(List.of(Id.of(sent), Id.reference(sent))));
        assertEquals("X[text=" + shown + "]", Show.structure("X", "text", sent));
        // The identifier itself is the text.
        assertEquals(sent, Id.of(sent).toString());
    }
}
