package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.KeyFormatType;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.PutFunction;
import io.github.kmipkit.spec.QueryFunction;
import io.github.kmipkit.spec.ResultReason;
import io.github.kmipkit.spec.State;
import io.github.kmipkit.spec.Tag;
import io.github.kmipkit.types.MessageExtension;
import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/** The other direction: what a server sends to the client (tests/c/abi.c). */
class ServeTest {
    /** What the handler of the tests received. */
    static final class Received {
        final AtomicInteger puts = new AtomicInteger();
        final AtomicInteger notifications = new AtomicInteger();
        final AtomicInteger queries = new AtomicInteger();
        final AtomicReference<String> putId = new AtomicReference<>();
        final AtomicInteger putObjectTag = new AtomicInteger();
        final AtomicInteger messages = new AtomicInteger();
        final AtomicReference<KmipVersion> messageVersion = new AtomicReference<>();

        Handler handler() {
            return new Handler()
                .onPut(put -> {
                    if ("refuse-me".equals(put.uniqueIdentifier().text())) {
                        throw new KmipRefusal(ResultReason.PERMISSION_DENIED, "not this one");
                    }
                    puts.incrementAndGet();
                    putId.set(put.uniqueIdentifier().text());
                    putObjectTag.set(put.object().tag());
                    assertEquals(PutFunction.NEW, put.putFunction());
                })
                .onNotify(notify -> {
                    if (!"changed-key".equals(notify.uniqueIdentifier().text())
                        || notify.attributes().size() != 1) {
                        throw new IllegalStateException("not the notification sent");
                    }
                    notifications.incrementAndGet();
                })
                .onQuery((query, version, answer) -> {
                    if (version != KmipVersion.V2_1 || query.queryFunctions().size() != 1) {
                        throw new IllegalStateException("not the query sent");
                    }
                    queries.incrementAndGet();
                    return answer.withVendorIdentification("java");
                })
                .onMessage(version -> {
                    messages.incrementAndGet();
                    messageVersion.set(version);
                });
        }
    }

    /** A secret key as a server would put it. */
    static Item symmetricKey() {
        byte[] bytes = new byte[16];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) (i + 1);
        }
        return Item.structure(Tag.SYMMETRIC_KEY,
            Item.structure(Tag.KEY_BLOCK,
                Item.enumeration(Tag.KEY_FORMAT_TYPE, KeyFormatType.RAW),
                Item.structure(Tag.KEY_VALUE, Item.bytes(Tag.KEY_MATERIAL, bytes)),
                Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
                Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 128)));
    }

    /** What the "server" of these tests does over a client: Put, Notify, Query. */
    static void sendAsServer(Client server, Received received) {
        PutRequest put = new PutRequest().uniqueIdentifier("pushed-key").putFunction(PutFunction.NEW)
            .object(symmetricKey());
        server.put(put);
        assertEquals(1, received.puts.get());
        assertEquals("pushed-key", received.putId.get());
        assertEquals(Tag.SYMMETRIC_KEY, received.putObjectTag.get());

        KmipException refused = assertThrows(KmipException.class,
            () -> server.put(put.uniqueIdentifier("refuse-me")));
        assertEquals(ResultReason.PERMISSION_DENIED, refused.resultReason());
        assertEquals("not this one", refused.resultMessage());

        server.notify(new NotifyRequest().uniqueIdentifier("changed-key")
            .attributes(new Attributes().addEnumeration(Tag.STATE, State.ACTIVE)));
        assertEquals(1, received.notifications.get());

        QueryResponse answer = server.query(new QueryRequest()
            .queryFunctions(List.of(QueryFunction.QUERY_SERVER_INFORMATION)));
        assertEquals("java", answer.vendorIdentification());
        assertEquals(1, received.queries.get());
        // Told of each message first, with its version.
        assertTrue(received.messages.get() >= 4, "messages: " + received.messages.get());
        assertEquals(KmipVersion.V2_1, received.messageVersion.get());
    }

    @Test
    void transportAndHandler() {
        Received received = new Received();
        Handler handler = received.handler();
        AtomicInteger closed = new AtomicInteger();
        Transport loopBack = new Transport() {
            @Override
            public byte[] exchange(byte[] request) {
                return Kmip.respond(handler, request).reply();
            }

            @Override
            public void close() {
                closed.incrementAndGet();
            }
        };
        try (Client server = Client.over(loopBack, KmipVersion.V2_1)) {
            sendAsServer(server, received);
            // A transport of the program cannot limit the time of one
            // exchange: a call that asks for it fails before anything is sent.
            int before = received.messages.get();
            KmipException unlimited = assertThrows(KmipException.class, () -> server.send(new QueryRequest(),
                new Call().exchangeTimeout(java.time.Duration.ofSeconds(1))));
            assertTrue(unlimited.getMessage().contains("cannot limit"), unlimited.getMessage());
            assertEquals(before, received.messages.get());
        }
        assertEquals(1, closed.get());

        // A transport that fails says why.
        try (Client broken = Client.over(request -> {
            throw new java.io.IOException("the tunnel is down");
        }, KmipVersion.V2_1)) {
            KmipException failure = assertThrows(KmipException.class,
                () -> broken.get(new GetRequest().uniqueIdentifier("x")));
            assertTrue(failure.getMessage().contains("the tunnel is down"), failure.getMessage());
        }
    }

    @Test
    void anythingAHandlerThrowsIsAGeneralFailure() {
        Handler handler = new Handler().onPut(put -> {
            throw new IllegalStateException("a bug");
        });
        try (Client server = Client.over(request -> Kmip.respond(handler, request).reply(), KmipVersion.V2_1)) {
            KmipException refused = assertThrows(KmipException.class, () -> server.put(new PutRequest()
                .uniqueIdentifier("k").putFunction(PutFunction.NEW).object(symmetricKey())));
            assertEquals(ResultReason.GENERAL_FAILURE, refused.resultReason());
            // Without a function, a Notify is refused as not supported.
            KmipException unsupported = assertThrows(KmipException.class, () -> server.notify(
                new NotifyRequest().uniqueIdentifier("k")
                    .attributes(new Attributes().addEnumeration(Tag.STATE, State.ACTIVE))));
            assertEquals(ResultReason.OPERATION_NOT_SUPPORTED, unsupported.resultReason());
        }
    }

    @Test
    void listener() throws Exception {
        TestServer test = TestServer.get();
        Received received = new Received();
        ListenerOptions options = new ListenerOptions("127.0.0.1:0")
            .certificateFile(test.file("server.pem"))
            .keyFile(test.file("server.key"))
            .caFiles(test.file("ca.pem"))
            .timeout(java.time.Duration.ofSeconds(10));
        try (Listener listener = Listener.bind(options)) {
            int port = listener.port();
            assertTrue(port != 0);
            CompletableFuture<ServeEnd> served = CompletableFuture.supplyAsync(() -> {
                try (Connection connection = listener.accept()) {
                    assertTrue(connection.peer().startsWith("127.0.0.1:"), connection.peer());
                    assertNotNull(connection.peerCertificate());
                    assertTrue(connection.peerCertificate().length > 100);
                    return connection.serve(received.handler());
                }
            });
            // The server's side: it connects to the client's listener.
            try (Client server = Client.connect(test.options().port(port).version(KmipVersion.V2_1))) {
                sendAsServer(server, received);
            }
            assertEquals(ServeEnd.CLOSED, served.get(30, TimeUnit.SECONDS));
        }
    }

    private static ListenerOptions listening(TestServer test) {
        return new ListenerOptions("127.0.0.1:0")
            .certificateFile(test.file("server.pem"))
            .keyFile(test.file("server.key"))
            .caFile(test.file("ca.pem"))
            .timeout(java.time.Duration.ofSeconds(10));
    }

    /**
     * One connection from a client with {@code client} to a listener with
     * {@code options}: whether TLS agreed. If not, both sides say so with
     * the kind {@link ErrorKind#TLS}.
     */
    private static boolean handshake(ListenerOptions options, ClientOptions client) throws Exception {
        try (Listener listener = Listener.bind(options)) {
            CompletableFuture<KmipException> accepting = CompletableFuture.supplyAsync(() -> {
                try (Connection connection = listener.accept()) {
                    assertNotNull(connection.peerCertificate());
                    return null;
                } catch (KmipException refused) {
                    return refused;
                }
            });
            KmipException connecting = null;
            Client server = null;
            // One version of KMIP: connecting is the TLS handshake and no more.
            try {
                server = Client.connect(client.port(listener.port()).version(KmipVersion.V2_1));
            } catch (KmipException refused) {
                connecting = refused;
            }
            // The client stays until the listener has accepted. In TLS 1.3 its
            // handshake ends first, and a listener whose peer hangs up before
            // it has written its session tickets says, on Windows, that the
            // handshake failed.
            KmipException accepted;
            try {
                accepted = accepting.get(30, TimeUnit.SECONDS);
            } finally {
                if (server != null) {
                    server.close();
                }
            }
            assertEquals(connecting == null, accepted == null);
            if (accepted != null) {
                assertEquals(ErrorKind.TLS, accepted.kind());
                assertEquals(ErrorKind.TLS, connecting.kind());
            }
            return accepted == null;
        }
    }

    /**
     * The TLS a listener accepts: a client that offers an older version than
     * its minimum, or shares no cipher suite with it, fails the handshake;
     * one that offers enough connects. The certificates of the tests have
     * elliptic curve keys.
     */
    @Test
    void minimumTlsVersionAndCiphers() throws Exception {
        TestServer test = TestServer.get();
        assertTrue(handshake(listening(test), test.options().maximumTlsVersion(TlsVersion.TLS_1_2)));
        ListenerOptions only13 = listening(test).minimumTlsVersion(TlsVersion.TLS_1_3);
        assertTrue(only13.toString().contains("minimumTlsVersion"), only13.toString());
        assertTrue(!handshake(only13, test.options().maximumTlsVersion(TlsVersion.TLS_1_2)));
        assertTrue(handshake(only13, test.options()));

        ListenerOptions oneCipher = listening(test).cipherList("ECDHE-ECDSA-AES256-GCM-SHA384");
        assertTrue(!handshake(oneCipher, test.options().maximumTlsVersion(TlsVersion.TLS_1_2)
            .cipherList("ECDHE-ECDSA-AES128-GCM-SHA256")));
        assertTrue(handshake(oneCipher, test.options().maximumTlsVersion(TlsVersion.TLS_1_2)
            .cipherList("ECDHE-ECDSA-AES256-GCM-SHA384")));

        ListenerOptions oneSuite = listening(test).cipherSuites("TLS_AES_256_GCM_SHA384");
        assertTrue(!handshake(oneSuite, test.options().minimumTlsVersion(TlsVersion.TLS_1_3)
            .cipherSuites("TLS_AES_128_GCM_SHA256")));
        assertTrue(handshake(oneSuite, test.options().minimumTlsVersion(TlsVersion.TLS_1_3)
            .cipherSuites("TLS_AES_256_GCM_SHA384")));

        // A list OpenSSL does not have is said when the listener is made.
        KmipException unknown = assertThrows(KmipException.class,
            () -> Listener.bind(listening(test).cipherList("NO-SUCH-CIPHER")));
        assertEquals(ErrorKind.CONFIGURATION, unknown.kind());
    }

    /**
     * Closing the listener interrupts an accept that waits, quickly, with the
     * default accept timeout (5 minutes) and with none; every accept after it
     * says the same.
     */
    @Test
    void closingInterruptsAnAcceptThatWaits() throws Exception {
        TestServer test = TestServer.get();
        for (java.time.Duration timeout : new java.time.Duration[] {null, java.time.Duration.ofSeconds(-1)}) {
            Listener listener = Listener.bind(listening(test).acceptTimeout(timeout));
            CompletableFuture<KmipException> accepting = CompletableFuture.supplyAsync(
                () -> assertThrows(KmipException.class, listener::accept));
            Thread.sleep(100);
            long closing = System.nanoTime();
            listener.close();
            KmipException closed = accepting.get(5, TimeUnit.SECONDS);
            assertTrue(System.nanoTime() - closing < 1_000_000_000L);
            assertEquals(ErrorKind.LISTENER_CLOSED, closed.kind());
            assertTrue(closed.nothingWasSent());
            assertTrue(closed.hint().contains("stop accepting"), closed.hint());
            assertTrue(closed.hint().contains("Listener.close()"), closed.hint());
            KmipException after = assertThrows(KmipException.class, listener::accept);
            assertEquals(ErrorKind.LISTENER_CLOSED, after.kind());
            assertTrue(after.hint().contains("stop accepting"), after.hint());
            listener.close();
        }
    }

    /** A connection to {@code listener}, and the client that made it, at {@code port}. */
    private static Client connected(TestServer test, Listener listener, int port, AtomicReference<Connection> accepted)
        throws Exception {
        CompletableFuture<Connection> accepting = CompletableFuture.supplyAsync(listener::accept);
        Client client = Client.connect(test.options().port(port).version(KmipVersion.V2_1).retry(Retry.of(0,
            java.time.Duration.ZERO)));
        accepted.set(accepting.get(30, TimeUnit.SECONDS));
        return client;
    }

    /**
     * A client whose bytes trickle, each well within the timeout, is cut at
     * the message timeout; one that is only slow is served.
     */
    @Test
    void aMessageHasADeadlineHoweverItsBytesAreSpread() throws Exception {
        TestServer test = TestServer.get();
        NotifyRequest notify = new NotifyRequest().uniqueIdentifier("changed-key")
            .attributes(new Attributes().addEnumeration(Tag.STATE, State.ACTIVE));
        for (boolean honest : new boolean[] {false, true}) {
            Received received = new Received();
            ListenerOptions options = listening(test).timeout(java.time.Duration.ofSeconds(60))
                .messageTimeout(java.time.Duration.ofSeconds(honest ? 60 : 1));
            assertTrue(options.toString().contains("messageTimeout"), options.toString());
            AtomicReference<Connection> accepted = new AtomicReference<>();
            try (Listener listener = Listener.bind(options);
                 TricklingRelay relay = new TricklingRelay(listener.port())) {
                Client client = connected(test, listener, relay.port(), accepted);
                try (Connection connection = accepted.get()) {
                    relay.trickle(honest ? 1 : 100);
                    CompletableFuture<Void> sending = CompletableFuture.runAsync(() -> client.notify(notify));
                    if (honest) {
                        CompletableFuture<ServeEnd> serving = CompletableFuture.supplyAsync(
                            () -> connection.serve(received.handler()));
                        sending.get(60, TimeUnit.SECONDS);
                        client.close();
                        assertEquals(ServeEnd.CLOSED, serving.get(30, TimeUnit.SECONDS));
                        assertEquals(1, received.notifications.get());
                    } else {
                        long started = System.nanoTime();
                        KmipException slow = assertThrows(KmipException.class,
                            () -> connection.serve(received.handler()));
                        assertTrue(System.nanoTime() - started < 15_000_000_000L);
                        assertEquals(ErrorKind.TIMEOUT, slow.kind());
                        assertTrue(slow.hint().contains("ListenerOptions.messageTimeout"), slow.hint());
                        assertThrows(java.util.concurrent.ExecutionException.class,
                            () -> sending.get(30, TimeUnit.SECONDS));
                    }
                } finally {
                    client.close();
                }
            }
        }
    }

    /** Closing a connection ends a serve in another thread that has no limit of its own. */
    @Test
    void closingAConnectionEndsAServeThatWaits() throws Exception {
        TestServer test = TestServer.get();
        ListenerOptions options = listening(test).timeout(java.time.Duration.ofSeconds(-1))
            .messageTimeout(java.time.Duration.ofSeconds(-1));
        AtomicReference<Connection> accepted = new AtomicReference<>();
        try (Listener listener = Listener.bind(options);
             Client client = connected(test, listener, listener.port(), accepted)) {
            Connection connection = accepted.get();
            CompletableFuture<KmipException> serving = CompletableFuture.supplyAsync(
                () -> assertThrows(KmipException.class, () -> connection.serve(new Received().handler())));
            // Answered: it serves, and waits for the next one.
            client.query(new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS)));
            // Without waiting for what it is doing.
            assertFalse(connection.isClosed());
            long closing = System.nanoTime();
            connection.close();
            assertTrue(connection.isClosed());
            KmipException closed = serving.get(15, TimeUnit.SECONDS);
            assertTrue(System.nanoTime() - closing < 15_000_000_000L);
            assertEquals(ErrorKind.CONNECTION, closed.kind());
            assertTrue(closed.closedHere());
            assertTrue(closed.getMessage().contains("closed by this program"), closed.getMessage());
            assertTrue(closed.hint().contains("Connection.close()"), closed.hint());
            connection.close();
            assertTrue(connection.peer().startsWith("127.0.0.1:"), connection.peer());
        }
    }

    /** A program that answers one by one: receive, respond and reply. */
    @Test
    void receiveAndReplyOneByOne() throws Exception {
        TestServer test = TestServer.get();
        AtomicReference<Connection> accepted = new AtomicReference<>();
        try (Listener listener = Listener.bind(listening(test))) {
            Client client = connected(test, listener, listener.port(), accepted);
            Connection connection = accepted.get();
            CompletableFuture<Integer> answering = CompletableFuture.supplyAsync(() -> {
                int answered = 0;
                for (byte[] request; (request = connection.receive()) != null; answered++) {
                    connection.reply(Kmip.respond(new Received().handler(), request).reply());
                }
                return answered;
            });
            QueryRequest query = new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_SERVER_INFORMATION));
            assertEquals("java", client.query(query).vendorIdentification());
            assertEquals("java", client.query(query).vendorIdentification());
            client.close();
            assertEquals(2, answering.get(30, TimeUnit.SECONDS));
            assertEquals(null, connection.receive());
            connection.close();
        }
    }

    /** What a listener over HTTPS answers to requests that cannot be read, and what the program is told. */
    @Test
    void commonListenerThatReadsWhatItCannot() throws Exception {
        TestServer test = TestServer.get();
        String[][] cases = {
            {"unreadable", "200:application/json 200:text/xml 200:application/octet-stream", "handed over"},
            {"unreadable", "400:text/plain 400:text/plain 200:application/octet-stream", ""},
            {"head", "400:text/plain", ""},
            {"large", "413:text/plain", ""},
        };
        for (String[] each : cases) {
            ListenerOptions options = listening(test).https(null).handOverUnreadable(!each[2].isEmpty());
            try (Listener listener = Listener.bind(options)) {
                String command = "posts " + listener.port() + " " + each[0];
                CompletableFuture<String> posting = CompletableFuture.supplyAsync(() -> test.ask(command));
                Connection connection = listener.accept();
                assertEquals(Encoding.TTLV, connection.encoding());
                AtomicReference<Encoding> inside = new AtomicReference<>();
                Handler handler = new Handler().onMessage(version -> inside.set(connection.encoding()));
                if (!each[2].isEmpty()) {
                    // What cannot be read is answered as what is not KMIP.
                    byte[] failure = Kmip.respond(handler, new byte[1]).reply();
                    KmipException json = assertThrows(KmipException.class, () -> connection.serve(handler));
                    assertEquals(ErrorKind.INVALID_RESPONSE, json.kind());
                    assertFalse(json.toString().contains("\"secret\""));
                    assertEquals(Encoding.JSON, connection.encoding());
                    connection.reply(failure);
                    KmipException xml = assertThrows(KmipException.class, connection::receive);
                    assertEquals(ErrorKind.INVALID_RESPONSE, xml.kind());
                    assertEquals(Encoding.XML, connection.encoding());
                    connection.reply(failure);
                }
                if (each[0].equals("unreadable")) {
                    assertEquals(ServeEnd.CLOSED, connection.serve(handler));
                    assertEquals(Encoding.TTLV, inside.get());
                } else {
                    KmipException refused = assertThrows(KmipException.class, connection::receive);
                    assertEquals(ErrorKind.HTTP, refused.kind());
                    assertEquals(null, connection.receive());
                }
                assertEquals("posts " + each[1], posting.get(30, TimeUnit.SECONDS));
                connection.close();
                assertThrows(IllegalStateException.class, connection::encoding);
            }
        }
    }

    /** The header of a balancer, before the TLS handshake. */
    @Test
    void commonListenerBehindABalancer() throws Exception {
        TestServer test = TestServer.get();
        String[][] cases = {
            {"balanced", "200:application/octet-stream"}, {"cut", "closed"}, {"slow", "closed"},
        };
        for (String[] each : cases) {
            ListenerOptions options = listening(test).https(null);
            if (each[0].equals("slow")) {
                options.handshakeTimeout(Duration.ofMillis(300));
            }
            try (Listener listener = Listener.bind(options)) {
                String command = "posts " + listener.port() + " " + each[0];
                CompletableFuture<String> posting = CompletableFuture.supplyAsync(() -> test.ask(command));
                Incoming incoming = listener.incoming();
                assertTrue(incoming.socket() >= 0);
                assertEquals(0, incoming.readExactly(0).length);
                assertThrows(IllegalArgumentException.class, () -> incoming.readExactly(-1));
                if (each[0].equals("balanced")) {
                    byte[] start = incoming.readExactly(16);
                    assertEquals("0d0a0d0a000d0a515549540a2111000c", HexFormat.of().formatHex(start));
                    byte[] rest = incoming.readExactly((start[14] & 0xff) << 8 | start[15] & 0xff);
                    assertEquals("c0000207c00002019d781640", HexFormat.of().formatHex(rest));
                    try (Connection connection = incoming.handshake()) {
                        assertEquals(ServeEnd.CLOSED, connection.serve(new Handler()));
                    }
                } else {
                    KmipException failed = assertThrows(KmipException.class, () -> incoming.readExactly(16));
                    assertEquals(each[0].equals("cut") ? ErrorKind.CONNECTION : ErrorKind.TIMEOUT, failed.kind());
                    incoming.close();
                }
                assertThrows(IllegalStateException.class, () -> incoming.readExactly(1));
                assertThrows(IllegalStateException.class, incoming::socket);
                assertEquals("posts " + each[1], posting.get(30, TimeUnit.SECONDS));
            }
        }
    }

    /** A client that comes back, with a TLS session of another server to offer. */
    @Test
    void commonListenerWhoseClientComesBack() throws Exception {
        TestServer test = TestServer.get();
        for (String session : List.of("ticket-1.3", "ticket-1.2", "id-1.2")) {
            try (Listener listener = Listener.bind(listening(test).https(null))) {
                String command = "posts " + listener.port() + " " + session;
                CompletableFuture<String> coming = CompletableFuture.supplyAsync(() -> test.ask(command));
                byte[][] certificates = new byte[2][];
                for (int i = 0; i < 2; i++) {
                    try (Connection connection = listener.accept()) {
                        certificates[i] = connection.peerCertificate();
                        assertEquals(ServeEnd.CLOSED, connection.serve(new Handler()));
                    }
                }
                assertNotNull(certificates[0]);
                assertArrayEquals(certificates[0], certificates[1]);
                assertEquals("posts 200:application/octet-stream 200:application/octet-stream",
                    coming.get(30, TimeUnit.SECONDS));
            }
        }
    }

    private static final String POSTED = "posts 200:application/octet-stream";

    /** What a client that posts to the listener is answered; the failure of accepting it goes in {@code refused}. */
    private static String posted(TestServer test, Listener listener, String what, AtomicReference<String> refused)
            throws Exception {
        String command = "posts " + listener.port() + " " + what;
        CompletableFuture<String> posting = CompletableFuture.supplyAsync(() -> test.ask(command));
        try (Connection connection = listener.accept()) {
            assertEquals(ServeEnd.CLOSED, connection.serve(new Handler()));
        } catch (KmipException e) {
            assertEquals(ErrorKind.TLS, e.kind(), e.toString());
            refused.set(e.getMessage());
        }
        return posting.get(30, TimeUnit.SECONDS);
    }

    /** The client of the tests has the Common Name `client`, and no host name. */
    @Test
    void commonListenerThatKnowsItsServers() throws Exception {
        TestServer test = TestServer.get();
        AtomicReference<String> refused = new AtomicReference<>();
        String[][] good = {{"client"}, {"kms.example.com", "client"}};
        for (String[] names : good) {
            try (Listener listener = Listener.bind(listening(test).https(null).serverNames(names).allowCommonName(true))) {
                assertEquals(POSTED, posted(test, listener, "once", refused));
            }
        }
        ListenerOptions other = listening(test).https(null).serverNames("kms.example.com").allowCommonName(true);
        assertTrue(other.toString().contains("kms.example.com"), other.toString());
        try (Listener listener = Listener.bind(other)) {
            assertEquals("posts closed", posted(test, listener, "once", refused));
            assertTrue(refused.get().toLowerCase(java.util.Locale.ROOT).contains("hostname mismatch"), refused.get());
        }
        try (Listener listener = Listener.bind(listening(test).https(null).serverNames("client"))) {
            assertEquals("posts closed", posted(test, listener, "once", refused));
            assertTrue(refused.get().contains("Subject Alternative Name"), refused.get());
        }
    }

    /** The file of the lists is read again for each connection. */
    @Test
    void commonListenerThatLooksForWhatWasRevoked() throws Exception {
        TestServer test = TestServer.get();
        AtomicReference<String> refused = new AtomicReference<>();
        byte[] none = Files.readAllBytes(test.file("ca.crl"));
        byte[] revoked = Files.readAllBytes(test.file("revoked.crl"));
        Path lists = Files.createTempFile("kmipkit-listener", ".crl");
        try {
            Files.write(lists, none);
            try (Listener listener = Listener.bind(listening(test).https(null).crlFile(lists))) {
                assertEquals(POSTED, posted(test, listener, "once", refused));
                Files.write(lists, revoked);
                assertEquals("posts closed", posted(test, listener, "once", refused));
                assertTrue(refused.get().contains("certificate revoked"), refused.get());
                Files.write(lists, none);
                assertEquals(POSTED, posted(test, listener, "once", refused));
            }
        } finally {
            Files.delete(lists);
        }
        try (Listener listener = Listener.bind(listening(test).https(null).crlPem(none))) {
            assertEquals(POSTED, posted(test, listener, "once", refused));
        }
        try (Listener listener = Listener.bind(listening(test).https(null).crlPem(revoked))) {
            assertEquals("posts closed", posted(test, listener, "once", refused));
        }
        for (String file : new String[] {"ca.crl", "revoked.crl"}) {
            try (Listener listener = Listener.bind(listening(test).https(null).crlFiles(test.file(file)))) {
                assertEquals(file.equals("ca.crl") ? POSTED : "posts closed",
                    posted(test, listener, "once", refused));
            }
        }
        ByteArrayOutputStream both = new ByteArrayOutputStream();
        both.write(Files.readAllBytes(test.file("ca.pem")));
        both.write(none);
        KmipException wrong = assertThrows(KmipException.class,
            () -> Listener.bind(listening(test).caFile(null).caPem(both.toByteArray())));
        assertEquals("ca_pem", wrong.values().orElseThrow().setting());
    }

    /** A connection that says nothing, and one that posts beside it. */
    @Test
    void commonListenerThatNobodyHolds() throws Exception {
        TestServer test = TestServer.get();
        try (Listener listener = Listener.bind(listening(test).https(null))) {
            assertEquals(POSTED, posted(test, listener, "silent", new AtomicReference<>()));
        }
        ListenerOptions one = listening(test).https(null).maxHandshakes(1).maxHandshakesPerAddress(1)
            .acceptTimeout(java.time.Duration.ofMillis(300));
        assertTrue(one.toString().contains("maxHandshakesPerAddress=1"), one.toString());
        try (Listener listener = Listener.bind(one)) {
            String command = "posts " + listener.port() + " silent";
            CompletableFuture<String> posting = CompletableFuture.supplyAsync(() -> test.ask(command));
            while (!posting.isDone()) {
                // Its time ends, or the handshake of the one that says nothing.
                KmipException ended = assertThrows(KmipException.class, listener::accept);
                assertTrue(ended.kind() == ErrorKind.TIMEOUT || ended.kind() == ErrorKind.TLS, ended.toString());
            }
            assertEquals("posts closed", posting.get());
        }
        assertThrows(IllegalArgumentException.class, () -> listening(test).maxHandshakes(-1));
        String shown = new ListenerOptions("127.0.0.1:0").https("/kmip?token=hunter2").toString();
        assertTrue(shown.contains("httpsPath=/kmip") && !shown.contains("hunter2"), shown);
    }

    /** A request of more items than the listener takes, and the same with no such limit. */
    @Test
    void commonListenerThatTakesSoManyItems() throws Exception {
        TestServer test = TestServer.get();
        for (int most : new int[] {2, 0}) {
            ListenerOptions options = listening(test).https(null).maxMessageItems(most);
            assertEquals(most != 0, options.toString().contains("maxMessageItems=2"), options.toString());
            AtomicReference<KmipVersion> heard = new AtomicReference<>();
            try (Listener listener = Listener.bind(options)) {
                String command = "posts " + listener.port() + " once";
                CompletableFuture<String> posting = CompletableFuture.supplyAsync(() -> test.ask(command));
                try (Connection connection = listener.accept()) {
                    assertEquals(ServeEnd.CLOSED, connection.serve(new Handler().onMessage(heard::set)));
                }
                assertEquals(POSTED, posting.get(30, TimeUnit.SECONDS));
            }
            assertEquals(most == 0, heard.get() != null);
        }
        assertThrows(IllegalArgumentException.class, () -> listening(test).maxMessageItems(-1));
    }

    /** A handler's function closes the connection it is called for: serve ends when it returns. */
    @Test
    void aHandlerClosesItsConnection() throws Exception {
        TestServer test = TestServer.get();
        AtomicReference<Connection> accepted = new AtomicReference<>();
        try (Listener listener = Listener.bind(listening(test));
             Client client = connected(test, listener, listener.port(), accepted)) {
            Connection connection = accepted.get();
            CompletableFuture<KmipException> serving = CompletableFuture.supplyAsync(
                () -> assertThrows(KmipException.class, () -> connection.serve(new Handler().onMessage(version -> {
                    assertThrows(IllegalStateException.class, connection::receive);
                    connection.close();
                    assertTrue(connection.isClosed());
                }))));
            assertThrows(KmipException.class, () -> client.query(new QueryRequest()
                .queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS))));
            assertTrue(serving.get(30, TimeUnit.SECONDS).closedHere());
            assertThrows(IllegalStateException.class, connection::receive);
            connection.close();
        }
    }

    /** The time and the limits of respond. */
    @Test
    void respondWithATimeAndLimits() {
        byte[] request = extended("acme", false);
        java.time.Instant time = java.time.Instant.ofEpochSecond(1_700_000_000L);
        Item header = Item.decode(Encoding.TTLV, Kmip.respond(new Handler(), request, time, 0, 0).reply())
            .child(Tag.RESPONSE_HEADER);
        assertEquals(1_700_000_000L, header.child(Tag.TIME_STAMP).dateTimeValue());
        Item small = Item.decode(Encoding.TTLV, Kmip.respond(new Handler(), request, null, 40, 0).reply());
        assertRefused(ResultReason.INVALID_MESSAGE, small.child(Tag.BATCH_ITEM));
        assertThrows(IllegalArgumentException.class, () -> Kmip.respond(new Handler(), request, null, -1, 0));
        assertThrows(IllegalArgumentException.class, () -> Kmip.respond(new Handler(), request, null, 0, -1));
    }

    /** The Client Correlation Value of a call, and of a batch, is in what is sent. */
    @Test
    void theClientCorrelationValueArrives() {
        AtomicReference<String> sent = new AtomicReference<>();
        Transport keeping = request -> {
            sent.set(new String(request, java.nio.charset.StandardCharsets.ISO_8859_1));
            return Kmip.respond(new Received().handler(), request).reply();
        };
        QueryRequest query = new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_SERVER_INFORMATION));
        try (Client client = Client.over(keeping, KmipVersion.V2_1)) {
            client.query(query);
            assertTrue(!sent.get().contains("order-1234"));
            client.send(query, new Call().clientCorrelationValue("order-1234"));
            assertTrue(sent.get().contains("order-1234"));
            try (Batch batch = client.batch()) {
                batch.clientCorrelationValue("order-5678").add(query);
                batch.send();
            }
            assertTrue(sent.get().contains("order-5678"));
        }
    }

    /** A loop that serves goes on after accept timeouts and ends when the listener is closed. */
    @Test
    void aServingLoopSurvivesTimeoutsAndEndsWhenClosed() throws Exception {
        TestServer test = TestServer.get();
        Received received = new Received();
        AtomicInteger timeouts = new AtomicInteger();
        AtomicInteger served = new AtomicInteger();
        Listener listener = Listener.bind(listening(test).acceptTimeout(java.time.Duration.ofMillis(50)));
        try {
            CompletableFuture<ErrorKind> loop = CompletableFuture.supplyAsync(() -> {
                while (true) {
                    Connection connection;
                    try {
                        connection = listener.accept();
                    } catch (KmipException e) {
                        if (e.kind() == ErrorKind.TIMEOUT) {
                            assertTrue(e.hint().contains("accept again"), e.hint());
                            timeouts.incrementAndGet();
                            continue;
                        }
                        return e.kind();
                    }
                    try (connection) {
                        connection.serve(received.handler());
                        served.incrementAndGet();
                    }
                }
            });
            long deadline = System.nanoTime() + 10_000_000_000L;
            while (timeouts.get() < 3 && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertTrue(timeouts.get() >= 3, "timeouts: " + timeouts.get());
            try (Client server = Client.connect(test.options().port(listener.port()).version(KmipVersion.V2_1))) {
                sendAsServer(server, received);
            }
            int before = timeouts.get();
            while (timeouts.get() <= before && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            listener.close();
            assertEquals(ErrorKind.LISTENER_CLOSED, loop.get(5, TimeUnit.SECONDS));
            assertEquals(1, served.get());
            assertTrue(timeouts.get() > before);
        } finally {
            listener.close();
        }
    }

    /** An encrypted key needs its passphrase; an accept can give up and be tried again. */
    @Test
    void encryptedKeyAndAcceptTimeout() {
        TestServer test = TestServer.get();
        ListenerOptions options = new ListenerOptions("127.0.0.1:0")
            .certificateFile(test.file("client.pem"))
            .keyFile(test.file("client-encrypted.key"))
            .caFile(test.file("ca.pem"));
        KmipException locked = assertThrows(KmipException.class, () -> Listener.bind(options));
        assertEquals(ErrorKind.CONFIGURATION, locked.kind());
        assertTrue(locked.hint().contains("ListenerOptions.keyPassphrase"), locked.hint());
        options.keyPassphrase("kmipkit test passphrase").acceptTimeout(java.time.Duration.ZERO);
        try (Listener listener = Listener.bind(options)) {
            long started = System.nanoTime();
            assertEquals(ErrorKind.TIMEOUT, assertThrows(KmipException.class, listener::accept).kind());
            assertTrue(System.nanoTime() - started < 5_000_000_000L);
        }
        options.acceptTimeout(java.time.Duration.ofMillis(100));
        assertTrue(!options.toString().contains("kmipkit test passphrase"), options.toString());
        try (Listener listener = Listener.bind(options)) {
            for (int attempt = 0; attempt < 2; attempt++) {
                long started = System.nanoTime();
                KmipException timedOut = assertThrows(KmipException.class, listener::accept);
                assertEquals(ErrorKind.TIMEOUT, timedOut.kind());
                assertTrue(timedOut.hint().contains("accept again"), timedOut.hint());
                assertTrue(timedOut.hint().contains("ListenerOptions.acceptTimeout"), timedOut.hint());
                assertTrue(System.nanoTime() - started >= 90_000_000L);
            }
        }
    }

    /** A Discover Versions of a server with two extensions: one of "acme" and one of {@code vendor}. */
    private static byte[] extended(String vendor, boolean critical) {
        return Item.structure(Tag.REQUEST_MESSAGE,
            Item.structure(Tag.REQUEST_HEADER,
                Item.structure(Tag.PROTOCOL_VERSION,
                    Item.integer(Tag.PROTOCOL_VERSION_MAJOR, 2), Item.integer(Tag.PROTOCOL_VERSION_MINOR, 1)),
                Item.integer(Tag.BATCH_COUNT, 1)),
            Item.structure(Tag.BATCH_ITEM,
                Item.enumeration(Tag.OPERATION, Operation.DISCOVER_VERSIONS),
                Item.structure(Tag.REQUEST_PAYLOAD),
                extension("acme", true),
                extension(vendor, critical))).encode(Encoding.TTLV);
    }

    private static Item extension(String vendor, boolean critical) {
        return Item.structure(Tag.MESSAGE_EXTENSION,
            Item.text(Tag.VENDOR_IDENTIFICATION, vendor),
            Item.bool(Tag.CRITICALITY_INDICATOR, critical),
            Item.structure(Tag.VENDOR_EXTENSION, Item.text(Tag.COMMENT, "ticket")));
    }

    private static Item answered(Handler handler, String vendor, boolean critical) {
        byte[] reply = Kmip.respond(handler, extended(vendor, critical)).reply();
        return Item.decode(Encoding.TTLV, reply).child(Tag.BATCH_ITEM);
    }

    private static void assertRefused(int reason, Item answer) {
        assertEquals(reason, answer.child(Tag.RESULT_REASON).enumerationValue());
        assertEquals(List.of(), answer.childrenWith(Tag.MESSAGE_EXTENSION));
    }

    @Test
    void messageExtensionsOfTheServer() {
        AtomicInteger asked = new AtomicInteger();
        Handler acme = new Handler().onMessageExtensions((operation, extensions, version) -> {
            assertEquals(Operation.DISCOVER_VERSIONS, operation);
            assertEquals(KmipVersion.V2_1, version);
            assertEquals(2, extensions.size());
            asked.incrementAndGet();
            MessageExtension last = extensions.get(1);
            if ("broken".equals(last.vendorIdentification())) {
                throw new IllegalStateException("a secret of the program");
            }
            if (last.criticalityIndicator()) {
                throw new KmipRefusal(ResultReason.UNKNOWN_MESSAGE_EXTENSION, "not ours");
            }
            return extensions.subList(0, 1);
        });
        Item answer = answered(acme, "other", false);
        // Once for the request, with both.
        assertEquals(1, asked.get());
        assertEquals(null, answer.child(Tag.RESULT_REASON));
        assertEquals(List.of(extension("acme", true)), answer.childrenWith(Tag.MESSAGE_EXTENSION));
        // One it does not understand and is critical refuses the message; so does a failure.
        assertRefused(ResultReason.UNKNOWN_MESSAGE_EXTENSION, answered(acme, "other", true));
        assertRefused(ResultReason.GENERAL_FAILURE, answered(acme, "broken", false));
        // Without the function none is understood, and that of "acme" is critical.
        assertRefused(ResultReason.UNKNOWN_MESSAGE_EXTENSION, answered(new Handler(), "other", false));
    }
}
