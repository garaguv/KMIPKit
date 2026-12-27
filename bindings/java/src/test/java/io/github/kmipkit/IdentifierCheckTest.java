package io.github.kmipkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.kmipkit.spec.QueryFunction;
import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/**
 * Whether a response must be about the object its request named
 * ({@code identifierCheck}), against the test server's
 * {@code --other-identifier}, whose answers name {@code id-other} for
 * {@code id}; the bound on a whole exchange ({@code exchangeTimeout}); and a
 * transport of the caller after an exchange failed.
 */
class IdentifierCheckTest {
    private static final Call OFF = new Call().identifierCheck(IdentifierCheck.OFF);

    /** A key created on the server whose answers name another object: its identifier. */
    private static String createKey(Client client) {
        // Create is answered as it is: the request names no object.
        return ClientTest.createKey(client, "java-other-identifier");
    }

    /** Destroys it: its answer names another object too. */
    private static void destroy(Client client, String id) {
        assertEquals(id + "-other",
            client.send(new DestroyRequest().uniqueIdentifier(id), OFF).uniqueIdentifier().text());
    }

    /** What a Get of {@code id} throws: a response about another object. */
    private static KmipException mismatch(String id, org.junit.jupiter.api.function.Executable get) {
        KmipException error = assertThrows(KmipException.class, get);
        assertEquals(ErrorKind.INVALID_RESPONSE, error.kind(), error.toString());
        assertTrue(error.getMessage().contains("`" + id + "-other`"), error.getMessage());
        assertTrue(error.getMessage().contains("`" + id + "`"), error.getMessage());
        ErrorValues values = error.values().orElseThrow();
        assertEquals(id, values.requestedIdentifier());
        assertEquals(id + "-other", values.answeredIdentifier());
        assertEquals(null, values.waited());
        return error;
    }

    @Test
    void aResponseAboutAnotherObjectFails() {
        try (Client client = Client.connect(TestServer.get().otherIdentifierOptions())) {
            String id = createKey(client);
            GetRequest get = new GetRequest().uniqueIdentifier(id);
            KmipException error = mismatch(id, () -> client.get(get));
            // The hint names the setting in the names of Java.
            assertTrue(error.hint().contains(
                "`ClientOptions.identifierCheck(IdentifierCheck.OFF)` or `Call.identifierCheck(IdentifierCheck.OFF)`"),
                error.hint());
            assertTrue(HintNamesTest.leaks(error.hint()).isEmpty(), error.hint());
            // The call turns it off for itself.
            assertEquals(id + "-other", client.send(get, OFF).uniqueIdentifier().text());
            mismatch(id, () -> client.send(get, new Call().identifierCheck(null)));
            destroy(client, id);
        }
    }

    @Test
    void theConnectionTurnsItOffAndACallComesFirst() {
        TestServer server = TestServer.get();
        try (Client client = Client.connect(server.otherIdentifierOptions().identifierCheck(IdentifierCheck.OFF))) {
            assertEquals(IdentifierCheck.OFF, client.settings().identifierCheck());
            String id = createKey(client);
            GetRequest get = new GetRequest().uniqueIdentifier(id);
            assertEquals(id + "-other", client.get(get).uniqueIdentifier().text());
            // A call that says MATCH comes before the connection.
            mismatch(id, () -> client.send(get, new Call().identifierCheck(IdentifierCheck.MATCH)));
            mismatch(id, () -> client.send(get, new Call().settings(
                new Settings().identifierCheck(IdentifierCheck.MATCH))));
            // So do the settings changed later.
            client.setSettings(new Settings().identifierCheck(IdentifierCheck.MATCH));
            assertEquals(IdentifierCheck.MATCH, client.settings().identifierCheck());
            mismatch(id, () -> client.get(get));
            client.setSettings(new Settings().identifierCheck(IdentifierCheck.OFF));
            assertEquals(id + "-other", client.get(get).uniqueIdentifier().text());
            destroy(client, id);
        }
        // By default nobody says it, and the standard's (MATCH) applies.
        try (Client client = Client.connect(server.options())) {
            assertNull(client.settings().identifierCheck());
        }
        try (Client client = Client.connect(server.options().settings(
                new Settings().identifierCheck(IdentifierCheck.OFF)))) {
            assertEquals(IdentifierCheck.OFF, client.settings().identifierCheck());
        }
    }

    @Test
    void aBatchAndAnAsynchronousPoolSayItToo() throws Exception {
        TestServer server = TestServer.get();
        String id;
        try (Client client = Client.connect(server.otherIdentifierOptions())) {
            id = createKey(client);
            GetRequest get = new GetRequest().uniqueIdentifier(id);
            try (Batch batch = client.batch()) {
                Receipt<GetResponse> got = batch.add(get);
                mismatch(id, () -> batch.send().get(got));
            }
            try (Batch batch = client.batch().identifierCheck(IdentifierCheck.OFF)) {
                Receipt<GetResponse> again = batch.add(get);
                assertEquals(id + "-other", batch.send().get(again).uniqueIdentifier().text());
            }
        }
        try (AsyncPool pool = AsyncPool.open(server.otherIdentifierOptions(), 1)) {
            GetRequest get = new GetRequest().uniqueIdentifier(id);
            CompletionException failed = assertThrows(CompletionException.class, () -> pool.send(get).join());
            KmipException error = assertInstanceOf(KmipException.class, failed.getCause());
            assertEquals(ErrorKind.INVALID_RESPONSE, error.kind(), error.toString());
            assertEquals(id + "-other",
                pool.send(get, OFF).get(30, TimeUnit.SECONDS).uniqueIdentifier().text());
            assertEquals(id + "-other", pool.send(new DestroyRequest().uniqueIdentifier(id), OFF)
                .get(30, TimeUnit.SECONDS).uniqueIdentifier().text());
        }
    }

    @Test
    void theSettingsCarryIt() {
        Settings off = new Settings().identifierCheck(IdentifierCheck.OFF);
        assertEquals(IdentifierCheck.OFF, off.identifierCheck());
        assertNull(new Settings().identifierCheck());
        assertEquals(IdentifierCheck.OFF, new Settings().or(off).identifierCheck());
        assertEquals(IdentifierCheck.MATCH,
            new Settings().identifierCheck(IdentifierCheck.MATCH).or(off).identifierCheck());
        assertEquals("Settings[identifierCheck=OFF]", off.toString());
        assertEquals(off, new Settings().identifierCheck(IdentifierCheck.OFF));
        assertFalse(off.equals(new Settings()));
        assertEquals(IdentifierCheck.OFF, IdentifierCheck.of(IdentifierCheck.OFF.number()));
        assertEquals(IdentifierCheck.MATCH, IdentifierCheck.of(1));
        assertThrows(IllegalArgumentException.class, () -> IdentifierCheck.of(0));
        for (Profile profile : Profile.all()) {
            assertNull(profile.settings().identifierCheck(), profile.toString());
        }
    }

    // ---- The bound on a whole exchange

    @Test
    void anExchangeTimeoutIsAccepted() {
        TestServer server = TestServer.get();
        DiscoverVersionsRequest discover = new DiscoverVersionsRequest();
        // A generous bound, and none (negative): the requests work as
        // without it. (A server that answers a byte at a time, to make it
        // pass, is not among the test servers.)
        for (Duration bound : new Duration[] {Duration.ofSeconds(30), Duration.ofSeconds(-1)}) {
            try (Client client = Client.connect(server.options().exchangeTimeout(bound))) {
                assertFalse(client.discoverVersions(discover).protocolVersions().isEmpty());
            }
        }
        assertThrows(IllegalArgumentException.class, () -> new ClientOptions().exchangeTimeout(Duration.ZERO));
        assertTrue(new ClientOptions().host("h").exchangeTimeout(Duration.ofSeconds(5)).toString()
            .contains("exchangeTimeout=PT5S"));
        try (AsyncPool pool = AsyncPool.open(server.options().exchangeTimeout(Duration.ofSeconds(30)), 1)) {
            assertFalse(pool.discoverVersions(discover).join().protocolVersions().isEmpty());
        }
    }

    // ---- A transport of the caller

    @Test
    void aTransportIsClosedWhenAnExchangeFails() {
        AtomicInteger exchanges = new AtomicInteger();
        AtomicInteger closed = new AtomicInteger();
        AtomicBoolean down = new AtomicBoolean();
        Handler handler = new Handler();
        Transport transport = new Transport() {
            @Override
            public byte[] exchange(byte[] request) throws Exception {
                exchanges.incrementAndGet();
                if (down.get()) {
                    throw new IOException("the tunnel is down");
                }
                return Kmip.respond(handler, request).reply();
            }

            @Override
            public void close() {
                closed.incrementAndGet();
            }
        };
        QueryRequest query = new QueryRequest().queryFunctions(List.of(QueryFunction.QUERY_OPERATIONS));
        try (Client client = Client.over(transport, KmipVersion.V3_0)) {
            client.query(query);
            assertEquals(0, closed.get());
            down.set(true);
            KmipException failed = assertThrows(KmipException.class, () -> client.query(query));
            assertTrue(failed.getMessage().contains("the tunnel is down"), failed.toString());
            // Closed at once, not when the client is.
            assertEquals(1, closed.get());
            int sent = exchanges.get();
            down.set(false);
            KmipException later = assertThrows(KmipException.class, () -> client.query(query));
            assertEquals(ErrorKind.CONNECTION, later.kind(), later.toString());
            // Nothing was sent.
            assertEquals(sent, exchanges.get());
        }
        // Once only.
        assertEquals(1, closed.get());
    }
}
